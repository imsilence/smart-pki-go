package cli

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imsilence/smart-pki-go/internal/pki"
)

func TestRevokeAndCRL(t *testing.T) {
	root := setup(t)
	issuerDir := filepath.Join(root, "issuers", "dev-issuer")
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "web", "--issuer", "dev-issuer")
	web := readPEM(t, filepath.Join(issuerDir, "certs", "web", "web.crt"))

	// crl gen 生成可验证的 CRL；crl gen 刷新 NextUpdate。
	mustRun(t, root, nil, "crl", "gen", "--root", root, "--ca", "dev-issuer")
	crl := readCRL(t, filepath.Join(issuerDir, "ca.crl"))
	if err := crl.CheckSignatureFrom(readPEM(t, filepath.Join(issuerDir, "ca.crt"))); err != nil {
		t.Fatalf("CRL 签名应能由 CA 验证：%v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	mustRun(t, root, nil, "crl", "gen", "--root", root)
	if next := readCRL(t, filepath.Join(issuerDir, "ca.crl")).NextUpdate; !next.After(crl.NextUpdate) {
		t.Error("crl gen 应刷新 NextUpdate")
	}

	// 吊销后验证失败并输出原因，list 中状态为已吊销。
	out := mustRun(t, root, nil, "cert", "revoke", "--root", root, "--cert", "web", "--reason", "key-compromise")
	if !strings.Contains(out, "已吊销") {
		t.Errorf("吊销输出不对：%s", out)
	}
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "web"); code != 1 {
		t.Errorf("已吊销的证书验证应以退出码 1 失败，实际 %d", code)
	}
	if rows := listJSON(t, mustRun(t, root, nil, "list", "--root", root, "--json")); findRow(rows, "web").Status != "revoked" {
		t.Errorf("list 中 web 应为已吊销：%v", findRow(rows, "web"))
	}
	crl = readCRL(t, filepath.Join(issuerDir, "ca.crl"))
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(web.SerialNumber) != 0 || crl.RevokedCertificateEntries[0].ReasonCode != 1 {
		t.Errorf("CRL 应包含 web 的序列号和原因 key-compromise：%v", crl.RevokedCertificateEntries)
	}
	if _, err := os.Stat(filepath.Join(issuerDir, "certs", "web", "web.crt")); err == nil {
		t.Error("吊销当前版本后 web.crt 应移入 archive/")
	}
	// 吊销当前版本后，名称可以重新签发。
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "web", "--issuer", "dev-issuer")
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "web"); code != 0 {
		t.Errorf("重新签发的 web 验证应通过，实际 %d", code)
	}
	if code, _ := run(t, root, nil, "cert", "renew", "--root", root, "--cert", "web"); code != 0 {
		t.Error("重新签发后的 web 应可以续签")
	}
	// 旧版本仍在 CRL 中，新版本不在。
	crl = readCRL(t, filepath.Join(issuerDir, "ca.crl"))
	if len(crl.RevokedCertificateEntries) != 1 {
		t.Errorf("CRL 应只包含被吊销的旧版本：%v", crl.RevokedCertificateEntries)
	}

	// CRL 过期时验证失败并提示 crl gen；重新生成后恢复。
	mustRun(t, root, nil, "crl", "gen", "--root", root, "--ca", "dev-issuer", "--days", "-1", "--backdate", "48h")
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "web"); code != 1 {
		t.Errorf("CRL 过期时验证应失败，实际 %d", code)
	}
	mustRun(t, root, nil, "crl", "gen", "--root", root)
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "web"); code != 0 {
		t.Errorf("重新生成 CRL 后验证应通过，实际 %d", code)
	}

	// 续签中间 CA 后，旧版本的 CRL 移入 archive/；旧版本签发的已吊销证书仍判定为已吊销。
	mustRun(t, root, nil, "ca", "renew", "--root", root, "--ca", "dev-issuer")
	archived, _ := filepath.Glob(filepath.Join(issuerDir, "archive", "*.crl"))
	if len(archived) != 1 {
		t.Fatalf("续签 CA 后 archive/ 中应有旧版本的 CRL：%v", archived)
	}
	// 文件模式：--chain 给出签发者，--crl 给出 CRL 文件时检查吊销。
	tmp := t.TempDir()
	os.WriteFile(filepath.Join(tmp, "web.crt"), pki.EncodeCertificatePEM(web), 0600)
	chain := filepath.Join(issuerDir, "ca.crt") + "," + filepath.Join(root, "ca.crt")
	if code, _ := run(t, "", nil, "cert", "verify", "--cert", filepath.Join(tmp, "web.crt"), "--chain", chain); code != 0 {
		t.Errorf("不给出 --crl 时不做吊销检查，验证应通过，实际 %d", code)
	}
	if code, _ := run(t, "", nil, "cert", "verify", "--cert", filepath.Join(tmp, "web.crt"), "--chain", chain, "--crl", archived[0]); code != 1 {
		t.Errorf("用归档的 CRL 检查已吊销的旧版本应以退出码 1 失败，实际 %d", code)
	}
}

func readCRL(t *testing.T, path string) *x509.RevocationList {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	crls, err := pki.ParseCRLs(data)
	if err != nil || len(crls) != 1 {
		t.Fatalf("解析 %s 失败：%v", path, err)
	}
	return crls[0]
}

func TestCADeleteRevokesAndFailsSubordinates(t *testing.T) {
	root := setup(t)
	mustRun(t, root, nil, "ca", "create", "--root", root, "--name", "sub", "--issuer", "dev-issuer")
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "leaf", "--issuer", "dev-issuer/sub")
	// 下级未处理时拒绝删除并列出下级。
	if code, _ := run(t, root, nil, "ca", "delete", "--root", root, "--ca", "dev-issuer/sub", "--yes"); code == 0 {
		t.Error("仍有下级证书时不应允许删除中间 CA")
	}
	// 根 CA 不能删除。
	if code, _ := run(t, root, nil, "ca", "delete", "--root", root, "--ca", ".", "--yes"); code == 0 {
		t.Error("根 CA 不能删除")
	}
	// 吊销下级证书后可以删除；删除时由上级 CA 吊销 sub 并写入 CRL。
	mustRun(t, root, nil, "cert", "revoke", "--root", root, "--cert", "dev-issuer/sub/leaf")
	mustRun(t, root, nil, "ca", "delete", "--root", root, "--ca", "dev-issuer/sub", "--yes")
	parent := filepath.Join(root, "issuers", "dev-issuer", "issuers")
	if exists(filepath.Join(parent, "sub")) {
		t.Error("删除后 sub 目录应改名")
	}
	deleted, _ := filepath.Glob(filepath.Join(parent, "sub.*.deleted"))
	if len(deleted) != 1 {
		t.Fatalf("应留下 sub.<时间>.deleted：%v", deleted)
	}
	crl := readCRL(t, filepath.Join(root, "issuers", "dev-issuer", "ca.crl"))
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(readPEM(t, filepath.Join(deleted[0], "ca.crt")).SerialNumber) != 0 {
		t.Error("删除中间 CA 时应由上级 CA 吊销它")
	}
	// 被删除的中间 CA 签出的证书验证失败。
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "dev-issuer/sub/leaf"); code == 0 {
		t.Error("被删除的中间 CA 签出的证书验证应失败")
	}
	// 名称可以重新使用。
	mustRun(t, root, nil, "ca", "create", "--root", root, "--name", "sub", "--issuer", "dev-issuer")
}
