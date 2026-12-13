package cli

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pavlo-v-chernykh/keystore-go/v4"

	"github.com/imsilence/smart-pki-go/internal/pki"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestExportPEM(t *testing.T) {
	root := setup(t)
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--issuer", "dev-issuer", "--name", "web")
	out := filepath.Join(t.TempDir(), "web")

	// 终端证书：crt、key、chain、fullchain。
	out1 := mustRun(t, root, nil, "export", "--root", root, "--cert", "web", "--out", out)
	web := readPEM(t, filepath.Join(out, "web.crt"))
	if !strings.Contains(out1, "web.crt") {
		t.Errorf("输出应列出导出的文件：%s", out1)
	}
	for _, name := range []string{"web.crt", "web.key", "web.chain.pem", "web.fullchain.pem"} {
		if !exists(filepath.Join(out, name)) {
			t.Errorf("应导出 %s", name)
		}
	}
	for _, name := range []string{"web.key.enc", "web.pass"} {
		if exists(filepath.Join(out, name)) {
			t.Errorf("没有 --encrypted-key 时不应导出 %s", name)
		}
	}
	if mode := fileMode(filepath.Join(out, "web.key")); mode != 0600 {
		t.Errorf("私钥文件权限应为 0600，实际 %o", mode)
	}
	chain := readPEMs(t, filepath.Join(out, "web.chain.pem"))
	if len(chain) != 1 || !chain[0].IsCA {
		t.Errorf("web 的证书链应只有中间 CA：%d 张", len(chain))
	}
	full := readPEMs(t, filepath.Join(out, "web.fullchain.pem"))
	if len(full) != 2 || full[0].SerialNumber.Cmp(web.SerialNumber) != 0 || full[1].SerialNumber.Cmp(chain[0].SerialNumber) != 0 {
		t.Error("fullchain 应为证书加证书链")
	}
	verifyChain(t, readPEM(t, filepath.Join(root, "ca.crt")), full[0], full[1:]...)

	// --encrypted-key 导出加密私钥和口令文件。
	mustRun(t, root, nil, "export", "--root", root, "--cert", "web", "--out", out, "--encrypted-key")
	enc := pemBlock(t, filepath.Join(out, "web.key.enc"))
	if enc == nil || enc.Type != "ENCRYPTED PRIVATE KEY" {
		t.Error("web.key.enc 应为加密的 PKCS#8 私钥")
	}

	// 中间 CA：ca.crt、ca.key，签发者是根 CA 时没有 chain 文件；根 CA 用 root 引用。
	out2 := filepath.Join(t.TempDir(), "ca")
	mustRun(t, root, nil, "export", "--root", root, "--ca", "dev-issuer", "--out", out2)
	for _, name := range []string{"ca.crt", "ca.key"} {
		if !exists(filepath.Join(out2, name)) {
			t.Errorf("应导出 %s", name)
		}
	}
	if exists(filepath.Join(out2, "ca.chain.pem")) {
		t.Error("签发者是根 CA 时不应导出 ca.chain.pem")
	}
	mustRun(t, root, nil, "export", "--root", root, "--ca", "root", "--out", out2)

	// 参数检查。
	if code, _ := run(t, root, nil, "export", "--root", root, "--cert", "dev-issuer", "--out", out); code != 3 {
		t.Errorf("--cert 指向中间 CA 时应报错，实际 %d", code)
	}
	if code, _ := run(t, root, nil, "export", "--root", root, "--cert", "web", "--ca", "dev-issuer", "--out", out); code != 2 {
		t.Errorf("--cert 和 --ca 同时给出应为参数错误，实际 %d", code)
	}
	if code, _ := run(t, root, nil, "export", "--root", root, "--cert", "web"); code != 2 {
		t.Errorf("缺少 --out 应为参数错误，实际 %d", code)
	}
	if code, _ := run(t, root, nil, "export", "--root", root, "--cert", "nope", "--out", out); code != 3 {
		t.Errorf("证书不存在应报错，实际 %d", code)
	}
}

func pemBlock(t *testing.T, path string) *pem.Block {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	return block
}

func TestExportKeystore(t *testing.T) {
	root := setup(t)
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--issuer", "dev-issuer", "--name", "web")
	password := "export-secret"
	out := filepath.Join(t.TempDir(), "ks")

	// p12：私钥、证书和证书链可以读回；文件权限 0600。
	mustRun(t, root, nil, "export", "--root", root, "--cert", "web", "--out", out, "--format", "p12", "--export-pass", password)
	data, err := os.ReadFile(filepath.Join(out, "web.p12"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := fileMode(filepath.Join(out, "web.p12")); mode != 0600 {
		t.Errorf("p12 文件权限应为 0600，实际 %o", mode)
	}
	key, cert, chain, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		t.Fatalf("读回 p12 失败：%v", err)
	}
	web := readPEM(t, filepath.Join(root, "issuers", "dev-issuer", "certs", "web", "web.crt"))
	if cert.SerialNumber.Cmp(web.SerialNumber) != 0 || len(chain) != 1 || !chain[0].IsCA || key == nil {
		t.Error("p12 中应有私钥、web 的证书和一张中间 CA")
	}

	// --legacy 同样可以读回；口令来源可以是环境变量和文件。
	out2 := filepath.Join(t.TempDir(), "ks")
	mustRun(t, root, map[string]string{exportPassEnv: password}, "export", "--root", root, "--cert", "web", "--out", out2, "--format", "p12", "--legacy")
	if _, _, _, err := pkcs12.DecodeChain(readFile(t, filepath.Join(out2, "web.p12")), password); err != nil {
		t.Errorf("legacy p12 读回失败：%v", err)
	}
	passFile := filepath.Join(t.TempDir(), "pass")
	os.WriteFile(passFile, []byte(password+"\n"), 0600)
	mustRun(t, root, nil, "export", "--root", root, "--cert", "web", "--out", out2, "--format", "p12", "--export-pass-file", passFile)

	// 没有提供口令时报错并提示。
	if code, _ := run(t, root, map[string]string{exportPassEnv: ""}, "export", "--root", root, "--cert", "web", "--out", out2, "--format", "p12"); code != 3 {
		t.Errorf("缺少口令应报错，实际 %d", code)
	}

	// 用 CSR 签发、工具不持有私钥的证书不能导出为密钥库。
	csr := filepath.Join(t.TempDir(), "ext.csr")
	writeCSR(t, csr, "ext")
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--issuer", "dev-issuer", "--csr", csr, "--name", "ext")
	if code, _ := run(t, root, nil, "export", "--root", root, "--cert", "ext", "--out", out2, "--format", "p12", "--export-pass", password); code != 3 {
		t.Errorf("没有私钥的证书不能导出为密钥库，实际 %d", code)
	}

	// jks：别名是证书名称，私钥与证书匹配。
	mustRun(t, root, nil, "export", "--root", root, "--cert", "web", "--out", out, "--format", "jks", "--export-pass", password)
	ks := readJKS(t, filepath.Join(out, "web.jks"), password)
	entry, err := ks.GetPrivateKeyEntry("web", []byte(password))
	if err != nil || len(entry.CertificateChain) != 2 {
		t.Fatalf("JKS 中应有别名 web 的私钥条目（证书链两张）：%v", err)
	}

	// 信任库：条目数等于 ca-bundle.pem 中的证书数，不含私钥。
	out3 := filepath.Join(t.TempDir(), "ts")
	mustRun(t, root, nil, "export", "--root", root, "--truststore", "--out", out3, "--format", "jks", "--export-pass", password)
	bundle := readPEMs(t, filepath.Join(root, "ca-bundle.pem"))
	ts := readJKS(t, filepath.Join(out3, "truststore.jks"), password)
	aliases := ts.Aliases()
	if len(aliases) != len(bundle) {
		t.Errorf("信任库应有 %d 个条目，实际 %d", len(bundle), len(aliases))
	}
	for _, alias := range aliases {
		if ts.IsPrivateKeyEntry(alias) {
			t.Errorf("信任库不应含私钥条目 %s", alias)
		}
	}
	mustRun(t, root, nil, "export", "--root", root, "--truststore", "--out", out3, "--format", "p12", "--export-pass", password)
	if code, _ := run(t, root, nil, "export", "--root", root, "--truststore", "--out", out3, "--export-pass", password); code != 2 {
		t.Errorf("pem 格式的信任库应为参数错误，实际 %d", code)
	}
}

func readJKS(t *testing.T, path, password string) *keystore.KeyStore {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ks := keystore.New()
	if err := ks.Load(f, []byte(password)); err != nil {
		t.Fatalf("读回 JKS 失败：%v", err)
	}
	return &ks
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeCSR(t *testing.T, path, cn string) {
	t.Helper()
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateCSR(key, pki.Subject{CN: cn}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, csr, 0644); err != nil {
		t.Fatal(err)
	}
}

func fileMode(path string) os.FileMode {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Mode().Perm()
}
