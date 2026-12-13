package cli

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
	"github.com/imsilence/smart-pki-go/internal/store/dirstore"
)

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestCertGenAndIssueCSR(t *testing.T) {
	root := setup(t)
	// 只生成私钥和 CSR。
	mustRun(t, root, nil, "cert", "gen", "--root", root, "--name", "api", "--san", "dns:api.example.com,ip:10.0.0.1")
	csrDir := filepath.Join(root, "csr", "api")
	if !exists(filepath.Join(csrDir, "api.csr")) || !exists(filepath.Join(csrDir, "api.key")) {
		t.Fatal("cert gen 应生成 api.csr 和 api.key")
	}
	if rows := listJSON(t, mustRun(t, root, nil, "list", "--root", root, "--json")); findRow(rows, "api").Type != "pending" {
		t.Errorf("list 中应出现待签发的 CSR：%v", rows)
	}
	// 签发 csr/<name>/ 中的 CSR 时，名称必须与 CSR 文件对应，私钥随之移入证书目录。
	out := mustRun(t, root, nil, "cert", "issue", "--root", root, "--issuer", "dev-issuer", "--name", "api", "--csr", filepath.Join(csrDir, "api.csr"))
	if !strings.Contains(out, "已签发终端证书 dev-issuer/api") {
		t.Errorf("签发输出不对：%s", out)
	}
	certDir := filepath.Join(root, "issuers", "dev-issuer", "certs", "api")
	if exists(csrDir) || !exists(filepath.Join(certDir, "api.key")) {
		t.Error("签发后 csr/api 应移入证书目录")
	}
	cert := readPEM(t, filepath.Join(certDir, "api.crt"))
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "api.example.com" || len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "10.0.0.1" {
		t.Errorf("SAN 应取自 CSR：%v %v", cert.DNSNames, cert.IPAddresses)
	}
	if cert.Subject.CommonName != "api" || !hasEKU(cert, x509.ExtKeyUsageServerAuth) {
		t.Errorf("主题或用途不对：%v %v", cert.Subject, cert.ExtKeyUsage)
	}
	if err := pki.CheckKeyMatches(readPEMKey(t, filepath.Join(certDir, "api.key")), cert); err != nil {
		t.Errorf("私钥应与证书匹配：%v", err)
	}
	verifyChain(t, readPEM(t, filepath.Join(root, "ca.crt")), cert, readPEM(t, filepath.Join(root, "issuers", "dev-issuer", "ca.crt")))

	// 名称与 CSR 不匹配时报错，且不占用名称。
	csrPath := filepath.Join(t.TempDir(), "other.csr")
	key2, _ := pki.GenerateKey("ecdsa-p256")
	csr2, _ := pki.CreateCSR(key2, pki.Subject{CN: "other"}, []string{"dns:other.example.com"})
	os.WriteFile(csrPath, csr2, 0600)
	if code, _ := run(t, root, nil, "cert", "issue", "--root", root, "--name", "api", "--issuer", "dev-issuer", "--csr", csrPath); code == 0 {
		t.Error("同名证书已存在，再次签发应报错")
	}
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "other", "--issuer", "dev-issuer", "--csr", csrPath)
	// 外部 CSR 的私钥不在工具中。
	if exists(filepath.Join(root, "issuers", "dev-issuer", "certs", "other", "other.key")) {
		t.Error("外部 CSR 不应有私钥文件")
	}
	if code, _ := run(t, root, nil, "cert", "renew", "--root", root, "--cert", "other"); code == 0 {
		t.Error("没有私钥的证书续签时应报错")
	}
}

func hasEKU(cert *x509.Certificate, eku x509.ExtKeyUsage) bool {
	for _, e := range cert.ExtKeyUsage {
		if e == eku {
			return true
		}
	}
	return false
}

func TestCertIssueFilesAndVerify(t *testing.T) {
	root := setup(t)
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "web", "--issuer", "dev-issuer", "--san", "dns:web.example.com", "--days", "398")
	dir := filepath.Join(root, "issuers", "dev-issuer", "certs", "web")
	cert := readPEM(t, filepath.Join(dir, "web.crt"))
	chain := readPEMs(t, filepath.Join(dir, "web.chain.pem"))
	full := readPEMs(t, filepath.Join(dir, "web.fullchain.pem"))
	issuer := readPEM(t, filepath.Join(root, "issuers", "dev-issuer", "ca.crt"))
	rootCert := readPEM(t, filepath.Join(root, "ca.crt"))
	// chain 只有直接签发者；fullchain 为证书加 chain。
	if len(chain) != 1 || !chain[0].Equal(issuer) {
		t.Errorf("chain 应只有签发者，实际 %d 张", len(chain))
	}
	if len(full) != 2 || !full[0].Equal(cert) || !full[1].Equal(issuer) {
		t.Errorf("fullchain 应为 [web, dev-issuer]，实际 %d 张", len(full))
	}
	if cert.Subject.CommonName != "web" || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "web.example.com" {
		t.Errorf("主题或 SAN 不对：%v %v", cert.Subject, cert.DNSNames)
	}
	if d := time.Until(cert.NotAfter); d > 398*24*time.Hour || d < 397*24*time.Hour {
		t.Errorf("--days 398 应得到约 398 天的有效期，实际 %v", d)
	}
	// 根 CA 直接签发的证书没有 chain 文件。
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "direct", "--san", "dns:direct.example.com")
	if exists(filepath.Join(root, "certs", "direct", "direct.chain.pem")) {
		t.Error("根 CA 签发的证书不应有 chain 文件")
	}
	direct := readPEM(t, filepath.Join(root, "certs", "direct", "direct.crt"))
	if err := direct.CheckSignatureFrom(rootCert); err != nil {
		t.Error("direct 应由根 CA 签发")
	}

	// cert verify：根目录中的引用。
	if out := mustRun(t, root, nil, "cert", "verify", "--root", root, "--cert", "dev-issuer/web"); !strings.Contains(out, "验证通过") {
		t.Errorf("verify 应通过：%s", out)
	}
	if out := mustRun(t, root, nil, "cert", "verify", "--root", root, "--cert", "web", "--host", "web.example.com"); !strings.Contains(out, "验证通过") {
		t.Errorf("短引用与全引用等价：%s", out)
	}
	var r verifyResult
	if err := json.Unmarshal([]byte(mustRun(t, root, nil, "cert", "verify", "--root", root, "--cert", "web", "--json")), &r); err != nil || !r.Valid || len(r.Chain) != 3 {
		t.Errorf("--json 输出应可反序列化：%v %v", err, r)
	}
	// 名称不符、用途不符时以退出码 1 失败并输出原因。
	for _, args := range [][]string{{"--host", "other.example.com"}, {"--purpose", "client"}} {
		code, out := run(t, root, nil, append([]string{"cert", "verify", "--root", root, "--cert", "web"}, args...)...)
		if code != 1 || !strings.Contains(out, "验证失败") {
			t.Errorf("%v 应以退出码 1 失败并输出原因，实际 %d：%s", args, code, out)
		}
	}
	// 不依赖根目录：证书文件加链文件。
	code, out := run(t, "", nil, "cert", "verify", "--cert", filepath.Join(dir, "web.crt"), "--chain", filepath.Join(dir, "web.chain.pem")+","+filepath.Join(root, "ca.crt"))
	if code != 0 || !strings.Contains(out, "验证通过") {
		t.Errorf("用文件验证应通过：%d %s", code, out)
	}
	// --cert 指向中间 CA 时报错。
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "dev-issuer"); code != 3 {
		t.Errorf("--cert 指向中间 CA 应以退出码 3 失败，实际 %d", code)
	}
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "no-such"); code != 3 {
		t.Errorf("--cert 不存在应以退出码 3 失败，实际 %d", code)
	}
}

func TestCertRenew(t *testing.T) {
	root := setup(t)
	dir := filepath.Join(root, "issuers", "dev-issuer", "certs", "web")
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "web", "--issuer", "dev-issuer", "--san", "dns:web.example.com", "--org", "Example")
	before := readPEM(t, filepath.Join(dir, "web.crt"))
	beforeKey := readPEMKey(t, filepath.Join(dir, "web.key"))

	// 同一私钥续签：主题、SAN 不变，序列号改变，旧版本在 archive/ 中。
	out := mustRun(t, root, nil, "cert", "renew", "--root", root, "--cert", "web", "--days", "398")
	if !strings.Contains(out, "已签发终端证书") {
		t.Errorf("续签输出不对：%s", out)
	}
	after := readPEM(t, filepath.Join(dir, "web.crt"))
	if after.SerialNumber.Cmp(before.SerialNumber) == 0 || after.Subject.String() != before.Subject.String() || after.DNSNames[0] != "web.example.com" {
		t.Errorf("续签应沿用主题和 SAN 并更换序列号")
	}
	if d := time.Until(after.NotAfter); d > 398*24*time.Hour || d < 397*24*time.Hour {
		t.Errorf("--days 398 应得到约 398 天的有效期，实际 %v", d)
	}
	archive, _ := filepath.Glob(filepath.Join(dir, "archive", "*.crt"))
	if len(archive) != 1 || !readPEM(t, archive[0]).Equal(before) {
		t.Errorf("旧版本应在 archive/ 中：%v", archive)
	}
	if pki.CheckKeyMatches(readPEMKey(t, filepath.Join(dir, "web.key")), after) != nil {
		t.Error("续签后私钥应仍可用")
	}
	verifyChain(t, readPEM(t, filepath.Join(root, "ca.crt")), after, readPEM(t, filepath.Join(root, "issuers", "dev-issuer", "ca.crt")))

	// --new-key 更换私钥，--san 替换 SAN。
	before = after
	mustRun(t, root, nil, "cert", "renew", "--root", root, "--cert", "dev-issuer/web", "--new-key", "--key", "rsa-2048", "--san", "dns:new.example.com")
	after = readPEM(t, filepath.Join(dir, "web.crt"))
	if _, isRSA := after.PublicKey.(*rsa.PublicKey); !isRSA || pki.CheckKeyMatches(beforeKey, after) == nil || after.DNSNames[0] != "new.example.com" {
		t.Error("--new-key 后公钥应改变，SAN 应替换")
	}
	if pki.CheckKeyMatches(readPEMKey(t, filepath.Join(dir, "web.key")), after) != nil {
		t.Error("新私钥应与新证书匹配")
	}

	// 已过期的证书可以续签。
	expired := signAt(t, root, "web", after.PublicKey, time.Now().AddDate(0, 0, -400), 365)
	st := openStore(t, root)
	km, err := st.CertKey("web")
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	putCurrent(t, root, "web", expired, store.KeyMaterial{DER: km})
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "web"); code != 1 {
		t.Errorf("过期证书验证应失败，实际 %d", code)
	}
	mustRun(t, root, nil, "cert", "renew", "--root", root, "--cert", "web")
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "web"); code != 0 {
		t.Errorf("续签后验证应通过，实际 %d", code)
	}
}

func readPEMKey(t *testing.T, path string) crypto.Signer {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s 中没有 PEM 私钥", path)
	}
	key, err := pki.ParsePrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signAt 用 dev-issuer 给 pub 签发一张证书，签发时刻为 at。
func signAt(t *testing.T, root, name string, pub crypto.PublicKey, at time.Time, days int) *x509.Certificate {
	t.Helper()
	st := openStore(t, root)
	defer st.Close()
	issuer := loadIssuer(t, st, "dev-issuer")
	cert, der, _, err := pki.Sign(pki.Options{Subject: pki.Subject{CN: name}, SANs: []string{"dns:" + name + ".example.com"}, EKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, Days: days}, issuer, pub, at)
	if err != nil {
		t.Fatal(err)
	}
	_ = der
	return cert
}

func openStore(t *testing.T, root string) *dirstore.Store {
	t.Helper()
	return dirstore.Open(root, dirstore.Options{})
}

func loadIssuer(t *testing.T, st *dirstore.Store, ref string) pki.Issuer {
	t.Helper()
	rec, err := st.CA(ref)
	if err != nil {
		t.Fatal(err)
	}
	der, err := st.CAKey(ref)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.ParsePrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(rec.Current.DER)
	if err != nil {
		t.Fatal(err)
	}
	return pki.Issuer{Cert: cert, Key: key}
}

// putCurrent 把 cert 写为 name 的当前版本，原有版本移入 archive/；key 为空表示沿用原私钥。
func putCurrent(t *testing.T, root, name string, cert *x509.Certificate, key store.KeyMaterial) {
	t.Helper()
	st := openStore(t, root)
	defer st.Close()
	chain, err := os.ReadFile(filepath.Join(root, "issuers", "dev-issuer", "certs", name, name+".chain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := store.InfoFromDER(cert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RenewCert("dev-issuer/"+name, info, key, chain); err != nil {
		t.Fatal(err)
	}
}

func TestCertImportAndFromCert(t *testing.T) {
	root := setup(t)
	// 外部签发的证书：由 dev-issuer 用 pki 包直接签发。
	st := openStore(t, root)
	key, _ := pki.GenerateKey("ecdsa-p256")
	legacy, _, _, err := pki.Sign(pki.Options{Subject: pki.Subject{CN: "legacy"}, SANs: []string{"dns:legacy.example.com"}, EKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, loadIssuer(t, st, "dev-issuer"), key.Public(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	ext := t.TempDir()
	writeCert(t, filepath.Join(ext, "legacy.crt"), legacy.Raw)
	keyDER, _ := pki.MarshalPrivateKey(key)
	if err := os.WriteFile(filepath.Join(ext, "legacy.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(ext, "other.crt")
	writeCert(t, other, readPEM(t, filepath.Join(root, "ca.crt")).Raw)

	// 签发者不匹配时报错且不留下文件。
	if code, _ := run(t, root, nil, "cert", "import", "--root", root, "--issuer", "dev-issuer", "--name", "legacy", "--cert", other); code == 0 || exists(filepath.Join(root, "issuers", "dev-issuer", "certs", "legacy")) {
		t.Error("签发者不匹配时应报错且不留下文件")
	}
	// 导入证书和私钥。
	dir := filepath.Join(root, "issuers", "dev-issuer", "certs", "legacy")
	mustRun(t, root, nil, "cert", "import", "--root", root, "--issuer", "dev-issuer", "--name", "legacy", "--cert", filepath.Join(ext, "legacy.crt"), "--key", filepath.Join(ext, "legacy.key"))
	if rows := listJSON(t, mustRun(t, root, nil, "list", "--root", root, "--json")); findRow(rows, "legacy").Type != "cert" {
		t.Errorf("list 中应出现导入的证书：%v", rows)
	}
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "legacy"); code != 0 {
		t.Errorf("导入的证书验证应通过，实际 %d", code)
	}
	mustRun(t, root, nil, "cert", "renew", "--root", root, "--cert", "legacy")
	if code, _ := run(t, root, nil, "cert", "import", "--root", root, "--issuer", "dev-issuer", "--name", "legacy", "--cert", filepath.Join(ext, "legacy.crt")); code == 0 {
		t.Error("名称已占用时应报错")
	}
	// 导入 CA 证书时报错。
	if code, _ := run(t, root, nil, "cert", "import", "--root", root, "--issuer", "dev-issuer", "--name", "notleaf", "--cert", filepath.Join(root, "ca.crt")); code == 0 {
		t.Error("导入 CA 证书应报错")
	}

	// --from-cert：主题、SAN、密钥用途与模板一致，签发者是指定的 CA。
	tmpl := readPEM(t, filepath.Join(dir, "legacy.crt"))
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--issuer", ".", "--name", "legacy2", "--from-cert", filepath.Join(dir, "legacy.crt"))
	cert := readPEM(t, filepath.Join(root, "certs", "legacy2", "legacy2.crt"))
	if cert.Subject.String() != tmpl.Subject.String() || cert.DNSNames[0] != tmpl.DNSNames[0] || cert.KeyUsage != tmpl.KeyUsage || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("--from-cert 应沿用模板的主题、SAN 和用途：%v %v %v", cert.Subject, cert.DNSNames, cert.ExtKeyUsage)
	}
	if err := cert.CheckSignatureFrom(readPEM(t, filepath.Join(root, "ca.crt"))); err != nil {
		t.Error("--from-cert 应由 --issuer 指定的 CA 签发")
	}
	if exists(filepath.Join(root, "certs", "legacy2", "legacy2.key")) {
		t.Error("没有给出私钥时不应有私钥文件")
	}
	if pki.CheckKeyMatches(key, cert) != nil {
		t.Error("没有给出私钥时应沿用模板的公钥")
	}
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "legacy3", "--from-cert", filepath.Join(dir, "legacy.crt"), "--new-key")
	cert = readPEM(t, filepath.Join(root, "certs", "legacy3", "legacy3.crt"))
	if pki.CheckKeyMatches(key, cert) == nil || !exists(filepath.Join(root, "certs", "legacy3", "legacy3.key")) {
		t.Error("--new-key 时公钥应与模板不同并保存新私钥")
	}
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "legacy3"); code != 0 {
		t.Errorf("legacy3 验证应通过，实际 %d", code)
	}
}

func writeCert(t *testing.T, path string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pki.EncodeCertificatePEM(&x509.Certificate{Raw: der}), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCertCheckAndDelete(t *testing.T) {
	root := setup(t)
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "soon", "--issuer", "dev-issuer", "--days", "10")
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "later", "--issuer", "dev-issuer")
	// 临期时退出码为 1。
	if code, out := run(t, root, nil, "cert", "check", "--root", root, "--within", "30d"); code != 1 || !strings.Contains(out, "soon") || strings.Contains(out, "later") {
		t.Errorf("临期检查应以退出码 1 退出一项，实际 %d：%s", code, out)
	}
	if code, out := run(t, root, nil, "cert", "check", "--root", root, "--within", "1d"); code != 0 || !strings.Contains(out, "没有临期项") {
		t.Errorf("没有临期项时应以退出码 0 退出，实际 %d：%s", code, out)
	}

	// 删除：未吊销的证书先吊销再删除；需要确认。
	dir := filepath.Join(root, "issuers", "dev-issuer", "certs", "soon")
	if code, _ := run(t, root, nil, "cert", "delete", "--root", root, "--cert", "soon"); code == 0 || !exists(dir) {
		t.Error("没有 --yes 时不应删除")
	}
	out := mustRun(t, root, nil, "cert", "delete", "--root", root, "--cert", "soon", "--yes")
	if !strings.Contains(out, "已删除") || exists(dir) {
		t.Errorf("删除后目录应改名：%s", out)
	}
	deleted, _ := filepath.Glob(filepath.Join(root, "issuers", "dev-issuer", "certs", "soon.*.deleted"))
	if len(deleted) != 1 {
		t.Errorf("应留下 soon.<时间>.deleted 目录：%v", deleted)
	}
	if rows := listJSON(t, mustRun(t, root, nil, "list", "--root", root, "--json")); len(findRows(rows, "soon")) != 0 {
		t.Error("list 中不应再出现已删除的证书")
	}
	deletedRows := 0
	for _, r := range listJSON(t, mustRun(t, root, nil, "list", "--root", root, "--include-deleted", "--json")) {
		if strings.HasPrefix(r.Name, "soon.") && r.Status == "deleted" {
			deletedRows++
		}
	}
	if deletedRows != 1 {
		t.Error("list --include-deleted 应以“已删除”状态列出已删除的条目")
	}
	if code, _ := run(t, root, nil, "cert", "verify", "--root", root, "--cert", "soon"); code != 3 {
		t.Error("已删除的证书不应再能验证")
	}
	// 名称可以重新使用。
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "soon", "--issuer", "dev-issuer")
}

func findRows(rows []listRow, name string) []listRow {
	var found []listRow
	for _, r := range rows {
		if r.Name == name {
			found = append(found, r)
		}
	}
	return found
}

func TestNamesAreGloballyUnique(t *testing.T) {
	root := setup(t)
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "web", "--issuer", "dev-issuer")
	// 不同签发者下的同名证书。
	if code, _ := run(t, root, nil, "cert", "issue", "--root", root, "--name", "web", "--issuer", "."); code == 0 {
		t.Error("不同签发者下的同名证书应报错")
	}
	// 与证书同名的中间 CA。
	if code, _ := run(t, root, nil, "ca", "create", "--root", root, "--name", "web"); code == 0 {
		t.Error("与证书同名的中间 CA 应报错")
	}
	// 与中间 CA 同名的证书。
	if code, _ := run(t, root, nil, "cert", "issue", "--root", root, "--name", "dev-issuer", "--issuer", "dev-issuer"); code == 0 {
		t.Error("与中间 CA 同名的证书应报错")
	}
	// 手工造出重名后 list 报错并列出冲突名称。
	if code, out := run(t, root, nil, "list", "--root", root); code != 0 || strings.Contains(out, "冲突") {
		t.Fatalf("正常情况下 list 不应报冲突：%d %s", code, out)
	}
	os.MkdirAll(filepath.Join(root, "certs"), 0755)
	if err := exec.Command("cp", "-r", filepath.Join(root, "issuers", "dev-issuer", "certs", "web"), filepath.Join(root, "certs", "web")).Run(); err != nil {
		t.Fatal(err)
	}
	if code, _ := run(t, root, nil, "list", "--root", root); code == 0 {
		t.Error("重名时 list 应报错")
	}
}

func TestEnvRootRefAndValidityHint(t *testing.T) {
	root := setup(t)
	env := map[string]string{EnvRoot: root}
	mustRun(t, root, env, "cert", "issue", "--name", "web", "--issuer", "dev-issuer")
	if out := mustRun(t, root, env, "cert", "verify", "--cert", "web"); !strings.Contains(out, "验证通过") {
		t.Errorf("只给出环境变量时 --cert 也应按根目录中的引用解析：%s", out)
	}
	if out := mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "cli", "--eku", "client"); strings.Contains(out, "825") {
		t.Errorf("客户端证书不应提示 825 天的限制：%s", out)
	}
	if out := mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "srv"); !strings.Contains(out, "825") {
		t.Errorf("有效期超过 825 天的服务器证书应给出提示：%s", out)
	}
}
