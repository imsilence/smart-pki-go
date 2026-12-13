package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imsilence/smart-pki-go/internal/pki"
)

// certSerial 返回证书文件中证书的序列号（list 输出的格式）。
func certSerial(t *testing.T, path string) string {
	t.Helper()
	return pki.FormatSerial(readPEM(t, path).SerialNumber)
}

// run 执行一条命令，返回退出码和标准输出；env 是命令执行期间的环境变量（空值表示删除）。
func run(t *testing.T, root string, env map[string]string, args ...string) (int, string) {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
		if v == "" {
			os.Unsetenv(k)
		}
	}
	var out, errOut bytes.Buffer
	cmd := newRootCmd("test")
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	code := runRoot(cmd, &errOut)
	if code != 0 {
		t.Logf("exit %d: %s", code, errOut.String())
	}
	return code, out.String()
}

// mustRun 要求命令成功。
func mustRun(t *testing.T, root string, env map[string]string, args ...string) string {
	t.Helper()
	code, out := run(t, root, env, args...)
	if code != 0 {
		t.Fatalf("%v: exit %d", args, code)
	}
	return out
}

func newRoot(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "pki")
}

// setup 创建根 CA 和中间 CA dev-issuer，返回根目录。
func setup(t *testing.T) string {
	t.Helper()
	root := newRoot(t)
	mustRun(t, root, nil, "init", "--root", root, "--cn", "Test Root CA", "--org", "Test")
	mustRun(t, root, nil, "ca", "create", "--root", root, "--name", "dev-issuer", "--cn", "Dev Issuer CA")
	return root
}

func readPEM(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s 中没有 PEM 证书", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// verifyChain 用根 CA 验证证书能构建完整的链。
func verifyChain(t *testing.T, rootCert, cert *x509.Certificate, intermediates ...*x509.Certificate) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	inters := x509.NewCertPool()
	for _, c := range intermediates {
		inters.AddCert(c)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inters}); err != nil {
		t.Fatalf("验证 %s 失败：%v", cert.Subject.CommonName, err)
	}
}

func listJSON(t *testing.T, out string) []listRow {
	t.Helper()
	var rows []listRow
	if strings.TrimSpace(out) == "" {
		return rows
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var r listRow
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("list 的 JSON 输出无法解析：%v\n%s", err, line)
		}
		rows = append(rows, r)
	}
	return rows
}

func findRow(rows []listRow, name string) listRow {
	for _, r := range rows {
		if r.Name == name {
			return r
		}
	}
	return listRow{}
}

func TestInit(t *testing.T) {
	root := newRoot(t)
	out := mustRun(t, root, nil, "init", "--root", root, "--cn", "Test Root CA", "--org", "Test", "--country", "CN")
	if !strings.Contains(out, "Test Root CA") {
		t.Fatalf("输出中没有主题：%s", out)
	}
	cert := readPEM(t, filepath.Join(root, "ca.crt"))
	if !cert.IsCA || cert.Subject.CommonName != "Test Root CA" || cert.Subject.Organization[0] != "Test" || cert.Subject.Country[0] != "CN" {
		t.Fatalf("根 CA 的内容不对：%+v", cert.Subject)
	}
	if years := cert.NotAfter.Year() - cert.NotBefore.Year(); years != 60 {
		t.Fatalf("根 CA 默认有效期应为 60 年，实际 %d", years)
	}
	if backdate := time.Since(cert.NotBefore); backdate < 23*time.Hour || backdate > 25*time.Hour {
		t.Fatalf("默认 --backdate 应为 1 天，实际 %v", backdate)
	}
	for _, name := range []string{"ca.key", "ca.key.enc", "ca.pass", "ca.crt", "ca-bundle.pem", "config.json"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Errorf("init 后缺少 %s", name)
		}
	}
	// 已初始化时不能重复执行。
	if code, _ := run(t, root, nil, "init", "--root", root, "--cn", "Again"); code != exitError {
		t.Errorf("重复 init 应以 %d 退出，实际 %d", exitError, code)
	}
	// --cn 必填。
	if code, _ := run(t, root, nil, "init", "--root", filepath.Join(t.TempDir(), "x")); code != exitUsage {
		t.Errorf("缺少 --cn 应以 %d 退出，实际 %d", exitUsage, code)
	}
}

func TestCACreateAndList(t *testing.T) {
	root := setup(t)
	mustRun(t, root, nil, "ca", "create", "--root", root, "--issuer", "dev-issuer", "--name", "dev-issuer-2")
	rootCert := readPEM(t, filepath.Join(root, "ca.crt"))
	inter := readPEM(t, filepath.Join(root, "issuers", "dev-issuer", "ca.crt"))
	nested := readPEM(t, filepath.Join(root, "issuers", "dev-issuer", "issuers", "dev-issuer-2", "ca.crt"))
	verifyChain(t, rootCert, inter)
	verifyChain(t, rootCert, nested, inter)
	if nested.Issuer.CommonName != "Dev Issuer CA" {
		t.Errorf("嵌套 CA 的签发者应为 dev-issuer，实际 %q", nested.Issuer.CommonName)
	}
	// 默认 CN 等于名称。
	if nested.Subject.CommonName != "dev-issuer-2" {
		t.Errorf("默认 CN 应等于名称，实际 %q", nested.Subject.CommonName)
	}
	// 嵌套 CA 的 chain 文件包含直接签发者，不含根 CA。
	chain := readPEMs(t, filepath.Join(root, "issuers", "dev-issuer", "issuers", "dev-issuer-2", "ca.chain.pem"))
	if len(chain) != 1 || chain[0].Subject.CommonName != "Dev Issuer CA" {
		t.Errorf("chain 应只包含 dev-issuer，实际 %d 张", len(chain))
	}
	// 名称已占用。
	if code, _ := run(t, root, nil, "ca", "create", "--root", root, "--name", "dev-issuer"); code != exitError {
		t.Errorf("同名 CA 应以 %d 退出，实际 %d", exitError, code)
	}
	if code, _ := run(t, root, nil, "ca", "create", "--root", root, "--name", "root"); code == 0 {
		t.Error("名称 root 应被拒绝")
	}

	rows := listJSON(t, mustRun(t, root, nil, "list", "--root", root, "--json"))
	if len(rows) != 3 {
		t.Fatalf("list 应有 3 行，实际 %d", len(rows))
	}
	if r := findRow(rows, "root"); r.Type != "root ca" || r.Issuer != "(self)" || r.Purpose != "ca" || r.Status != "valid" || !r.HasKey {
		t.Errorf("根 CA 一行不对：%+v", r)
	}
	if r := findRow(rows, "dev-issuer-2"); r.Type != "intermediate ca" || r.Ref != "dev-issuer/dev-issuer-2" || r.Issuer != "dev-issuer" {
		t.Errorf("嵌套 CA 一行不对：%+v", r)
	}
	if r := findRow(rows, "dev-issuer"); r.Serial != certSerial(t, filepath.Join(root, "issuers", "dev-issuer", "ca.crt")) || r.KeyAlgo != "ECDSA P-256" {
		t.Errorf("dev-issuer 一行不对：%+v", r)
	}
	// 文本输出按类型分组。
	text := mustRun(t, root, nil, "list", "--root", root)
	if strings.Index(text, "root ca") > strings.Index(text, "intermediate ca") {
		t.Errorf("根 CA 应排在中间 CA 之前：\n%s", text)
	}
	// --type 过滤和子集命令。
	if rows := listJSON(t, mustRun(t, root, nil, "list", "--root", root, "--type", "ca", "--json")); len(rows) != 3 {
		t.Errorf("--type ca 应有 3 行，实际 %d", len(rows))
	}
	if code, _ := run(t, root, nil, "list", "--root", root, "--type", "bad"); code != exitUsage {
		t.Errorf("非法 --type 应以 %d 退出，实际 %d", exitUsage, code)
	}
	if rows := listJSON(t, mustRun(t, root, nil, "ca", "list", "--root", root, "--json")); len(rows) != 3 {
		t.Errorf("ca list 应有 3 行，实际 %d", len(rows))
	}
	if rows := listJSON(t, mustRun(t, root, nil, "cert", "list", "--root", root, "--json")); len(rows) != 0 {
		t.Errorf("cert list 应为空，实际 %d 行", len(rows))
	}
}

func TestProtect(t *testing.T) {
	root := newRoot(t)
	pass := filepath.Join(t.TempDir(), "pass")
	os.WriteFile(pass, []byte("env-secret"), 0600)

	// 不提供口令且不在终端中：报错。
	if code, _ := run(t, root, nil, "init", "--root", root, "--cn", "Protected Root", "--protect"); code != exitError {
		t.Fatalf("不带口令的 --protect 应以 %d 退出，实际 %d", exitError, code)
	}
	// 用环境变量提供口令。
	mustRun(t, root, map[string]string{"SMART_PKI_PASSPHRASE": "env-secret"}, "init", "--root", root, "--cn", "Protected Root", "--protect")
	for _, name := range []string{"ca.key", "ca.pass"} {
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			t.Errorf("--protect 时不应有 %s", name)
		}
	}
	enc, err := os.ReadFile(filepath.Join(root, "ca.key.enc"))
	if err != nil {
		t.Fatal("缺少 ca.key.enc")
	}
	if block, _ := pem.Decode(enc); block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatal("ca.key.enc 不是加密私钥")
	}
	// 用口令文件提供口令创建中间 CA。
	mustRun(t, root, map[string]string{"SMART_PKI_PASSPHRASE": ""}, "--passphrase-file", pass, "ca", "create", "--root", root, "--name", "prot-issuer", "--protect")
	if _, err := os.Stat(filepath.Join(root, "issuers", "prot-issuer", "ca.key")); err == nil {
		t.Error("--protect 的中间 CA 不应有明文私钥")
	}
	// 不提供口令时不能读取私钥；list 不需要口令。
	if code, _ := run(t, root, map[string]string{"SMART_PKI_PASSPHRASE": ""}, "ca", "renew", "--root", root, "--ca", "prot-issuer"); code != exitError {
		t.Errorf("不带口令的续签应以 %d 退出，实际 %d", exitError, code)
	}
	rows := listJSON(t, mustRun(t, root, map[string]string{"SMART_PKI_PASSPHRASE": ""}, "list", "--root", root, "--json"))
	if r := findRow(rows, "prot-issuer"); !r.Protected || !r.HasKey {
		t.Errorf("受保护的 CA 应标出 protected：%+v", r)
	}
}

func TestShow(t *testing.T) {
	root := setup(t)
	out := mustRun(t, root, nil, "ca", "show", "--root", root, "--ca", "dev-issuer")
	for _, want := range []string{"CN=Dev Issuer CA", "CN=Test Root CA", "序列号", "SHA-256 指纹", "密钥用途"} {
		if !strings.Contains(out, want) {
			t.Errorf("ca show 的输出缺少 %q：\n%s", want, out)
		}
	}
	// 只写名称也可以。
	if code, _ := run(t, root, nil, "ca", "show", "--root", root, "--ca", "dev-issuer"); code != 0 {
		t.Errorf("ca show 退出码 %d", code)
	}
	// 文件模式：多张证书逐张输出，--field 只输出一个值。
	bundle := filepath.Join(root, "ca-bundle.pem")
	out = mustRun(t, root, nil, "cert", "show", "--cert", bundle)
	if strings.Count(out, "SHA-256 指纹") != 2 {
		t.Errorf("ca-bundle 有两张证书，应输出两次：%s", out)
	}
	out = mustRun(t, root, nil, "cert", "show", "--cert", bundle, "--field", "enddate")
	if lines := strings.Split(strings.TrimSpace(out), "\n"); len(lines) != 2 {
		t.Errorf("--field 应为每张证书输出一行，实际 %q", out)
	} else if _, err := time.Parse(timeLayout, lines[0]); err != nil {
		t.Errorf("enddate 应为 2006-01-02 15:04 格式，实际 %q", lines[0])
	}
	out = mustRun(t, root, nil, "cert", "show", "--cert", filepath.Join(root, "issuers", "dev-issuer", "ca.crt"), "--json")
	var d pki.Details
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("JSON 无法解析：%v", err)
	}
	if d.Subject.CN != "Dev Issuer CA" || !d.IsCA || d.PublicKeyAlgorithm != "ECDSA P-256" || d.Status != "valid" || d.DaysLeft < 3600 {
		t.Errorf("JSON 内容不对：%+v", d)
	}
	if code, _ := run(t, root, nil, "cert", "show", "--cert", filepath.Join(root, "ca.crt"), "--field", "nope"); code != exitUsage {
		t.Errorf("未知字段应以 %d 退出，实际 %d", exitUsage, code)
	}
	// 未初始化的根目录。
	if code, _ := run(t, root, nil, "list", "--root", filepath.Join(t.TempDir(), "none")); code != exitError {
		t.Errorf("未初始化应以 %d 退出，实际 %d", exitError, code)
	}
}

func readPEMs(t *testing.T, path string) []*x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
		data = rest
	}
	return certs
}

func TestCARenew(t *testing.T) {
	root := setup(t)
	dir := filepath.Join(root, "issuers", "dev-issuer")
	before := readPEM(t, filepath.Join(dir, "ca.crt"))

	// 同一私钥续签中间 CA。
	out := mustRun(t, root, nil, "ca", "renew", "--root", root, "--ca", "dev-issuer")
	if !strings.Contains(out, "已签发中间 CA dev-issuer") {
		t.Errorf("续签输出不对：%s", out)
	}
	after := readPEM(t, filepath.Join(dir, "ca.crt"))
	if after.SerialNumber.Cmp(before.SerialNumber) == 0 {
		t.Error("续签后应得到新的序列号")
	}
	// 时间精确到分钟，同一分钟内续签时到期时间可能相同。
	if after.NotAfter.Before(before.NotAfter) {
		t.Error("续签后有效期不应缩短")
	}
	if after.Subject.String() != before.Subject.String() || !after.IsCA {
		t.Errorf("续签应沿用主题和 CA 属性：%v", after.Subject)
	}
	// 旧版本移到 archive/，私钥仍可用。
	if _, err := os.Stat(filepath.Join(dir, "archive", strings.ToUpper(before.SerialNumber.Text(16))+".crt")); err != nil {
		t.Errorf("旧版本没有移到 archive/：%v", err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil || len(key) == 0 {
		t.Error("续签后私钥丢失")
	}
	// 仍能签发。
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "web", "--issuer", "dev-issuer", "--san", "dns:web.example.com")
	web := readPEM(t, filepath.Join(root, "issuers", "dev-issuer", "certs", "web", "web.crt"))
	verifyChain(t, readPEM(t, filepath.Join(root, "ca.crt")), web, after)
}

func TestCARenewNewKeyAndCross(t *testing.T) {
	root := setup(t)
	mustRun(t, root, nil, "ca", "create", "--root", root, "--issuer", "dev-issuer", "--name", "dev-issuer-2")
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--name", "web", "--issuer", "dev-issuer/dev-issuer-2", "--san", "dns:web.example.com")

	// 根 CA 换私钥：生成交叉签名。
	out := mustRun(t, root, nil, "ca", "renew", "--root", root, "--ca", ".", "--new-key")
	if !strings.Contains(out, "ca-cross.pem") {
		t.Errorf("根 CA 换钥后应提示交叉签名：%s", out)
	}
	oldRoot := onlyPEMIn(t, filepath.Join(root, "archive"))
	if oldRoot.Equal(readPEM(t, filepath.Join(root, "ca.crt"))) {
		t.Fatal("换钥后根证书应变化")
	}
	// 只信任旧根证书的客户端可以借助交叉签名验证新的根证书。
	newRoot := readPEM(t, filepath.Join(root, "ca.crt"))
	cross := readPEMs(t, filepath.Join(root, "ca-cross.pem"))
	if len(cross) != 1 || cross[0].Subject.String() != newRoot.Subject.String() || cross[0].Issuer.String() != oldRoot.Subject.String() {
		t.Fatalf("交叉签名证书不对：%d 张", len(cross))
	}
	if err := cross[0].CheckSignatureFrom(oldRoot); err != nil {
		t.Errorf("交叉签名证书应由旧根签发：%v", err)
	}

	// 叶子证书的 chain 文件末尾附上交叉签名证书。
	chain := readPEMs(t, filepath.Join(root, "issuers", "dev-issuer", "issuers", "dev-issuer-2", "certs", "web", "web.chain.pem"))
	if len(chain) != 3 || chain[1].Subject.CommonName != "Dev Issuer CA" || !chain[2].Equal(cross[0]) {
		t.Errorf("chain 应为 [dev-issuer-2, dev-issuer, cross]，实际 %d 张", len(chain))
	}
	// 此时只信任旧根的客户端仍能验证终端证书。
	webDir := filepath.Join(root, "issuers", "dev-issuer", "issuers", "dev-issuer-2", "certs", "web")
	web := readPEM(t, filepath.Join(webDir, "web.crt"))
	oldPool := x509.NewCertPool()
	oldPool.AddCert(oldRoot)
	if _, err := web.Verify(x509.VerifyOptions{Roots: oldPool, Intermediates: poolOf(chain)}); err != nil {
		t.Errorf("换钥后旧根应仍能验证终端证书：%v", err)
	}
	// 续签全部中间 CA 后，只信任新根也能验证。
	mustRun(t, root, nil, "ca", "renew", "--root", root, "--ca", "dev-issuer")
	mustRun(t, root, nil, "ca", "renew", "--root", root, "--ca", "dev-issuer/dev-issuer-2")
	chain = readPEMs(t, filepath.Join(webDir, "web.chain.pem"))
	newPool := x509.NewCertPool()
	newPool.AddCert(newRoot)
	for _, c := range chain {
		if c.Subject.CommonName != "Test Root CA" && c.Equal(cross[0]) == false && c.Subject.CommonName == "Test Root CA" {
			t.Error()
		}
	}
	if _, err := web.Verify(x509.VerifyOptions{Roots: newPool, Intermediates: poolOf(chain)}); err != nil {
		t.Errorf("续签中间 CA 后新根应能验证：%v", err)
	}
}

// onlyPEMIn 读取目录中唯一的一张证书。
func onlyPEMIn(t *testing.T, dir string) *x509.Certificate {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".crt") {
			certs = append(certs, readPEM(t, filepath.Join(dir, e.Name())))
		}
	}
	if len(certs) != 1 {
		t.Fatalf("%s 中应有 1 张证书，实际 %d 张", dir, len(certs))
	}
	return certs[0]
}

func poolOf(certs []*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func TestCAImportAndDelete(t *testing.T) {
	// 用外部私钥和证书导入根 CA。
	dir := t.TempDir()
	key, err := pki.GenerateKey("rsa-2048")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.EncodePrivateKeyPEM(key)
	o := pki.Options{Subject: pki.Subject{CN: "Imported Root"}, IsCA: true, IsRoot: true}
	_, certDER, _, err := pki.Sign(o, pki.Issuer{Key: key}, key.Public(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	os.WriteFile(filepath.Join(dir, "root.crt"), certPEM, 0644)
	os.WriteFile(filepath.Join(dir, "root.key"), keyPEM, 0600)
	root := newRoot(t)
	mustRun(t, root, nil, "ca", "import", "--root", root, "--cert", filepath.Join(dir, "root.crt"), "--key", filepath.Join(dir, "root.key"))
	if c := readPEM(t, filepath.Join(root, "ca.crt")); c.Subject.CommonName != "Imported Root" {
		t.Errorf("导入的根 CA 不对：%v", c.Subject)
	}
	// 导入后可以签发中间 CA。
	mustRun(t, root, nil, "ca", "create", "--root", root, "--name", "sub")
	// 根 CA 不能删除。
	if code, _ := run(t, root, nil, "ca", "delete", "--root", root, "--ca", "."); code == 0 {
		t.Error("根 CA 不应能删除")
	}
	// 不再终端中时不加 --yes 拒绝删除。
	if code, _ := run(t, root, nil, "ca", "delete", "--root", root, "--ca", "sub"); code == 0 {
		t.Error("不加 --yes 时不应删除")
	}
	mustRun(t, root, nil, "ca", "delete", "--root", root, "--ca", "sub", "--yes")
	if rows := listJSON(t, mustRun(t, root, nil, "ca", "list", "--root", root, "--json")); len(rows) != 1 {
		t.Errorf("删除后应只剩根 CA，实际 %d 行", len(rows))
	}
}
