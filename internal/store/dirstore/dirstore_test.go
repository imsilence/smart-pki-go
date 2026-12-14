package dirstore

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crypto/x509/pkix"
	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

var testNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func openTest(t *testing.T) *Store {
	t.Helper()
	return Open(t.TempDir(), Options{})
}

// setupCA 建立根 CA、中间 CA web 和终端证书 server1。
func setupCA(t *testing.T, s *Store) {
	t.Helper()
	root, rootDER, rootKey, err := pki.CreateRoot(pki.Options{Subject: pki.Subject{CN: "Test Root"}}, "ecdsa-p256", testNow)
	if err != nil {
		t.Fatal(err)
	}
	rootKM, _ := pki.MarshalPrivateKey(rootKey)
	if err := s.InitRoot(store.CARecord{Name: "root", Current: mustInfo(t, rootDER)},
		store.KeyMaterial{DER: rootKM}, store.RootConfig{}); err != nil {
		t.Fatal(err)
	}
	webKey, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	_, signed, _, err := pki.Sign(pki.Options{Subject: pki.Subject{CN: "Web CA"}, IsCA: true}, pki.Issuer{Cert: root, Key: rootKey}, webKey.Public(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	webKM, _ := pki.MarshalPrivateKey(webKey)
	if err := s.CreateIntermediate(".", store.CARecord{Name: "web", Current: mustInfo(t, signed)},
		store.KeyMaterial{DER: webKM}, pki.EncodeCertificatePEM(root)); err != nil {
		t.Fatal(err)
	}
	serverKey, _ := pki.GenerateKey("ecdsa-p256")
	csr, err := pki.CreateCSR(serverKey, pki.Subject{CN: "server1"}, []string{"dns:server1.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	serverKM, _ := pki.MarshalPrivateKey(serverKey)
	if err := s.CreatePending(store.PendingRecord{Name: "server1", CSR: csr}, store.KeyMaterial{DER: serverKM}); err != nil {
		t.Fatal(err)
	}
	parsed, err := pki.ParseCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	_, serverDER, _, err := pki.Sign(pki.CSRToOptions(parsed), pki.Issuer{Cert: mustCert(t, signed), Key: webKey}, parsed.PublicKey, testNow)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pki.EncodeCertificatePEM(mustCert(t, signed)), pki.EncodeCertificatePEM(root)...)
	if err := s.IssueCert("web", store.CertRecord{Name: "server1", Current: mustInfo(t, serverDER)},
		store.KeyMaterial{}, chain, true); err != nil {
		t.Fatal(err)
	}
}

func mustInfo(t *testing.T, der []byte) store.CertInfo {
	t.Helper()
	info, err := store.InfoFromDER(der)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func mustCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("应能读取 %s：%v", path, err)
	}
	return data
}

func TestLayout(t *testing.T) {
	s := openTest(t)
	setupCA(t, s)
	for _, p := range []string{
		"config.json", "ca.crt", "ca.key", "ca.key.enc", "ca.pass", "ca-bundle.pem",
		"issuers/web/ca.crt", "issuers/web/ca.chain.pem",
		"issuers/web/certs/server1/server1.crt", "issuers/web/certs/server1/server1.key",
		"issuers/web/certs/server1/server1.chain.pem", "issuers/web/certs/server1/server1.fullchain.pem",
	} {
		if !fileExists(filepath.Join(s.root, p)) {
			t.Errorf("文件 %s 应存在", p)
		}
	}
	if fileExists(filepath.Join(s.root, "csr/server1")) {
		t.Error("签发后 csr/server1/ 应被删除")
	}
	for _, p := range []string{"config.json", "ca.crt", "ca-bundle.pem", "issuers/web/ca.crt", "issuers/web/certs/server1/server1.crt"} {
		if mode := mustStat(t, filepath.Join(s.root, p)).Mode().Perm(); mode != 0644 {
			t.Errorf("%s 的权限应为 0644，实际 %o", p, mode)
		}
	}
	for _, p := range []string{"ca.key", "ca.key.enc", "ca.pass", "issuers/web/ca.key"} {
		if mode := mustStat(t, filepath.Join(s.root, p)).Mode().Perm(); mode != 0600 {
			t.Errorf("%s 的权限应为 0600，实际 %o", p, mode)
		}
	}

	cas, err := s.CAs()
	if err != nil || len(cas) != 2 {
		t.Fatalf("CAs 应返回 2 个，实际 %d（%v）", len(cas), err)
	}
	if cas[0].Ref != "." || cas[1].Ref != "web" || !cas[1].HasKey || cas[1].Protected {
		t.Errorf("CA 记录不正确：%+v %+v", cas[0], cas[1])
	}
	certs, err := s.Certs()
	if err != nil || len(certs) != 1 {
		t.Fatalf("Certs 应返回 1 个，实际 %d（%v）", len(certs), err)
	}
	if certs[0].Issuer != "web" || certs[0].Ref != "web/server1" || !certs[0].HasCurrent() {
		t.Errorf("证书记录不正确：%+v", certs[0])
	}
	if _, err := s.Cert("server1"); err != nil {
		t.Errorf("应能按名称读取证书：%v", err)
	}
	full := mustRead(t, filepath.Join(s.root, "issuers/web/certs/server1/server1.fullchain.pem"))
	if certs, _ := pki.ParseCertificates(full); len(certs) != 3 {
		t.Errorf("fullchain 应包含 3 张证书，实际 %d", len(certs))
	}
	bundle := mustRead(t, filepath.Join(s.root, "ca-bundle.pem"))
	if certs, _ := pki.ParseCertificates(bundle); len(certs) != 2 {
		t.Errorf("ca-bundle 应包含根证书和中间 CA 证书，实际 %d 张", len(certs))
	}
	if len(s.index.deleted) != 0 {
		t.Errorf("不应有已删除条目")
	}
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestRenew(t *testing.T) {
	t.Run("CA", func(t *testing.T) {
		s := openTest(t)
		setupCA(t, s)
		web, _ := s.CA("web")
		oldSerial := serialHex(web.Current.Serial)
		root, _ := s.CA(".")
		newKey, _ := pki.GenerateKey("ecdsa-p256")
		rootKeyDER, err := s.CAKey(".")
		if err != nil {
			t.Fatal(err)
		}
		rootKey, _ := pki.ParsePrivateKey(rootKeyDER)
		newCert, newDER, _, err := pki.Sign(pki.Options{Subject: pki.Subject{CN: "Web CA"}, IsCA: true},
			pki.Issuer{Cert: mustCert(t, root.Current.DER), Key: rootKey}, newKey.Public(), testNow)
		if err != nil {
			t.Fatal(err)
		}
		newKM, _ := pki.MarshalPrivateKey(newKey)
		chain := append(pki.EncodeCertificatePEM(newCert), pki.EncodeCertificatePEM(mustCert(t, root.Current.DER))...)
		if err := s.RenewCA("web", mustInfo(t, newDER), store.KeyMaterial{DER: newKM}, map[string][]byte{"server1": chain}); err != nil {
			t.Fatal(err)
		}
		web, _ = s.CA("web")
		if serialHex(web.Current.Serial) != serialHex(newCert.SerialNumber) || len(web.Versions) != 1 || serialHex(web.Versions[0].Serial) != oldSerial {
			t.Errorf("续签后应保留历史版本：%+v", web)
		}
		if !fileExists(filepath.Join(s.root, "issuers/web/archive", oldSerial+".crt")) || !fileExists(filepath.Join(s.root, "issuers/web/archive", oldSerial+".key")) {
			t.Error("旧版本的证书和私钥应在 archive/ 中")
		}
		full := mustRead(t, filepath.Join(s.root, "issuers/web/certs/server1/server1.fullchain.pem"))
		if certs, _ := pki.ParseCertificates(full); len(certs) != 3 || certs[1].SerialNumber.Cmp(newCert.SerialNumber) != 0 {
			t.Errorf("续签 CA 后 server1 的链应更新为新中间 CA：%d 张", len(certs))
		}
		if data := mustRead(t, filepath.Join(s.root, "ca-bundle.pem")); bytes.Count(data, []byte("BEGIN CERTIFICATE")) != 3 {
			t.Error("ca-bundle 应包含根证书、新中间 CA 和旧中间 CA")
		}
	})

	t.Run("证书", func(t *testing.T) {
		s := openTest(t)
		setupCA(t, s)
		cert, _ := s.Cert("server1")
		oldSerial := serialHex(cert.Current.Serial)
		key, _ := pki.GenerateKey("ecdsa-p256")
		km, _ := pki.MarshalPrivateKey(key)
		der := signLeaf(t, s, key)
		if err := s.RenewCert("server1", mustInfo(t, der), store.KeyMaterial{DER: km}, nil); err != nil {
			t.Fatal(err)
		}
		cert, _ = s.Cert("server1")
		if len(cert.Versions) != 1 || serialHex(cert.Versions[0].Serial) != oldSerial || cert.Versions[0].Serial.Cmp(cert.Current.Serial) == 0 {
			t.Error("续签后应有历史版本且当前版本更新")
		}
		archive := filepath.Join(s.root, "issuers/web/certs/server1/archive")
		for _, name := range []string{oldSerial + ".crt", oldSerial + ".key"} {
			if !fileExists(filepath.Join(archive, name)) {
				t.Errorf("archive/%s 应存在", name)
			}
		}
		if fileExists(filepath.Join(archive, oldSerial+".key.enc")) {
			t.Error("有明文私钥时不应保留加密私钥")
		}
		if fileExists(filepath.Join(s.root, "issuers/web/certs/server1/server1.chain.pem")) {
			t.Error("链为空时应删除链文件")
		}
	})
}

// signLeaf 用中间 CA web 签发 server1 的新版本。
func signLeaf(t *testing.T, s *Store, key crypto.Signer) []byte {
	t.Helper()
	web, _ := s.CA("web")
	webKey, err := s.CAKey("web")
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := pki.ParsePrivateKey(webKey)
	_, der, _, err := pki.Sign(pki.Options{Subject: pki.Subject{CN: "server1"}, SANs: []string{"dns:server1.example.com"}},
		pki.Issuer{Cert: mustCert(t, web.Current.DER), Key: signer}, key.Public(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestDelete(t *testing.T) {
	s := openTest(t)
	setupCA(t, s)
	if err := s.MarkDeleted("server1", "20261213T120000Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Cert("server1"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("删除后读取证书应返回 ErrNotFound，实际 %v", err)
	}
	deleted, err := s.Deleted()
	if err != nil || len(deleted) != 1 || !strings.HasPrefix(deleted[0].Name, "server1.") || deleted[0].CN != "server1" {
		t.Fatalf("Deleted 应返回 server1，实际 %+v（%v）", deleted, err)
	}
	// 删除后名称可以重新使用。
	key, _ := pki.GenerateKey("ecdsa-p256")
	csr, err := pki.CreateCSR(key, pki.Subject{CN: "server1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePending(store.PendingRecord{Name: "server1", CSR: csr}, store.KeyMaterial{}); err != nil {
		t.Errorf("删除后名称应可重新使用：%v", err)
	}
	if err := s.MarkDeleted(".", "x"); err == nil {
		t.Error("根 CA 不能删除")
	}
	if err := s.MarkDeleted("no-such", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("删除不存在的条目应返回 ErrNotFound，实际 %v", err)
	}
}

func TestDuplicate(t *testing.T) {
	s := openTest(t)
	setupCA(t, s)
	// 在另一个中间 CA 下放入同名证书，模拟重名冲突。
	if err := s.CreateIntermediate(".", store.CARecord{Name: "other", Current: mustInfo(t, readPEM(t, filepath.Join(s.root, "ca.crt")))},
		store.KeyMaterial{}, nil); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(s.root, "issuers/web/certs/server1")
	dst := filepath.Join(s.root, "issuers/other/certs/server1")
	os.MkdirAll(dst, 0755)
	for _, name := range []string{"server1.crt"} {
		if err := os.Link(filepath.Join(src, name), filepath.Join(dst, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Cert("server1"); err == nil || !strings.Contains(err.Error(), "server1") {
		t.Errorf("存在重名条目时应报错并指出名称，实际 %v", err)
	}
}

func mustRootKey(t *testing.T) []byte {
	t.Helper()
	_, _, key, err := pki.CreateRoot(pki.Options{Subject: pki.Subject{CN: "K"}}, "ecdsa-p256", testNow)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := pki.MarshalPrivateKey(key)
	return der
}

// openssl 运行 openssl 命令，失败时使测试失败。
func openssl(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("openssl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openssl %s 失败：%v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func readPEM(t *testing.T, path string) []byte {
	t.Helper()
	der, err := readPEMFirst(path)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// 工具写出的加密私钥必须能被 openssl 打开，openssl 写出的也必须能被工具解开。
func TestEncryptedKeyIsStandard(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("环境中没有 openssl")
	}
	der := mustRootKey(t)
	pass := "口令-pass"
	enc, err := EncryptKey(der, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath, passPath := filepath.Join(dir, "k.enc"), filepath.Join(dir, "pass")
	if err := os.WriteFile(keyPath, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passPath, []byte(pass), 0o600); err != nil {
		t.Fatal(err)
	}
	out := openssl(t, "pkey", "-in", keyPath, "-passin", "file:"+passPath)
	if !strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("openssl pkey 输出不符合预期：%s", out)
	}

	// 早期版本把 PBES2 的参数错误地包在 [0] 里，这种文件也要能解开。
	got, err := DecryptKey(oldFormatKey(t, enc), []byte(pass))
	if err != nil || !bytes.Equal(got, der) {
		t.Fatalf("解开旧格式的加密私钥：%v", err)
	}
}

type (
	oldAlgo struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"explicit,tag:0"`
	}
	oldPBKDF2 struct {
		Salt       []byte
		Iterations int
		PRF        pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
	}
	// 旧版本的 PBKDF2 参数
	oldPBES2 struct {
		KDF oldAlgo          `asn1:"explicit,tag:0"`
		Enc encryptionScheme `asn1:"explicit,tag:1"`
	}
	oldInfo struct {
		Algo          oldAlgo
		EncryptedData []byte
	}
)

// oldFormatKey 按早期版本的写法重新编码加密私钥：算法参数带 [0]、[1] 标签。
func oldFormatKey(t *testing.T, pemBytes []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	var info encryptedPrivateKeyInfo
	if _, err := asn1.Unmarshal(block.Bytes, &info); err != nil {
		t.Fatal(err)
	}
	var params pbes2Params
	if _, err := asn1.Unmarshal(info.Algo.Parameters.FullBytes, &params); err != nil {
		t.Fatal(err)
	}
	var kdf pbkdf2Params
	if _, err := asn1.Unmarshal(params.KDF.Parameters.FullBytes, &kdf); err != nil {
		t.Fatal(err)
	}
	p := oldPBES2{KDF: oldAlgo{oidPBKDF2, rawValue(mustMarshal(t, kdf))}, Enc: params.Enc}
	old := oldInfo{Algo: oldAlgo{oidPBES2, rawValue(mustMarshal(t, p))}, EncryptedData: info.EncryptedData}
	der, err := asn1.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
