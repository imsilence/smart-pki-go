package export

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pavlo-v-chernykh/keystore-go/v4"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/imsilence/smart-pki-go/internal/pki"
)

var testNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

// material 生成根 CA、中间 CA 和终端证书，返回终端证书的私钥 DER 和证书链 DER。
func material(t *testing.T) (keyDER []byte, chain [][]byte) {
	t.Helper()
	root, rootDER, rootKey, err := pki.CreateRoot(pki.Options{Subject: pki.Subject{CN: "Export Test Root"}}, "ecdsa-p256", testNow)
	if err != nil {
		t.Fatal(err)
	}
	interKey, _ := pki.GenerateKey("ecdsa-p256")
	_, interDER, _, err := pki.Sign(pki.Options{Subject: pki.Subject{CN: "Export Test Intermediate"}, IsCA: true},
		pki.Issuer{Cert: root, Key: rootKey}, interKey.Public(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(interDER)
	leafKey, _ := pki.GenerateKey("rsa-2048")
	_, leafDER, _, err := pki.Sign(pki.Options{Subject: pki.Subject{CN: "server1"}, SANs: []string{"dns:server1.example.com"}},
		pki.Issuer{Cert: inter, Key: interKey}, leafKey.Public(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ = pki.MarshalPrivateKey(leafKey)
	return keyDER, [][]byte{leafDER, interDER, rootDER}
}

func TestP12(t *testing.T) {
	keyDER, chain := material(t)
	for _, legacy := range []bool{false, true} {
		data, err := P12(keyDER, chain[:2], []byte("export-pass"), legacy) // 证书链不含根 CA
		if err != nil {
			t.Fatal(err)
		}
		key, cert, caCerts, err := pkcs12.DecodeChain(data, "export-pass")
		if err != nil {
			t.Fatalf("legacy=%v：应能读回，实际 %v", legacy, err)
		}
		if !bytes.Equal(cert.Raw, chain[0]) || len(caCerts) != 1 || !bytes.Equal(caCerts[0].Raw, chain[1]) {
			t.Errorf("legacy=%v：证书链不正确", legacy)
		}
		if got, err := x509.MarshalPKCS8PrivateKey(key); err != nil || !bytes.Equal(got, keyDER) {
			t.Errorf("legacy=%v：私钥不正确（%v）", legacy, err)
		}
		if _, _, _, err := pkcs12.DecodeChain(data, "wrong"); err == nil {
			t.Errorf("legacy=%v：口令错误时应失败", legacy)
		}
		if !legacy { // 新版 OpenSSL 的默认安装不支持 RC2-40，不检查 legacy 格式
			if out := openssl(t, "pkcs12", "-in", writeTemp(t, data), "-passin", "pass:export-pass", "-nokeys", "-info"); !strings.Contains(out, "server1") {
				t.Errorf("openssl 应能读取，输出：%s", out)
			}
		}
	}
	if _, err := P12(nil, chain, []byte("export-pass"), false); !errors.Is(err, ErrNoKey) {
		t.Errorf("没有私钥时应返回 ErrNoKey，实际 %v", err)
	}
}

func TestP12TrustStore(t *testing.T) {
	_, chain := material(t)
	entries := []TrustEntry{}
	for _, der := range chain[1:] {
		c, _ := x509.ParseCertificate(der)
		entries = append(entries, TrustEntry{Alias: c.Subject.CommonName, Cert: c})
	}
	for _, legacy := range []bool{false, true} {
		data, err := P12TrustStore(entries, []byte("export-pass"), legacy)
		if err != nil {
			t.Fatal(err)
		}
		certs, err := pkcs12.DecodeTrustStore(data, "export-pass")
		if err != nil || len(certs) != 2 {
			t.Fatalf("legacy=%v：应能读回 2 张证书，实际 %d（%v）", legacy, len(certs), err)
		}
		if !legacy {
			if out := openssl(t, "pkcs12", "-in", writeTemp(t, data), "-passin", "pass:export-pass", "-nokeys"); !strings.Contains(out, "Export Test Root") {
				t.Errorf("openssl 应能读取信任库，输出：%s", out)
			}
		}
	}
}

func TestJKS(t *testing.T) {
	keyDER, chain := material(t)
	data, err := JKS("server1", keyDER, chain[:2], []byte("secret"), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if magic := binary.BigEndian.Uint32(data); magic != 0xFEEDFEED {
		t.Errorf("不是 JKS 格式：%x", magic)
	}
	ks := keystore.New()
	if err := ks.Load(bytes.NewReader(data), []byte("secret")); err != nil {
		t.Fatalf("应能用口令读回：%v", err)
	}
	entry, err := ks.GetPrivateKeyEntry("server1", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(entry.PrivateKey, keyDER) {
		t.Error("私钥不正确")
	}
	if len(entry.CertificateChain) != 2 || !bytes.Equal(entry.CertificateChain[0].Content, chain[0]) || !bytes.Equal(entry.CertificateChain[1].Content, chain[1]) {
		t.Error("证书链不正确")
	}
	if err := ks.Load(bytes.NewReader(data), []byte("wrong-password")); err == nil {
		t.Error("口令错误时应校验失败")
	}
	if _, err := ks.GetPrivateKeyEntry("no-such-alias", []byte("secret")); err == nil {
		t.Error("别名不存在时应返回错误")
	}
	if out, ok := keytool(t, "-list", "-keystore", writeTemp(t, data), "-storepass", "secret"); ok && !strings.Contains(out, "PrivateKeyEntry") {
		t.Errorf("keytool 应能读取私钥条目，输出：%s", out)
	}
}

func TestJKSTrustStore(t *testing.T) {
	_, chain := material(t)
	root, _ := x509.ParseCertificate(chain[2])
	inter, _ := x509.ParseCertificate(chain[1])
	data, err := JKSTrustStore([]TrustEntry{{Alias: "root", Cert: root}, {Alias: "web", Cert: inter}}, []byte("secret"), testNow)
	if err != nil {
		t.Fatal(err)
	}
	ks := keystore.New()
	if err := ks.Load(bytes.NewReader(data), []byte("secret")); err != nil {
		t.Fatal(err)
	}
	entry, err := ks.GetTrustedCertificateEntry("web")
	if err != nil || !bytes.Equal(entry.Certificate.Content, inter.Raw) {
		t.Errorf("信任库不正确：%v", err)
	}
	if out, ok := keytool(t, "-list", "-keystore", writeTemp(t, data), "-storepass", "secret"); ok && !strings.Contains(out, "web") {
		t.Errorf("keytool 应能读取信任库，输出：%s", out)
	}
}

// keytool 用 Java 的 keytool 读取文件；没有安装 Java 时返回 ok=false。
func keytool(t *testing.T, args ...string) (out string, ok bool) {
	t.Helper()
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Log("没有安装 keytool，跳过")
		return "", false
	}
	return command(t, "keytool", args...), true
}

func TestFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	files := map[string][]byte{"server1.crt": []byte("c"), "server1.key": []byte("k"), "server1.key.enc": []byte("e"), "server1.pass": []byte("p")}
	if err := Files(dir, files); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{"server1.crt": 0644, "server1.key": 0600, "server1.key.enc": 0600, "server1.pass": 0600} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s 的权限应为 %o，实际 %v（%v）", name, want, info.Mode().Perm(), err)
		}
	}
}

func TestCheckPassword(t *testing.T) {
	if err := CheckPassword("p12", nil); err == nil {
		t.Error("空口令应报错")
	}
	if err := CheckPassword("p12", []byte("a")); err != nil {
		t.Errorf("PKCS#12 不限制口令长度：%v", err)
	}
	if err := CheckPassword("jks", []byte("12345")); err == nil {
		t.Error("JKS 口令少于 6 个字符应报错")
	}
	if err := CheckPassword("jks", []byte("123456")); err != nil {
		t.Errorf("JKS 口令 6 个字符应通过：%v", err)
	}
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "export.p12")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func openssl(t *testing.T, args ...string) string { return command(t, "openssl", args...) }

// command 运行外部命令并返回输出。
func command(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s 失败：%v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}
