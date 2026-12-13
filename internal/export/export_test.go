package export

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	entries, err := readJKS(data, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].tag != tagPrivateKey || entries[0].alias != "server1" || !bytes.Equal(entries[0].key, keyDER) {
		t.Errorf("私钥条目不正确：%+v", entries[0])
	}
	if len(entries[0].chain) != 2 || !bytes.Equal(entries[0].chain[0], chain[0]) || !bytes.Equal(entries[0].chain[1], chain[1]) {
		t.Errorf("私钥条目的证书链不正确")
	}
	if _, err := readJKS(data, []byte("wrong-password")); err == nil {
		t.Error("口令错误时应校验失败")
	}
	if _, err := readJKS(data, []byte("secre")); err == nil {
		t.Error("口令长度不同时摘要应不同")
	}

	root, _ := x509.ParseCertificate(chain[2])
	inter, _ := x509.ParseCertificate(chain[1])
	trust, err := JKSTrustStore([]TrustEntry{{Alias: "root", Cert: root}, {Alias: "web", Cert: inter}}, []byte("secret"), testNow)
	if err != nil {
		t.Fatal(err)
	}
	entries, err = readJKS(trust, []byte("secret"))
	if err != nil || len(entries) != 2 || entries[1].tag != tagTrustedCert || entries[1].alias != "web" || !bytes.Equal(entries[1].cert, inter.Raw) {
		t.Errorf("信任库不正确：%v %+v", err, entries)
	}
}

// jksEntry 是读出的一个条目。
type jksEntry struct {
	tag       int
	alias     string
	key, cert []byte
	chain     [][]byte
}

// readJKS 按 JKS 格式读回文件并校验口令，用于验证写出的格式正确。
func readJKS(data []byte, password []byte) ([]jksEntry, error) {
	if len(data) < 34 || binary.BigEndian.Uint32(data) != jksMagic || binary.BigEndian.Uint32(data[4:]) != jksVersion {
		return nil, errors.New("不是 JKS 文件")
	}
	body, digest := data[:len(data)-20], data[len(data)-20:]
	md := sha1.New()
	md.Write(utf16be(password))
	md.Write(whitener)
	md.Write(body)
	if !bytes.Equal(md.Sum(nil), digest) {
		return nil, errors.New("口令校验失败")
	}
	r := bytes.NewReader(body)
	r.Seek(12, 0)
	entries := []jksEntry{}
	count := int(binary.BigEndian.Uint32(body[8:12]))
	for range count {
		e := jksEntry{tag: int(binary.BigEndian.Uint32(readN(r, 4)))}
		e.alias = string(readN(r, int(binary.BigEndian.Uint16(readN(r, 2)))))
		readN(r, 8) // 创建时间
		if e.tag == tagPrivateKey {
			e.key = recoverKey(readN(r, int(binary.BigEndian.Uint32(readN(r, 4)))), password)
			for n := int(binary.BigEndian.Uint32(readN(r, 4))); n > 0; n-- {
				e.chain = append(e.chain, readN(r, int(binary.BigEndian.Uint32(readN(r, 4)))))
			}
		} else {
			e.cert = readN(r, int(binary.BigEndian.Uint32(readN(r, 4))))
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// recoverKey 解密 KeyProtector 保护的私钥。
func recoverKey(data, password []byte) []byte {
	var info keyInfo
	if _, err := asn1.Unmarshal(data, &info); err != nil || !info.Algo.Algorithm.Equal(keyProtectorOID) {
		panic("私钥条目格式不正确")
	}
	body := info.PrivateKey
	salt, enc := body[:keySaltLen], body[keySaltLen:len(body)-20]
	pw := utf16be(password)
	digest := salt
	md := sha1.New()
	plain := make([]byte, len(enc))
	for off := 0; off < len(enc); off += keySaltLen {
		md.Reset()
		md.Write(pw)
		md.Write(digest)
		digest = md.Sum(nil)
		for i := 0; i < keySaltLen && off+i < len(enc); i++ {
			plain[off+i] = enc[off+i] ^ digest[i]
		}
	}
	return plain
}

func readN(r *bytes.Reader, n int) []byte {
	b := make([]byte, n)
	if _, err := r.Read(b); err != nil {
		panic(err)
	}
	return b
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

func openssl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("openssl", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl %s 失败：%v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
