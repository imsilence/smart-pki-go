package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"
)

type testPKI struct {
	rootKey, interKey, leafKey crypto.Signer
	root, inter, leaf          *x509.Certificate
}

var testSubject = Subject{CN: "Test", Org: "smart-pki"}

var serverEKUs = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

func buildPKI(t *testing.T) *testPKI {
	t.Helper()
	now := time.Now()
	root, _, rootKey, err := CreateRoot(Options{Subject: Subject{CN: "Test Root"}, Days: 3650}, "ecdsa-p256", now)
	if err != nil {
		t.Fatal(err)
	}
	interKey, _ := GenerateKey("rsa-2048")
	inter, _, _, err := Sign(Options{Subject: Subject{CN: "Test Issuer"}, IsCA: true, Days: 1825}, Issuer{root, rootKey}, interKey.Public(), now)
	if err != nil {
		t.Fatal(err)
	}
	p := &testPKI{rootKey: rootKey, interKey: interKey, root: root, inter: inter}
	o := Options{Subject: testSubject, SANs: []string{"dns:test.example.com"}, EKUs: serverEKUs, Days: 365}
	p.leafKey, _ = GenerateKey("ecdsa-p256")
	p.leaf = signCert(t, o, p.inter, p.interKey, p.leafKey, time.Now())
	return p
}

func signCert(t *testing.T, o Options, issuer *x509.Certificate, issuerKey, key crypto.Signer, now time.Time) *x509.Certificate {
	t.Helper()
	cert, _, _, err := Sign(o, Issuer{issuer, issuerKey}, key.Public(), now)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func verifyOK(t *testing.T, cert *x509.Certificate, o VerifyOptions) []*x509.Certificate {
	t.Helper()
	chain, err := Verify(cert, o)
	if err != nil {
		t.Fatalf("验证应通过，实际失败：%v", err)
	}
	return chain
}

func verifyFails(t *testing.T, cert *x509.Certificate, o VerifyOptions, want string) {
	t.Helper()
	_, err := Verify(cert, o)
	verr, ok := err.(*ValidationError)
	if !ok {
		t.Fatalf("验证应返回 *ValidationError，实际返回：%v", err)
	}
	if !strings.Contains(verr.Reason, want) {
		t.Errorf("失败原因应包含 %q，实际：%s", want, verr.Reason)
	}
}

func optsFor(p *testPKI) VerifyOptions {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(p.root)
	inters.AddCert(p.inter)
	return VerifyOptions{Roots: roots, Intermediates: inters}
}

func pool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func TestKeys(t *testing.T) {
	for _, spec := range []string{"rsa-2048", "rsa-4096", "ecdsa-p256", "ed25519"} {
		t.Run(spec, func(t *testing.T) {
			key, err := GenerateKey(spec)
			if err != nil {
				t.Fatal(err)
			}
			pemBytes, err := EncodePrivateKeyPEM(key)
			if err != nil {
				t.Fatal(err)
			}
			back, err := ParsePrivateKeyPEM(pemBytes)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := x509.MarshalPKCS8PrivateKey(key)
			b, _ := x509.MarshalPKCS8PrivateKey(back)
			if string(a) != string(b) {
				t.Error("编码后读回的私钥与原私钥不同")
			}
		})
	}
	if _, err := GenerateKey("dsa-1024"); err == nil {
		t.Error("不支持的密钥类型应报错")
	}
}

func TestCertificateFields(t *testing.T) {
	p := buildPKI(t)
	if !p.root.IsCA || p.root.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || len(p.root.AuthorityKeyId) != 0 || len(p.root.SubjectKeyId) == 0 {
		t.Errorf("根 CA 的扩展不符合要求：IsCA=%v KU=%v AKI=%x SKI=%x", p.root.IsCA, p.root.KeyUsage, p.root.AuthorityKeyId, p.root.SubjectKeyId)
	}
	if p.root.Subject.CommonName != "Test Root" || p.root.CheckSignatureFrom(p.root) != nil {
		t.Error("根 CA 应为指定主题的自签名证书")
	}
	if !p.inter.IsCA || string(p.inter.AuthorityKeyId) != string(p.root.SubjectKeyId) {
		t.Error("中间 CA 的 AKI 应等于根 CA 的 SKI")
	}
	leaf := p.leaf
	if leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("终端证书的扩展不符合要求：IsCA=%v KU=%v EKU=%v", leaf.IsCA, leaf.KeyUsage, leaf.ExtKeyUsage)
	}
	if leaf.Subject.CommonName != "Test" || len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != "smart-pki" || len(leaf.Subject.OrganizationalUnit) != 0 {
		t.Errorf("主题不符合要求：%+v", leaf.Subject)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "test.example.com" || len(leaf.CRLDistributionPoints) != 0 {
		t.Errorf("SAN 或 CDP 不符合要求：%v %v", leaf.DNSNames, leaf.CRLDistributionPoints)
	}
	if string(leaf.AuthorityKeyId) != string(p.inter.SubjectKeyId) || leaf.SerialNumber.BitLen() > 128 || leaf.SerialNumber.Sign() <= 0 {
		t.Error("终端证书的 AKI 或序列号不符合要求")
	}

	rsaKey, _ := GenerateKey("rsa-2048")
	rsaLeaf := signCert(t, Options{Subject: testSubject, EKUs: serverEKUs, Days: 30}, p.inter, p.interKey, rsaKey, time.Now())
	if rsaLeaf.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Errorf("RSA 终端证书应带 keyEncipherment，实际 %v", rsaLeaf.KeyUsage)
	}
	clientLeaf := signCert(t, Options{Subject: testSubject, EKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Days: 30}, p.inter, p.interKey, p.leafKey, time.Now())
	if clientLeaf.KeyUsage != x509.KeyUsageDigitalSignature || len(clientLeaf.ExtKeyUsage) != 1 || clientLeaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Error("客户端证书的用途不符合要求")
	}
	withCDP := signCert(t, Options{Subject: testSubject, EKUs: serverEKUs, Days: 30, CRLURL: "http://pki.example.com/ca.crl"}, p.inter, p.interKey, p.leafKey, time.Now())
	if len(withCDP.CRLDistributionPoints) != 1 || withCDP.CRLDistributionPoints[0] != "http://pki.example.com/ca.crl" {
		t.Error("设置 CRL 地址后证书应带 CDP 扩展")
	}
}

func TestKeyTypes(t *testing.T) {
	cases := [][3]string{
		{"ecdsa-p256", "ecdsa-p256", "ecdsa-p256"},
		{"rsa-2048", "ecdsa-p256", "ed25519"},
		{"ed25519", "ecdsa-p256", "rsa-4096"},
		{"ed25519", "ed25519", "ecdsa-p256"},
		{"rsa-4096", "rsa-2048", "ecdsa-p256"},
	}
	for _, c := range cases {
		t.Run(strings.Join(c[:], "/"), func(t *testing.T) {
			now := time.Now()
			root, _, rootKey, err := CreateRoot(Options{Subject: Subject{CN: "Root"}, Days: 3650}, c[0], now)
			if err != nil {
				t.Fatal(err)
			}
			interKey, _ := GenerateKey(c[1])
			inter := signCert(t, Options{Subject: Subject{CN: "Inter"}, IsCA: true, Days: 1825}, root, rootKey, interKey, now)
			leafKey, _ := GenerateKey(c[2])
			leaf := signCert(t, Options{Subject: testSubject, SANs: []string{"dns:a.example.com"}, EKUs: serverEKUs, Days: 365}, inter, interKey, leafKey, now)
			chain := verifyOK(t, leaf, VerifyOptions{Roots: pool(root), Intermediates: pool(inter), Host: "a.example.com"})
			if len(chain) != 3 || chain[0] != leaf || chain[2] != root {
				t.Errorf("验证结果的证书链不符合要求，长度 %d", len(chain))
			}
		})
	}
}

func TestValidity(t *testing.T) {
	p := buildPKI(t)
	now := time.Now()
	o := Options{Subject: testSubject, EKUs: serverEKUs, Days: 365, Backdate: 24 * time.Hour}
	leaf := signCert(t, o, p.inter, p.interKey, p.leafKey, now)
	if d := now.Sub(leaf.NotBefore); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("默认 backdate 应为 24 小时，实际 %v", d)
	}
	if d := leaf.NotAfter.Sub(now); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Errorf("到期时间应为 365 天，实际 %v", d)
	}
	o.Backdate = 0
	leaf = signCert(t, o, p.inter, p.interKey, p.leafKey, now)
	if leaf.NotBefore.After(now) || now.Sub(leaf.NotBefore) > time.Minute {
		t.Errorf("backdate 0 时应从当前时间生效，实际 %v", leaf.NotBefore)
	}
	o.Backdate = 48 * time.Hour
	leaf = signCert(t, o, p.inter, p.interKey, p.leafKey, now)
	if d := now.Sub(leaf.NotBefore); d < 47*time.Hour || d > 49*time.Hour {
		t.Errorf("backdate 应为 48 小时，实际 %v", d)
	}
	if d := leaf.NotAfter.Sub(now); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Errorf("backdate 不应影响到期时间，实际 %v", d)
	}

	shortRoot, _, shortKey, _ := CreateRoot(Options{Subject: Subject{CN: "Short"}, Days: 30}, "ecdsa-p256", now)
	interKey, _ := GenerateKey("ecdsa-p256")
	_, _, truncated, err := Sign(Options{Subject: Subject{CN: "Short Inter"}, IsCA: true, Days: 1825}, Issuer{shortRoot, shortKey}, interKey.Public(), now)
	if err != nil || !truncated {
		t.Fatalf("有效期超过签发者时应截断，err=%v truncated=%v", err, truncated)
	}
	expiredRoot, _, expiredKey, _ := CreateRoot(Options{Subject: Subject{CN: "Old"}, Days: 10}, "ecdsa-p256", now.AddDate(0, 0, -20))
	if _, _, _, err := Sign(Options{Subject: Subject{CN: "X"}, IsCA: true}, Issuer{expiredRoot, expiredKey}, interKey.Public(), now); err == nil {
		t.Error("签发者已到期时应报错")
	}
}

func TestVerifyFailures(t *testing.T) {
	p := buildPKI(t)
	expired := signCert(t, Options{Subject: testSubject, SANs: []string{"dns:test.example.com"}, EKUs: serverEKUs, Days: 30}, p.inter, p.interKey, p.leafKey, time.Now().AddDate(0, 0, -60))
	future := signCert(t, Options{Subject: testSubject, SANs: []string{"dns:test.example.com"}, EKUs: serverEKUs, Days: 30}, p.inter, p.interKey, p.leafKey, time.Now().AddDate(0, 0, 10))
	clientCert := signCert(t, Options{Subject: testSubject, EKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Days: 30}, p.inter, p.interKey, p.leafKey, time.Now())
	otherRoot, _, otherKey, _ := CreateRoot(Options{Subject: Subject{CN: "Other"}, Days: 3650}, "ecdsa-p256", time.Now())
	untrusted := signCert(t, Options{Subject: testSubject, SANs: []string{"dns:test.example.com"}, EKUs: serverEKUs, Days: 30}, otherRoot, otherKey, p.leafKey, time.Now())

	o := optsFor(p)
	verifyFails(t, expired, o, "过期")
	verifyFails(t, future, o, "尚未生效")
	verifyOK(t, p.leaf, o)
	verifyFails(t, p.leaf, VerifyOptions{Roots: o.Roots, Intermediates: o.Intermediates, Host: "other.example.com"}, "不匹配")
	verifyFails(t, p.leaf, VerifyOptions{Roots: o.Roots, Intermediates: o.Intermediates, Purpose: "client"}, "客户端认证")
	verifyFails(t, clientCert, VerifyOptions{Roots: o.Roots, Intermediates: o.Intermediates, Purpose: "server"}, "服务器认证")
	verifyFails(t, untrusted, o, "受信任的根")
	verifyFails(t, p.inter, o, "CA 证书")
	if _, err := Verify(p.leaf, VerifyOptions{Roots: o.Roots, Intermediates: o.Intermediates, Purpose: "peer"}); err == nil {
		t.Error("不支持的用途应报错")
	}

	weakKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	weakRoot, _, weakRootKey, err := CreateRoot(Options{Subject: Subject{CN: "Weak"}, Days: 3650}, "rsa-2048", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	weakInterKey := weakKey
	weakInter := signCert(t, Options{Subject: Subject{CN: "Weak Inter"}, IsCA: true, Days: 1825}, weakRoot, weakRootKey, weakInterKey, time.Now())
	weakLeaf := signCert(t, Options{Subject: testSubject, SANs: []string{"dns:test.example.com"}, EKUs: serverEKUs, Days: 30}, weakInter, weakInterKey, p.leafKey, time.Now())
	verifyFails(t, weakLeaf, VerifyOptions{Roots: pool(weakRoot), Intermediates: pool(weakInter)}, "低于 2048")

	if _, err := EKUsForPurpose("peer"); err == nil {
		t.Error("不支持的用途应报错")
	}
}

func TestCSR(t *testing.T) {
	p := buildPKI(t)
	sans := []string{"dns:test.example.com", "ip:10.0.0.1", "email:a@example.com", "uri:https://example.com/id"}
	pemBytes, err := CreateCSR(p.leafKey, testSubject, sans)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	o := CSRToOptions(csr)
	leaf := signCert(t, Options{Subject: o.Subject, SANs: o.SANs, EKUs: serverEKUs, Days: 30}, p.inter, p.interKey, p.leafKey, time.Now())
	if leaf.Subject.CommonName != "Test" || len(leaf.DNSNames) != 1 || len(leaf.IPAddresses) != 1 || len(leaf.EmailAddresses) != 1 || len(leaf.URIs) != 1 {
		t.Errorf("按 CSR 签发的证书主题或 SAN 不符合要求：%+v", leaf.Subject)
	}
	if err := CheckKeyMatches(p.leafKey, leaf); err != nil {
		t.Errorf("按 CSR 签发的证书应使用 CSR 中的公钥：%v", err)
	}

	der := csr.Raw
	der[len(der)-1] ^= 1
	if _, err := ParseCSR(der); err == nil {
		t.Error("签名被篡改的 CSR 应报错")
	}
	if _, err := CreateCSR(p.leafKey, Subject{}, nil); err == nil {
		t.Error("CN 为空时应报错")
	}
}

func TestRenew(t *testing.T) {
	p := buildPKI(t)
	o := RenewOptions(p.leaf)
	if o.Subject != testSubject || len(o.SANs) != 1 || o.SANs[0] != "dns:test.example.com" || len(o.EKUs) != 1 || o.KeyUsage != x509.KeyUsageDigitalSignature || o.IsCA {
		t.Errorf("续签参数应沿用原证书：%+v", o)
	}
	renewed := signCert(t, Options{Subject: o.Subject, SANs: o.SANs, EKUs: o.EKUs, KeyUsage: o.KeyUsage, Days: 365}, p.inter, p.interKey, p.leafKey, time.Now())
	if renewed.SerialNumber.Cmp(p.leaf.SerialNumber) == 0 {
		t.Error("续签后的序列号应改变")
	}
	if string(renewed.RawSubjectPublicKeyInfo) != string(p.leaf.RawSubjectPublicKeyInfo) {
		t.Error("不换私钥时公钥应不变")
	}
	newKey, _ := GenerateKey("ecdsa-p256")
	renewed = signCert(t, Options{Subject: o.Subject, SANs: o.SANs, EKUs: o.EKUs, Days: 365}, p.inter, p.interKey, newKey, time.Now())
	if string(renewed.RawSubjectPublicKeyInfo) == string(p.leaf.RawSubjectPublicKeyInfo) {
		t.Error("换私钥后公钥应改变")
	}

	expired := signCert(t, Options{Subject: testSubject, EKUs: serverEKUs, Days: 30}, p.inter, p.interKey, p.leafKey, time.Now().AddDate(0, 0, -60))
	renewed = signCert(t, RenewOptions(expired), p.inter, p.interKey, p.leafKey, time.Now())
	verifyOK(t, renewed, optsFor(p))
}

func TestChain(t *testing.T) {
	p := buildPKI(t)
	cross := signCert(t, Options{Subject: Subject{CN: "Cross"}, IsCA: true, Days: 30}, p.root, p.rootKey, p.rootKey, time.Now())
	all := []*x509.Certificate{p.inter, p.root, cross}
	for _, c := range []struct {
		cert  *x509.Certificate
		depth int
	}{{p.root, 0}, {p.inter, 0}, {p.leaf, 1}} {
		chain, err := BuildChain(c.cert, all, nil)
		if err != nil || len(chain) != c.depth {
			t.Errorf("%s 的证书链长度应为 %d，实际 %d（err=%v）", c.cert.Subject.CommonName, c.depth, len(chain), err)
		}
	}
	if _, err := BuildChain(p.leaf, []*x509.Certificate{p.root}, nil); err == nil {
		t.Error("缺少签发者时应报错")
	}
	oldInter := p.inter
	newInterKey, _ := GenerateKey("rsa-2048")
	newInter := signCert(t, RenewOptions(oldInter), p.root, p.rootKey, newInterKey, time.Now())
	oldLeaf := p.leaf
	newLeaf := signCert(t, RenewOptions(oldLeaf), newInter, newInterKey, p.leafKey, time.Now())
	chain, err := BuildChain(oldLeaf, []*x509.Certificate{newInter, oldInter, p.root}, nil)
	if err != nil || len(chain) != 1 || chain[0] != oldInter {
		t.Errorf("旧终端证书的链应使用旧版本的中间 CA（err=%v）", err)
	}
	chain, _ = BuildChain(newLeaf, []*x509.Certificate{newInter, oldInter, p.root}, nil)
	if chain[0] != newInter {
		t.Error("新终端证书的链应使用新版本的中间 CA")
	}
}

func TestCrossSign(t *testing.T) {
	p := buildPKI(t)
	newRoot, _, newRootKey, err := CreateRoot(Options{Subject: Subject{CN: "Test Root"}, Days: 3650}, "ecdsa-p256", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	crossPEM, err := CrossSign(newRoot, Issuer{p.root, p.rootKey})
	if err != nil {
		t.Fatal(err)
	}
	cross := mustParsePEM(t, crossPEM)
	if cross.Subject.CommonName != "Test Root" || string(cross.RawSubjectPublicKeyInfo) != string(newRoot.RawSubjectPublicKeyInfo) || !cross.IsCA {
		t.Error("交叉签名证书的主题和公钥应与新根证书相同")
	}
	if string(cross.AuthorityKeyId) != string(p.root.SubjectKeyId) || cross.CheckSignatureFrom(p.root) != nil {
		t.Error("交叉签名证书应由旧根 CA 签发")
	}
	interKey, _ := GenerateKey("rsa-2048")
	inter := signCert(t, Options{Subject: Subject{CN: "Inter"}, IsCA: true, Days: 1825}, newRoot, newRootKey, interKey, time.Now())
	leaf := signCert(t, Options{Subject: testSubject, SANs: []string{"dns:test.example.com"}, EKUs: serverEKUs, Days: 365}, inter, interKey, p.leafKey, time.Now())
	o := VerifyOptions{Roots: pool(p.root), Intermediates: pool(inter, cross)}
	verifyOK(t, leaf, o)
	verifyFails(t, leaf, VerifyOptions{Roots: pool(p.root), Intermediates: pool(inter)}, "受信任的根")
}

func TestCRL(t *testing.T) {
	p := buildPKI(t)
	now := time.Now()
	revoked := []RevokedEntry{{Serial: p.leaf.SerialNumber, Time: now, Reason: 1}}
	der, err := CreateCRL(Issuer{p.inter, p.interKey}, revoked, 24*time.Hour, 30, now)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(p.inter); err != nil {
		t.Errorf("CRL 应能由签发 CA 验签：%v", err)
	}
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(p.leaf.SerialNumber) != 0 || crl.RevokedCertificateEntries[0].ReasonCode != 1 {
		t.Error("CRL 中的吊销记录不符合要求")
	}
	if d := now.Sub(crl.ThisUpdate); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("CRL 的 thisUpdate 应提前 backdate，实际 %v", d)
	}
	if crl.NextUpdate.Before(now.AddDate(0, 0, 29)) {
		t.Error("CRL 的 nextUpdate 不符合要求")
	}

	o := optsFor(p)
	verifyFails(t, p.leaf, withCRLs(o, crl), "已吊销")
	verifyFails(t, p.leaf, withCRLs(o, crl), "key-compromise")
	verifyOK(t, p.leaf, o)

	expiredDER, _ := CreateCRL(Issuer{p.inter, p.interKey}, revoked, 0, 1, now.AddDate(0, 0, -3))
	expiredCRL, _ := x509.ParseRevocationList(expiredDER)
	verifyFails(t, p.leaf, withCRLs(o, expiredCRL), "过期")

	otherDER, _ := CreateCRL(Issuer{p.root, p.rootKey}, revoked, 0, 30, now)
	otherCRL, _ := x509.ParseRevocationList(otherDER)
	forged := *otherCRL
	forged.RawIssuer = p.inter.RawSubject
	verifyFails(t, p.leaf, withCRLs(o, &forged), "签名无效")

	rootCRL, _ := x509.ParseRevocationList(mustCreateCRL(t, Issuer{p.root, p.rootKey}, nil, now))
	verifyOK(t, p.leaf, withCRLs(o, rootCRL, crl2(t, p)))

	if _, err := ParseReason("bogus"); err == nil {
		t.Error("不支持的吊销原因应报错")
	}
	if _, err := ParseReason("key-compromise"); err != nil {
		t.Error("应接受 key-compromise")
	}
}

func mustCreateCRL(t *testing.T, ca Issuer, revoked []RevokedEntry, now time.Time) []byte {
	t.Helper()
	der, err := CreateCRL(ca, revoked, 0, 30, now)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func crl2(t *testing.T, p *testPKI) *x509.RevocationList {
	t.Helper()
	der := mustCreateCRL(t, Issuer{p.inter, p.interKey}, nil, time.Now())
	crl, _ := x509.ParseRevocationList(der)
	return crl
}

func withCRLs(o VerifyOptions, crls ...*x509.RevocationList) VerifyOptions {
	o.CRLs = crls
	return o
}

func mustParsePEM(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	certs, err := ParseCertificates(data)
	if err != nil || len(certs) != 1 {
		t.Fatalf("应能解析出一张证书，err=%v", err)
	}
	return certs[0]
}

func TestParse(t *testing.T) {
	if err := ValidateName("server1"); err != nil {
		t.Errorf("server1 应是合法名称：%v", err)
	}
	for _, bad := range []string{"", "a/b", ".hidden", "a b", "..", "A"} {
		if err := ValidateName(bad); err == nil {
			t.Errorf("%q 应是非法名称", bad)
		}
	}
	dns, ips, emails, uris, err := ParseSANs([]string{"dns:a.example.com", "ip:10.0.0.1", "ip:2001:db8::1", "email:a@example.com", "uri:https://example.com"})
	if err != nil || len(dns) != 1 || len(ips) != 2 || len(emails) != 1 || len(uris) != 1 {
		t.Errorf("SAN 解析不符合要求：%v %v %v %v err=%v", dns, ips, emails, uris, err)
	}
	if _, _, _, _, err := ParseSANs([]string{"ip:not-an-ip"}); err == nil {
		t.Error("非法 IP 应报错")
	}
	if _, _, _, _, err := ParseSANs([]string{"mac:00:11"}); err == nil {
		t.Error("不支持的 SAN 类型应报错")
	}
	ekus, err := ParseEKUs([]string{"server", "client"})
	if err != nil || len(ekus) != 2 || ekus[0] != x509.ExtKeyUsageServerAuth || ekus[1] != x509.ExtKeyUsageClientAuth {
		t.Errorf("EKU 解析不符合要求：%v err=%v", ekus, err)
	}
	if _, err := ParseEKUs([]string{"signing"}); err == nil {
		t.Error("不支持的 EKU 应报错")
	}
	for _, c := range []struct{ in, ca, name string }{{"server1", "", "server1"}, {"dev-issuer/server1", "dev-issuer", "server1"}, {"dev-issuer/dev-issuer-2/server1", "dev-issuer/dev-issuer-2", "server1"}} {
		caPath, name, err := ParseCertRef(c.in)
		if err != nil || strings.Join(caPath, "/") != c.ca || name != c.name {
			t.Errorf("ParseCertRef(%q) = %v %v err=%v", c.in, caPath, name, err)
		}
	}
	if _, err := ParseCARef("./dev-issuer"); err == nil {
		t.Error("CA 引用不应以 ./ 开头")
	}
	if _, err := ParseCARef("root"); err == nil {
		t.Error("root 不能用作中间 CA 的名称")
	}
	if _, _, err := ParseCertRef("./dev-issuer/server1"); err == nil {
		t.Error("证书引用中的 CA 路径不合法时应报错")
	}
	if s := FormatSerial(big.NewInt(0x0abc)); s != "0A:BC" {
		t.Errorf("FormatSerial = %q", s)
	}
}

func TestStatus(t *testing.T) {
	p := buildPKI(t)
	now := time.Now()
	cert := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	if Status(cert, now) != StatusValid || Status(cert, now.Add(2*time.Hour)) != StatusExpired || Status(cert, now.Add(-2*time.Hour)) != StatusNotYetValid {
		t.Error("证书状态不符合要求")
	}
	if s := Status(p.leaf, now); s != StatusValid {
		t.Errorf("新签发的证书状态应为 valid，实际 %s", s)
	}
	if _, _, _, err := CreateRoot(Options{Subject: Subject{}, Days: 1}, "ecdsa-p256", now); err == nil {
		t.Error("CN 为空时应报错")
	}
}
