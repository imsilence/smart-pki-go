package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// 默认有效期（年）
const (
	RootYears         = 60
	IntermediateYears = 10
	LeafYears         = 5
)

// Subject 是证书主题中可设置的字段。
type Subject struct {
	CN      string `json:"cn"`
	Org     string `json:"o,omitempty"`
	OU      string `json:"ou,omitempty"`
	Country string `json:"c,omitempty"`
}

// Name 把主题转换为 pkix.Name，只写入给出的字段。
func (s Subject) Name() pkix.Name {
	return pkix.Name{
		CommonName:         s.CN,
		Organization:       optional(s.Org),
		OrganizationalUnit: optional(s.OU),
		Country:            optional(s.Country),
	}
}

func optional(v string) []string {
	if v == "" {
		return nil
	}
	return []string{v}
}

// Options 是签发一张证书所需的全部参数。
type Options struct {
	Subject    Subject
	SANs       []string // --san 的写法；CA 证书为空
	EKUs       []x509.ExtKeyUsage
	KeyUsage   x509.KeyUsage // 终端证书的密钥用途；0 表示按密钥类型选择
	IsCA       bool
	IsRoot     bool          // 根 CA：默认有效期更长，不带 CRL 分发点
	MaxPathLen *int          // 仅中间 CA；nil 表示不限制
	Days       int           // 0 表示使用默认年数
	Backdate   time.Duration // 生效时间比当前时间提前的时长
	CRLURL     string        // 为空时不带 CRL Distribution Points
}

// Issuer 是签发者：证书和私钥。签发根 CA 时 Cert 为 nil，表示自签名。
type Issuer struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Sign 用 issuer 的私钥给公钥 pub 签发证书，返回证书及其 DER 编码。
// 到期时间超过签发者时截断到签发者的到期时间，此时 truncated 为 true。
func Sign(o Options, issuer Issuer, pub crypto.PublicKey, now time.Time) (cert *x509.Certificate, der []byte, truncated bool, err error) {
	tmpl, err := template(o, pub, now, issuer.Cert)
	if err != nil {
		return nil, nil, false, err
	}
	truncated = issuer.Cert != nil && tmpl.NotAfter.After(issuer.Cert.NotAfter)
	if truncated {
		tmpl.NotAfter = issuer.Cert.NotAfter
	}
	if !tmpl.NotAfter.After(now) {
		return nil, nil, false, errors.New("签发者的证书已到期，无法签发有效期超过当前时间的证书")
	}
	parent := issuer.Cert
	if parent == nil {
		parent = tmpl
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, parent, pub, issuer.Key)
	if err != nil {
		return nil, nil, false, fmt.Errorf("生成证书失败：%w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, false, fmt.Errorf("解析生成的证书失败：%w", err)
	}
	return cert, der, truncated, nil
}

// CreateRoot 生成私钥并签发自签名根 CA。
func CreateRoot(o Options, keySpec string, now time.Time) (cert *x509.Certificate, der []byte, key crypto.Signer, err error) {
	key, err = GenerateKey(keySpec)
	if err != nil {
		return nil, nil, nil, err
	}
	o.IsCA, o.IsRoot = true, true
	o.SANs, o.EKUs, o.CRLURL, o.MaxPathLen = nil, nil, "", nil
	cert, der, _, err = Sign(o, Issuer{Key: key}, key.Public(), now)
	return cert, der, key, err
}

func template(o Options, pub crypto.PublicKey, now time.Time, issuerCert *x509.Certificate) (*x509.Certificate, error) {
	if o.Subject.CN == "" {
		return nil, errors.New("证书主题的通用名（CN）不能为空")
	}
	notBefore := now.Add(-o.Backdate)
	notAfter := o.NotAfter(notBefore, now)

	tmpl := &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               o.Subject.Name(),
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  o.IsCA,
	}
	if !o.IsCA && len(o.SANs) > 0 {
		dns, ips, emails, uris, err := ParseSANs(o.SANs)
		if err != nil {
			return nil, err
		}
		tmpl.DNSNames, tmpl.IPAddresses, tmpl.EmailAddresses, tmpl.URIs = dns, ips, emails, uris
	}
	if o.IsCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		if o.MaxPathLen != nil {
			tmpl.MaxPathLen = *o.MaxPathLen
		}
	} else {
		tmpl.KeyUsage = o.KeyUsage
		if tmpl.KeyUsage == 0 {
			tmpl.KeyUsage = x509.KeyUsageDigitalSignature
			if isRSA(pub) {
				tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
			}
		}
		tmpl.ExtKeyUsage = o.EKUs
	}
	if o.CRLURL != "" && issuerCert != nil && !o.IsRoot {
		tmpl.CRLDistributionPoints = []string{o.CRLURL}
	}
	if issuerCert != nil {
		tmpl.AuthorityKeyId = issuerCert.SubjectKeyId
	}
	return tmpl, nil
}

// NotAfter 返回到期时间：给出天数时从当前时间起算，否则为生效时间加上默认年数。
func (o Options) NotAfter(notBefore, now time.Time) time.Time {
	if o.Days > 0 {
		return now.AddDate(0, 0, o.Days)
	}
	years := LeafYears
	switch {
	case o.IsRoot:
		years = RootYears
	case o.IsCA:
		years = IntermediateYears
	}
	return notBefore.AddDate(years, 0, 0)
}

func isRSA(pub crypto.PublicKey) bool {
	_, ok := pub.(*rsa.PublicKey)
	return ok
}

func newSerial() *big.Int {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[0] &= 0x7f
	serial := new(big.Int).SetBytes(b[:])
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial
}
