package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
)

// CreateCSR 生成证书签名请求（PEM 编码）。
func CreateCSR(key crypto.Signer, subj Subject, sans []string) ([]byte, error) {
	if subj.CN == "" {
		return nil, errors.New("证书主题的通用名（CN）不能为空")
	}
	tmpl := &x509.CertificateRequest{Subject: subj.Name()}
	if len(sans) > 0 {
		dns, ips, emails, uris, err := ParseSANs(sans)
		if err != nil {
			return nil, err
		}
		tmpl.DNSNames, tmpl.IPAddresses, tmpl.EmailAddresses, tmpl.URIs = dns, ips, emails, uris
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, fmt.Errorf("生成证书签名请求失败：%w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// ParseCSR 解析证书签名请求（PEM 或 DER），并校验其中的签名。
func ParseCSR(data []byte) (*x509.CertificateRequest, error) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE REQUEST" {
			return nil, fmt.Errorf("文件中的 PEM 块是 %s，不是证书签名请求", block.Type)
		}
		der = block.Bytes
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("解析证书签名请求失败：%w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("证书签名请求的签名无效：%w", err)
	}
	if csr.Subject.CommonName == "" {
		return nil, errors.New("证书签名请求的主题中没有通用名（CN）")
	}
	return csr, nil
}

// CSRToOptions 把证书签名请求中的主题和 SAN 转换为签发参数。
func CSRToOptions(csr *x509.CertificateRequest) Options {
	subject := Subject{
		CN:      csr.Subject.CommonName,
		Org:     first(csr.Subject.Organization),
		OU:      first(csr.Subject.OrganizationalUnit),
		Country: first(csr.Subject.Country),
	}
	return Options{Subject: subject, SANs: FormatSANs(csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs)}
}

// FormatSANs 把证书或 CSR 中的 SAN 转换为 --san 的写法。
func FormatSANs(dns []string, ips []net.IP, emails []string, uris []*url.URL) []string {
	var out []string
	for _, v := range dns {
		out = append(out, "dns:"+v)
	}
	for _, v := range ips {
		out = append(out, "ip:"+v.String())
	}
	for _, v := range emails {
		out = append(out, "email:"+v)
	}
	for _, v := range uris {
		out = append(out, "uri:"+v.String())
	}
	return out
}

// RenewOptions 由现有证书得到续签参数：沿用主题、SAN、密钥用途、扩展密钥用途和 CRL 分发点。
func RenewOptions(cert *x509.Certificate) Options {
	o := Options{
		Subject: Subject{
			CN:      cert.Subject.CommonName,
			Org:     first(cert.Subject.Organization),
			OU:      first(cert.Subject.OrganizationalUnit),
			Country: first(cert.Subject.Country),
		},
		SANs:     FormatSANs(cert.DNSNames, cert.IPAddresses, cert.EmailAddresses, cert.URIs),
		EKUs:     cert.ExtKeyUsage,
		KeyUsage: cert.KeyUsage,
		IsCA:     cert.IsCA,
		CRLURL:   first(cert.CRLDistributionPoints),
	}
	if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
		n := cert.MaxPathLen
		o.MaxPathLen = &n
	}
	return o
}

// CrossSign 用旧根 CA 的私钥给新根证书签发一张交叉签名证书。
// 新证书的主题、公钥、扩展与新根证书相同，有效期不超过旧根证书的到期时间。
func CrossSign(newRoot *x509.Certificate, old Issuer) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               newRoot.Subject,
		NotBefore:             newRoot.NotBefore,
		NotAfter:              newRoot.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            newRoot.MaxPathLen,
		MaxPathLenZero:        newRoot.MaxPathLenZero,
		KeyUsage:              newRoot.KeyUsage,
		AuthorityKeyId:        old.Cert.SubjectKeyId,
	}
	if tmpl.NotAfter.After(old.Cert.NotAfter) {
		tmpl.NotAfter = old.Cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, old.Cert, newRoot.PublicKey, old.Key)
	if err != nil {
		return nil, fmt.Errorf("生成交叉签名证书失败：%w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// PKIXName 把 pkix.Name 的第一项转换为证书主题。
func PKIXName(n pkix.Name) Subject {
	return Subject{CN: n.CommonName, Org: first(n.Organization), OU: first(n.OrganizationalUnit), Country: first(n.Country)}
}
