package pki

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// 证书状态
const (
	StatusValid       = "valid"
	StatusNotYetValid = "not-yet-valid"
	StatusExpired     = "expired"
)

// Details 是一张证书的结构化描述。
type Details struct {
	Subject               Subject   `json:"subject"`
	Issuer                Subject   `json:"issuer"`
	Serial                string    `json:"serial"`
	Version               int       `json:"version"`
	NotBefore             time.Time `json:"not_before"`
	NotAfter              time.Time `json:"not_after"`
	DaysLeft              int       `json:"days_left"`
	Status                string    `json:"status"`
	SignatureAlgorithm    string    `json:"signature_algorithm"`
	PublicKeyAlgorithm    string    `json:"public_key_algorithm"`
	PublicKeyFingerprint  string    `json:"public_key_fingerprint"`
	SANs                  []string  `json:"sans"`
	IsCA                  bool      `json:"is_ca"`
	PathLength            *int      `json:"path_length"`
	KeyUsage              string    `json:"key_usage"`
	ExtendedKeyUsage      string    `json:"extended_key_usage"`
	SubjectKeyID          string    `json:"subject_key_id"`
	AuthorityKeyID        string    `json:"authority_key_id"`
	CRLDistributionPoints []string  `json:"crl_distribution_points"`
	Fingerprint           string    `json:"fingerprint"`
}

// Describe 提取证书的展示字段。
func Describe(cert *x509.Certificate) Details {
	d := Details{
		Subject:               PKIXName(cert.Subject),
		Issuer:                PKIXName(cert.Issuer),
		Serial:                FormatSerial(cert.SerialNumber),
		Version:               cert.Version,
		NotBefore:             cert.NotBefore,
		NotAfter:              cert.NotAfter,
		Status:                Status(cert, time.Now()),
		SignatureAlgorithm:    cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm:    DescribePublicKey(cert.PublicKey),
		PublicKeyFingerprint:  fingerprint(cert.RawSubjectPublicKeyInfo),
		SANs:                  FormatSANs(cert.DNSNames, cert.IPAddresses, cert.EmailAddresses, cert.URIs),
		IsCA:                  cert.IsCA,
		KeyUsage:              DescribeKeyUsage(cert.KeyUsage),
		ExtendedKeyUsage:      DescribeEKUs(cert.ExtKeyUsage),
		SubjectKeyID:          hex.EncodeToString(cert.SubjectKeyId),
		AuthorityKeyID:        hex.EncodeToString(cert.AuthorityKeyId),
		CRLDistributionPoints: cert.CRLDistributionPoints,
		Fingerprint:           fingerprint(cert.Raw),
	}
	if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
		d.PathLength = &cert.MaxPathLen
	}
	if !cert.NotAfter.Before(time.Now()) {
		d.DaysLeft = int(time.Until(cert.NotAfter).Hours() / 24)
	}
	return d
}

// Status 返回证书在给定时间的状态。
func Status(cert *x509.Certificate, now time.Time) string {
	switch {
	case now.Before(cert.NotBefore):
		return StatusNotYetValid
	case now.After(cert.NotAfter):
		return StatusExpired
	default:
		return StatusValid
	}
}

// FormatSerial 把序列号格式化为冒号分隔的十六进制。
func FormatSerial(serial *big.Int) string {
	s := fmt.Sprintf("%X", serial)
	if len(s)%2 == 1 {
		s = "0" + s
	}
	var out []string
	for i := 0; i < len(s); i += 2 {
		out = append(out, s[i:i+2])
	}
	return strings.Join(out, ":")
}

// CSRDetails 是证书签名请求的结构化描述。
type CSRDetails struct {
	Subject              Subject  `json:"subject"`
	PublicKeyAlgorithm   string   `json:"public_key_algorithm"`
	PublicKeyFingerprint string   `json:"public_key_fingerprint"`
	SANs                 []string `json:"sans"`
	SignatureAlgorithm   string   `json:"signature_algorithm"`
}

// DescribeCSR 提取证书签名请求的展示字段。
func DescribeCSR(csr *x509.CertificateRequest) CSRDetails {
	pub, _ := x509.MarshalPKIXPublicKey(csr.PublicKey)
	return CSRDetails{
		Subject:              PKIXName(csr.Subject),
		PublicKeyAlgorithm:   DescribePublicKey(csr.PublicKey),
		PublicKeyFingerprint: fingerprint(pub),
		SANs:                 FormatSANs(csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs),
		SignatureAlgorithm:   csr.SignatureAlgorithm.String(),
	}
}

// DescribeKeyUsage 返回密钥用途的名称，多个用 ", " 连接；没有时返回 "-"。
func DescribeKeyUsage(ku x509.KeyUsage) string {
	names := []struct {
		flag x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "contentCommitment"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "keyCertSign"},
		{x509.KeyUsageCRLSign, "cRLSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}
	var out []string
	for _, n := range names {
		if ku&n.flag != 0 {
			out = append(out, n.name)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ", ")
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
