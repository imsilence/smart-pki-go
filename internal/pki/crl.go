package pki

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// RevocationReasons 是 --reason 可取的值。
var RevocationReasons = []string{
	"unspecified", "key-compromise", "ca-compromise", "affiliation-changed",
	"superseded", "cessation-of-operation", "certificate-hold",
}

// ParseReason 把 --reason 的取值转换为 CRL 中的原因代码。
func ParseReason(reason string) (int, error) {
	for code, name := range RevocationReasons {
		if reason == name {
			return code, nil
		}
	}
	return 0, fmt.Errorf("不支持的吊销原因 %q，可选：%v", reason, RevocationReasons)
}

// ReasonName 返回原因代码的名称。
func ReasonName(code int) string {
	if code >= 0 && code < len(RevocationReasons) {
		return RevocationReasons[code]
	}
	return fmt.Sprintf("unknown(%d)", code)
}

// RevokedEntry 是一条吊销记录。
type RevokedEntry struct {
	Serial *big.Int
	Time   time.Time
	Reason int // 0 为 unspecified
}

// CreateCRL 用 CA 的私钥签发 CRL，包含全部吊销记录，返回 DER 编码。
func CreateCRL(ca Issuer, revoked []RevokedEntry, backdate time.Duration, days int, now time.Time) ([]byte, error) {
	tmpl := &x509.RevocationList{
		Issuer:                    ca.Cert.Subject,
		AuthorityKeyId:            ca.Cert.SubjectKeyId,
		Number:                    newSerial(),
		ThisUpdate:                now.Add(-backdate),
		NextUpdate:                now.AddDate(0, 0, days),
		RevokedCertificateEntries: revocationEntries(revoked),
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.Cert, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("生成 CRL 失败：%w", err)
	}
	return der, nil
}

func revocationEntries(revoked []RevokedEntry) []x509.RevocationListEntry {
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		entry := x509.RevocationListEntry{SerialNumber: r.Serial, RevocationTime: r.Time, ReasonCode: r.Reason}
		entries = append(entries, entry)
	}
	return entries
}

// CheckCRL 校验 CRL 由 issuer 签发且仍在有效期内。
func CheckCRL(crl *x509.RevocationList, issuer *x509.Certificate, now time.Time) error {
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("签发者 %s 的 CRL 签名无效", crl.Issuer.CommonName)
	}
	if now.After(crl.NextUpdate) {
		return fmt.Errorf("签发者 %s 的 CRL 已过期（到期时间 %s），请执行 crl gen 重新生成",
			crl.Issuer.CommonName, crl.NextUpdate.Local().Format(time.DateTime))
	}
	return nil
}

// ParseCRLs 解析 PEM 格式的 CRL 文件（可含多个）。
func ParseCRLs(data []byte) ([]*x509.RevocationList, error) {
	var crls []*x509.RevocationList
	rest := data
	for {
		block, more := pem.Decode(rest)
		rest = more
		if block == nil {
			break
		}
		if block.Type != "X509 CRL" {
			continue
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析 CRL 失败：%w", err)
		}
		crls = append(crls, crl)
	}
	if len(crls) == 0 {
		return nil, errors.New("文件中没有 CRL")
	}
	return crls, nil
}
