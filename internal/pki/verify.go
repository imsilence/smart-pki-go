package pki

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// ValidationError 表示证书没有通过验证，区别于读取失败等运行错误。
type ValidationError struct{ Reason string }

func (e *ValidationError) Error() string { return e.Reason }

func invalidf(format string, args ...any) error {
	return &ValidationError{Reason: fmt.Sprintf(format, args...)}
}

// VerifyOptions 是验证证书所需的参数。
type VerifyOptions struct {
	Roots         *x509.CertPool // 信任锚
	Intermediates *x509.CertPool // 全部 CA 的全部版本
	Time          time.Time      // 零值表示当前时间
	Host          string         // 为空时不检查名称；可以是域名或 IP
	IP            net.IP
	Purpose       string // ""、"server"、"client"
	CRLs          []*x509.RevocationList
}

// Verify 验证终端证书，返回验证通过的证书链（终端证书在前，信任锚在最后）。
// 任何一项检查失败都返回 *ValidationError，Reason 为失败原因。
func Verify(cert *x509.Certificate, o VerifyOptions) ([]*x509.Certificate, error) {
	if cert.IsCA {
		return nil, invalidf("%q 是 CA 证书，不是终端证书", cert.Subject.CommonName)
	}
	now := o.Time
	if now.IsZero() {
		now = time.Now()
	}
	var host string
	if o.Host != "" {
		host = o.Host
	} else if o.IP != nil {
		host = o.IP.String()
	}
	chain, err := chainFor(cert, o, now)
	if err != nil {
		return nil, err
	}
	if host != "" {
		if err := cert.VerifyHostname(host); err != nil {
			return nil, invalidf("名称 %q 与证书的 SAN 不匹配", host)
		}
	}
	if err := checkAlgorithms(chain); err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(chain); i++ {
		if err := checkRevocation(chain[i], chain[i+1], o.CRLs, now); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

func chainFor(cert *x509.Certificate, o VerifyOptions, now time.Time) ([]*x509.Certificate, error) {
	keyUsages := []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	if ekus, err := EKUsForPurpose(o.Purpose); err != nil {
		return nil, err
	} else if len(ekus) > 0 {
		keyUsages = ekus
	}
	opts := x509.VerifyOptions{
		Roots: o.Roots, Intermediates: o.Intermediates,
		CurrentTime: now, KeyUsages: keyUsages,
	}
	chains, err := cert.Verify(opts)
	if err == nil {
		return chains[0], nil
	}
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &unknown):
		return nil, invalidf("证书链无法连接到受信任的根：%v", err)
	case errors.As(err, &invalid):
		return nil, invalidf("%s：%s", invalid.Cert.Subject.CommonName, describeInvalid(invalid, now, o.Purpose))
	default:
		return nil, invalidf("证书链验证失败：%v", err)
	}
}

func describeInvalid(e x509.CertificateInvalidError, now time.Time, purpose string) string {
	name := e.Cert.Subject.CommonName
	switch e.Reason {
	case x509.IncompatibleUsage, x509.CANotAuthorizedForExtKeyUsage:
		return fmt.Sprintf("证书 %q 的扩展密钥用途不包含%s所需的用途", name, purposeName(purpose))
	case x509.Expired:
		if e.Cert.NotAfter.Before(now) {
			return fmt.Sprintf("证书 %q 已过期（到期时间 %s）", name, e.Cert.NotAfter.Local().Format(time.DateTime))
		}
		return fmt.Sprintf("证书 %q 尚未生效（生效时间 %s）", name, e.Cert.NotBefore.Local().Format(time.DateTime))
	default:
		return fmt.Sprintf("证书 %q 无效（%s）", name, e.Detail)
	}
}

// checkAlgorithms 要求链上每张证书的签名哈希不低于 SHA-256、RSA 密钥不低于 2048 位。
func checkAlgorithms(chain []*x509.Certificate) error {
	for _, c := range chain {
		if weakSignature(c.SignatureAlgorithm) {
			return invalidf("证书 %q 的签名算法 %s 强度不足（要求 SHA-256 及以上）", c.Subject.CommonName, c.SignatureAlgorithm)
		}
		if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < 2048 {
			return invalidf("证书 %q 的 RSA 密钥长度为 %d 位，低于 2048 位", c.Subject.CommonName, pub.N.BitLen())
		}
	}
	return nil
}

// checkRevocation 用签发者（chain 中的下一张证书）的 CRL 检查 cert 是否被吊销。
// 签发者没有 CRL 时跳过；CRL 无效或过期、或 cert 在 CRL 中时验证失败。
func checkRevocation(cert, issuer *x509.Certificate, crls []*x509.RevocationList, now time.Time) error {
	var matched []*x509.RevocationList
	for _, crl := range crls {
		if bytes.Equal(crl.RawIssuer, cert.RawIssuer) {
			matched = append(matched, crl)
		}
	}
	// 多个 CRL 的签发者相同时（CA 换过钥），优先使用与证书 AKI 对应的那个。
	best := matched
	if len(cert.AuthorityKeyId) > 0 {
		best = nil
		for _, crl := range matched {
			if bytes.Equal(crl.AuthorityKeyId, cert.AuthorityKeyId) {
				best = append(best, crl)
			}
		}
		if best == nil {
			best = matched
		}
	}
	for _, crl := range best {
		if err := CheckCRL(crl, issuer, now); err != nil {
			return invalidf("%v", err)
		}
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				reason := ReasonName(entry.ReasonCode)
				return invalidf("证书 %q 已吊销（吊销时间 %s，原因 %s）",
					cert.Subject.CommonName, entry.RevocationTime.Local().Format(time.DateTime), reason)
			}
		}
	}
	return nil
}

// weakSignature 判断签名算法是否使用 SHA-1 或更弱的哈希。
func weakSignature(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

func purposeName(purpose string) string {
	switch purpose {
	case "server":
		return "服务器认证"
	case "client":
		return "客户端认证"
	}
	return "指定用途"
}
