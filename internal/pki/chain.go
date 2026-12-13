package pki

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
)

// maxChainDepth 是证书链的最大层数，防止目录被手工修改后出现环。
const maxChainDepth = 32

// BuildChain 返回 cert 的中间证书链：从直接签发者开始逐级向上，到根 CA 的下一级为止，
// 末尾附上交叉签名证书（cross）。caVersions 是全部 CA 的全部版本，当前版本在前。
// 每一级使用实际签发了下级证书的那个版本。
func BuildChain(cert *x509.Certificate, caVersions, cross []*x509.Certificate) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	for depth := 0; !isSelfSigned(cert); depth++ {
		if depth == maxChainDepth {
			return nil, errors.New("证书链超过最大层数，可能存在循环签名")
		}
		issuer := findIssuer(cert, caVersions)
		if issuer == nil {
			return nil, fmt.Errorf("在根目录中找不到签发者 %q 的证书", cert.Issuer.CommonName)
		}
		if isSelfSigned(issuer) {
			break
		}
		chain = append(chain, issuer)
		cert = issuer
	}
	return append(chain, cross...), nil
}

// findIssuer 在全部 CA 版本中找出签发了 cert 的那一个。
func findIssuer(cert *x509.Certificate, caVersions []*x509.Certificate) *x509.Certificate {
	for _, v := range caVersions {
		if bytes.Equal(cert.RawIssuer, v.RawSubject) && cert.CheckSignatureFrom(v) == nil {
			return v
		}
	}
	return nil
}

func isSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// EncodeChain 把证书链编码为 PEM。
func EncodeChain(chain []*x509.Certificate) []byte {
	var out []byte
	for _, c := range chain {
		out = append(out, EncodeCertificatePEM(c)...)
	}
	return out
}
