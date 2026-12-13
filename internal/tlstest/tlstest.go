// Package tlstest 用真实的 TLS 连接验证证书：启动测试用的 HTTPS 服务，或作为客户端连接并验证。
package tlstest

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store/dirstore"
)

var errNoCertificate = errors.New("证书文件中没有证书")

// splitChain 取出 certPEM 的第一张证书和其余证书（中间证书）；chainPEM 不为空时，中间证书以它为准。
func splitChain(certPEM, chainPEM []byte) (*x509.Certificate, []*x509.Certificate, error) {
	certs, err := pki.ParseCertificates(certPEM)
	if err != nil {
		return nil, nil, err
	}
	if len(certs) == 0 {
		return nil, nil, errNoCertificate
	}
	intermediates := certs[1:]
	if len(bytes.TrimSpace(chainPEM)) > 0 {
		if intermediates, err = pki.ParseCertificates(chainPEM); err != nil {
			return nil, nil, fmt.Errorf("证书链：%w", err)
		}
	}
	return certs[0], intermediates, nil
}

// loadKey 解析私钥；私钥受保护时用 passphrase 解密。
func loadKey(keyPEM, passphrase []byte) (crypto.Signer, error) {
	if block, _ := pem.Decode(keyPEM); block != nil && block.Type == "ENCRYPTED PRIVATE KEY" {
		der, err := dirstore.DecryptKey(block.Bytes, passphrase)
		if err != nil {
			return nil, err
		}
		return pki.ParsePrivateKey(der)
	}
	return pki.ParsePrivateKeyPEM(keyPEM)
}

// loadKeyPair 加载证书和私钥，证书可以附带中间证书。
func loadKeyPair(certPEM, keyPEM, passphrase []byte) (tls.Certificate, error) {
	key, err := loadKey(keyPEM, passphrase)
	if err != nil {
		return tls.Certificate{}, err
	}
	certs, err := pki.ParseCertificates(certPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(certs) == 0 {
		return tls.Certificate{}, errNoCertificate
	}
	if err := pki.CheckKeyMatches(key, certs[0]); err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := pki.MarshalPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

// loadCertificatePool 把 PEM 证书加入证书池。
func loadCertificatePool(pemData ...[]byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, data := range pemData {
		certs, err := pki.ParseCertificates(data)
		if err != nil {
			return nil, err
		}
		if len(certs) == 0 {
			return nil, errNoCertificate
		}
		for _, cert := range certs {
			pool.AddCert(cert)
		}
	}
	return pool, nil
}

// fingerprint 返回证书的 SHA-256 指纹。
func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return fmt.Sprintf("%X", sum)
}

// peerLine 返回连接使用的协议版本和加密套件。
func peerLine(state tls.ConnectionState) string {
	return tls.VersionName(state.Version) + "，" + tls.CipherSuiteName(state.CipherSuite)
}

// peerName 返回对端证书的名称和序列号；对端没有证书时返回空。
func peerName(state tls.ConnectionState) string {
	if len(state.PeerCertificates) == 0 {
		return ""
	}
	cert := state.PeerCertificates[0]
	return fmt.Sprintf("%s（序列号 %s）", cert.Subject.CommonName, pki.FormatSerial(cert.SerialNumber))
}
