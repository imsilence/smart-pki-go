package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// DefaultKey 是未指定密钥类型时使用的类型。
const DefaultKey = "ecdsa-p256"

// KeySpecs 是 --key 可取的全部值。
var KeySpecs = []string{"ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa-2048", "rsa-4096", "rsa-8192", "ed25519"}

var curves = map[string]elliptic.Curve{"ecdsa-p256": elliptic.P256(), "ecdsa-p384": elliptic.P384(), "ecdsa-p521": elliptic.P521()}

var rsaSizes = map[string]int{"rsa-2048": 2048, "rsa-4096": 4096, "rsa-8192": 8192}

// GenerateKey 按类型生成私钥，类型见 KeySpecs。
func GenerateKey(spec string) (crypto.Signer, error) {
	switch spec {
	case "", DefaultKey:
		return ecdsa.GenerateKey(curves[DefaultKey], rand.Reader)
	case "ecdsa-p384", "ecdsa-p521":
		return ecdsa.GenerateKey(curves[spec], rand.Reader)
	case "rsa-2048", "rsa-4096", "rsa-8192":
		return rsa.GenerateKey(rand.Reader, rsaSizes[spec])
	case "ed25519":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	default:
		return nil, fmt.Errorf("不支持的密钥类型 %q，可选：%v", spec, KeySpecs)
	}
}

// ParsePrivateKey 解析 PKCS#8、PKCS#1（RSA）或 SEC1（EC）编码的私钥。
func ParsePrivateKey(der []byte) (crypto.Signer, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return toSigner(key)
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("无法解析私钥：不是 PKCS#8、PKCS#1 或 EC 格式的私钥")
}

// ParsePrivateKeyPEM 解析未加密的私钥 PEM 文件。
func ParsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return nil, errors.New("文件中没有私钥")
		}
		switch block.Type {
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("私钥是加密的，需要先解密")
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			return ParsePrivateKey(block.Bytes)
		}
		data = rest
	}
}

// MarshalPrivateKey 把私钥编码为 PKCS#8 DER。
func MarshalPrivateKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("编码私钥失败：%w", err)
	}
	return der, nil
}

// EncodePrivateKeyPEM 输出未加密的私钥 PEM。
func EncodePrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := MarshalPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// CheckKeyMatches 检查私钥与证书的公钥是否是同一把密钥。
func CheckKeyMatches(key crypto.Signer, cert *x509.Certificate) error {
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return fmt.Errorf("编码公钥失败：%w", err)
	}
	if !bytes.Equal(pub, cert.RawSubjectPublicKeyInfo) {
		return errors.New("私钥与证书的公钥不匹配")
	}
	return nil
}

// DescribePublicKey 返回公钥的算法和长度，如 "RSA 2048"、"ECDSA P-256"、"Ed25519"。
func DescribePublicKey(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("%T", pub)
	}
}

func toSigner(key any) (crypto.Signer, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("不支持的私钥类型 %T", key)
	}
	return signer, nil
}

// ParseCertificates 解析 PEM（可含多张）或 DER 格式的证书文件。
func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析证书失败：%w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, errors.New("文件中没有证书，或证书格式无法解析")
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// EncodeCertificatePEM 输出证书的 PEM 编码。
func EncodeCertificatePEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// PublicKeysEqual 报告两个公钥是否是同一把密钥。
func PublicKeysEqual(a, b crypto.PublicKey) bool {
	da, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	db, err := x509.MarshalPKIXPublicKey(b)
	return err == nil && bytes.Equal(da, db)
}
