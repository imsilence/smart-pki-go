package export

import (
	"bytes"
	"time"

	"github.com/pavlo-v-chernykh/keystore-go/v4"
)

// jksCertificate 把 DER 编码的证书转换为 keystore-go 的证书条目。
func jksCertificate(der []byte) keystore.Certificate {
	return keystore.Certificate{Type: "X.509", Content: der}
}

// JKS 导出 PrivateKeyEntry：私钥、证书和证书链，chain[0] 是证书本身，别名为 alias。
func JKS(alias string, keyDER []byte, chain [][]byte, password []byte, now time.Time) ([]byte, error) {
	ks := keystore.New()
	entry := keystore.PrivateKeyEntry{CreationTime: now, PrivateKey: keyDER}
	for _, der := range chain {
		entry.CertificateChain = append(entry.CertificateChain, jksCertificate(der))
	}
	if err := ks.SetPrivateKeyEntry(alias, entry, password); err != nil {
		return nil, err
	}
	return storeJKS(&ks, password)
}

// JKSTrustStore 导出信任库：每张证书是一个 TrustedCertificateEntry。
func JKSTrustStore(entries []TrustEntry, password []byte, now time.Time) ([]byte, error) {
	ks := keystore.New()
	for _, e := range entries {
		entry := keystore.TrustedCertificateEntry{CreationTime: now, Certificate: jksCertificate(e.Cert.Raw)}
		if err := ks.SetTrustedCertificateEntry(e.Alias, entry); err != nil {
			return nil, err
		}
	}
	return storeJKS(&ks, password)
}

// storeJKS 把密钥库编码为 JKS 文件。
func storeJKS(ks *keystore.KeyStore, password []byte) ([]byte, error) {
	var buf bytes.Buffer
	if err := ks.Store(&buf, password); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
