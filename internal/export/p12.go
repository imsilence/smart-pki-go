package export

import (
	"crypto/x509"
	"errors"
	"fmt"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// P12 把私钥、证书和证书链导出为 PKCS#12 密钥库，chain[0] 是证书本身。
// legacy 为 true 时使用 RC2-40 和 3DES，以兼容老系统；否则使用 PBES2（AES-256-CBC + PBKDF2）。
func P12(keyDER []byte, chain [][]byte, password []byte, legacy bool) ([]byte, error) {
	if len(keyDER) == 0 {
		return nil, ErrNoKey
	}
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, fmt.Errorf("解析私钥失败：%w", err)
	}
	certs, err := parseChain(chain)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("证书链为空")
	}
	return encoder(legacy).Encode(key, certs[0], certs[1:], string(password))
}

// P12TrustStore 把一组 CA 证书导出为 PKCS#12 信任库，每张证书是一个 trustedCertEntry。
func P12TrustStore(entries []TrustEntry, password []byte, legacy bool) ([]byte, error) {
	list := make([]pkcs12.TrustStoreEntry, 0, len(entries))
	for _, e := range entries {
		list = append(list, pkcs12.TrustStoreEntry{Cert: e.Cert, FriendlyName: e.Alias})
	}
	return encoder(legacy).EncodeTrustStoreEntries(list, string(password))
}

func encoder(legacy bool) *pkcs12.Encoder {
	if legacy {
		return pkcs12.LegacyRC2
	}
	return pkcs12.Modern
}
