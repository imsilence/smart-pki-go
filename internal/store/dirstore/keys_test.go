package dirstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

func TestDecryptKeyWrongPassphrase(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := pki.MarshalPrivateKey(key)
	enc, err := EncryptKey(der, []byte("right"))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := DecryptKey(enc, []byte("right")); err != nil || string(plain) != string(der) {
		t.Fatalf("正确的口令应解出原私钥，err=%v", err)
	}
	for _, wrong := range []string{"", "wrong", "right ", "righT", "pw", "0123456789abcdef0123456789abcdef"} {
		if _, err := DecryptKey(enc, []byte(wrong)); !errors.Is(err, store.ErrWrongPassphrase) {
			t.Errorf("口令 %q 错误时应返回 ErrWrongPassphrase，实际 %v", wrong, err)
		}
	}
}
