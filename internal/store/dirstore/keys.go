package dirstore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:staticcheck // 兼容 OpenSSL 用 des3 加密的私钥
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // 兼容 OpenSSL 用 SHA1 作为 PRF 的私钥
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"

	"github.com/imsilence/smart-pki-go/internal/store"
)

// 写入加密私钥时固定使用的参数：PBKDF2-HMAC-SHA256 + AES-256-CBC。
const (
	pbkdf2Iterations = 600000 // OWASP 对 PBKDF2-HMAC-SHA256 的建议值
	passphraseBytes  = 24     // 随机口令的字节数，编码为 URL-safe base64
	promptAttempts   = 3      // 终端输入口令的最大尝试次数
)

var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidAES128CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidDES3CBC    = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}

	prfs = map[string]func() hash.Hash{
		oidHMACSHA1.String():   sha1.New,
		oidHMACSHA256.String(): sha256.New,
		oidHMACSHA512.String(): sha512.New,
	}
	ciphers = map[string]struct {
		keyLen   int
		newBlock func([]byte) (cipher.Block, error)
	}{
		oidAES128CBC.String(): {16, aes.NewCipher},
		oidAES192CBC.String(): {24, aes.NewCipher},
		oidAES256CBC.String(): {32, aes.NewCipher},
		oidDES3CBC.String():   {24, des.NewTripleDESCipher},
	}
)

type encryptedPrivateKeyInfo struct {
	Algo          algorithmIdentifier
	EncryptedData []byte
}

// algorithmIdentifier 与 pkix.AlgorithmIdentifier 相同，但 Parameters 不带 [0] 标签：
// AlgorithmIdentifier 的参数按 ASN.1 类型直接放入，例如 PBES2 的参数是 SEQUENCE。
type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type encryptionScheme struct {
	OID asn1.ObjectIdentifier
	IV  []byte
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

// pbes2Params 是 PBES2 的参数：两个 AlgorithmIdentifier 直接放在 SEQUENCE 中，不带标签。
type pbes2Params struct {
	KDF algorithmIdentifier
	Enc encryptionScheme
}

// EncryptKey 用口令加密 PKCS#8 私钥，返回加密的 PKCS#8 PEM。
func EncryptKey(der, password []byte) ([]byte, error) {
	salt, iv := make([]byte, 16), make([]byte, aes.BlockSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, string(password), salt, pbkdf2Iterations, 32)
	if err != nil {
		return nil, err
	}
	data := pad(der, aes.BlockSize)
	block, _ := aes.NewCipher(key)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)

	kdfParams, err := asn1.Marshal(pbkdf2Params{Salt: salt, Iterations: pbkdf2Iterations, PRF: pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: asn1.NullRawValue}})
	if err != nil {
		return nil, err
	}
	params, err := asn1.Marshal(pbes2Params{
		KDF: algorithmIdentifier{Algorithm: oidPBKDF2, Parameters: rawValue(kdfParams)},
		Enc: encryptionScheme{OID: oidAES256CBC, IV: iv},
	})
	if err != nil {
		return nil, err
	}
	info, err := asn1.Marshal(encryptedPrivateKeyInfo{
		Algo:          algorithmIdentifier{Algorithm: oidPBES2, Parameters: rawValue(params)},
		EncryptedData: data,
	})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: info}), nil
}

// DecryptKey 解密加密的 PKCS#8 私钥，返回 PKCS#8 DER。口令错误时返回 store.ErrWrongPassphrase。
func DecryptKey(data, password []byte) ([]byte, error) {
	return decryptKey(data, password, map[string][]byte{})
}

// decryptKey 按（口令，盐，迭代次数，PRF）在 cache 中缓存派生出的密钥，避免同一命令中重复计算。
func decryptKey(data, password []byte, cache map[string][]byte) ([]byte, error) {
	wrong := func(err error) ([]byte, error) {
		if errors.Is(err, store.ErrWrongPassphrase) || errors.Is(err, errPadding) || isAsn1Error(err) {
			return nil, store.ErrWrongPassphrase
		}
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		return nil, errors.New("不是加密的 PKCS#8 私钥（ENCRYPTED PRIVATE KEY）")
	}
	var info encryptedPrivateKeyInfo
	if _, err := asn1.Unmarshal(block.Bytes, &info); err != nil {
		return nil, err
	}
	if !info.Algo.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("不支持的私钥加密方式 %s，只支持 PBES2", info.Algo.Algorithm)
	}
	// 早期版本把 KDF 和加密算法分别包在 [0]、[1] 中，读取时两种写法都接受。
	var raw struct {
		KDF, EncDER asn1.RawValue
	}
	if _, err := asn1.Unmarshal(unwrapped(info.Algo.Parameters), &raw); err != nil {
		return nil, err
	}
	var kdf algorithmIdentifier
	if _, err := asn1.Unmarshal(unwrapped(raw.KDF), &kdf); err != nil {
		return nil, err
	}
	if !kdf.Algorithm.Equal(oidPBKDF2) {
		return nil, errors.New("不支持的密钥派生函数，只支持 PBKDF2")
	}
	salt, iterations, prf, err := parsePBKDF2(unwrapped(kdf.Parameters))
	if err != nil {
		return nil, err
	}
	var enc encryptionScheme
	if _, err := asn1.Unmarshal(unwrapped(raw.EncDER), &enc); err != nil {
		return nil, err
	}
	newHash, ok := prfs[prf.String()]
	if !ok {
		return nil, fmt.Errorf("不支持的 PRF %s", prf)
	}
	spec, ok := ciphers[enc.OID.String()]
	if !ok {
		return nil, fmt.Errorf("不支持的加密算法 %s", enc.OID)
	}
	key, err := deriveKey(cache, newHash, password, salt, iterations, spec.keyLen)
	if err != nil {
		return nil, err
	}
	bc, err := spec.newBlock(key)
	if err != nil {
		return nil, err
	}
	if len(info.EncryptedData) == 0 || len(info.EncryptedData)%bc.BlockSize() != 0 || len(enc.IV) != bc.BlockSize() {
		return nil, store.ErrWrongPassphrase
	}
	plain := make([]byte, len(info.EncryptedData))
	cipher.NewCBCDecrypter(bc, enc.IV).CryptBlocks(plain, info.EncryptedData)
	if plain, err = unpad(plain); err != nil {
		return wrong(err)
	}
	// PKCS#8 的明文以 SEQUENCE 开头；口令错误时解密结果几乎不可能满足这一点。
	if plain[0] != 0x30 {
		return nil, store.ErrWrongPassphrase
	}
	return plain, nil
}

var errPadding = errors.New("填充无效")

func isAsn1Error(err error) bool {
	var structural asn1.StructuralError
	var syntax asn1.SyntaxError
	return errors.As(err, &structural) || errors.As(err, &syntax)
}

// unwrapped 返回算法参数的 DER，去掉早期版本错误添加的 [0] / [1] 标签。
// 早期版本写出的加密私钥 openssl 无法打开，但工具自己能读；为了这些旧文件仍可使用，读取时两种写法都接受。
func unwrapped(rv asn1.RawValue) []byte {
	if rv.Class == asn1.ClassContextSpecific && rv.IsCompound && (rv.Tag == 0 || rv.Tag == 1) {
		return rv.Bytes
	}
	return rv.FullBytes
}

// parsePBKDF2 解析 PBKDF2 参数，PRF 缺省为 HMAC-SHA1。
// 早期版本把 PRF 包在 [0] 里，这里两种写法都接受。
func parsePBKDF2(der []byte) (salt []byte, iterations int, prf asn1.ObjectIdentifier, err error) {
	children, err := rawChildren(der)
	if err != nil || len(children) < 2 {
		return nil, 0, nil, errors.New("无法解析 PBKDF2 参数")
	}
	if _, err = asn1.Unmarshal(children[0].FullBytes, &salt); err != nil {
		return nil, 0, nil, err
	}
	if _, err = asn1.Unmarshal(children[1].FullBytes, &iterations); err != nil {
		return nil, 0, nil, err
	}
	prf = oidHMACSHA1
	if len(children) < 3 {
		return salt, iterations, prf, nil
	}
	// 第三个元素是 [0] 显式标签的 AlgorithmIdentifier；兼容未加标签的写法。
	c := children[2]
	var alg pkix.AlgorithmIdentifier
	if c.Class == asn1.ClassContextSpecific {
		_, err = asn1.Unmarshal(c.Bytes, &alg)
	} else {
		_, err = asn1.Unmarshal(c.FullBytes, &alg)
	}
	if err != nil {
		return nil, 0, nil, err
	}
	prf = alg.Algorithm
	return salt, iterations, prf, err
}

// rawChildren 返回一个 ASN.1 构造类型中的各个元素。
func rawChildren(der []byte) ([]asn1.RawValue, error) {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return nil, err
	}
	children := []asn1.RawValue{}
	rest := outer.Bytes
	for len(rest) > 0 {
		var child asn1.RawValue
		remaining, err := asn1.Unmarshal(rest, &child)
		if err != nil {
			return nil, err
		}
		children = append(children, child)
		rest = remaining
	}
	return children, nil
}

func deriveKey(cache map[string][]byte, h func() hash.Hash, password, salt []byte, iterations, keyLen int) ([]byte, error) {
	id := fmt.Sprintf("%d|%x|%x", iterations, salt, password)
	if key, ok := cache[id]; ok {
		return key, nil
	}
	key, err := pbkdf2.Key(h, string(password), salt, iterations, keyLen)
	if err != nil {
		return nil, err
	}
	cache[id] = key
	return key, nil
}

func pad(data []byte, size int) []byte {
	n := size - len(data)%size
	out := make([]byte, len(data)+n)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

func unpad(data []byte) ([]byte, error) {
	n := int(data[len(data)-1])
	if n == 0 || n > len(data) {
		return nil, errPadding
	}
	for _, b := range data[len(data)-n:] {
		if int(b) != n {
			return nil, errPadding
		}
	}
	return data[:len(data)-n], nil
}

func rawValue(der []byte) asn1.RawValue { return asn1.RawValue{FullBytes: der} }

// keyMaterial 是目录中的一把私钥及其保存方式。
type keyMaterial struct {
	DER, Passphrase []byte // DER 为 PKCS#8；尚未获得口令时为 nil
	HasKey          bool   // 目录中是否有私钥文件
	Protected       bool   // 只保存了带口令的私钥
}

// loadKey 读取 dir 下的 <base>.key 或 <base>.key.enc。
//   - 目录中没有私钥文件时 HasKey 为 false。
//   - 有明文私钥时直接读取，口令取自同目录的口令文件。
//   - 只有加密私钥时，依次尝试口令文件、使用者提供的口令、终端输入的口令（仅 allowPrompt 为 true 时）；
//     无法获得口令时 DER 为 nil，不报错。
func (s *Store) loadKey(dir, base string, allowPrompt bool) (keyMaterial, error) {
	plainPath, encPath, passPath := keyPaths(dir, base)
	plain, plainErr := os.ReadFile(plainPath)
	if plainErr != nil && !errors.Is(plainErr, os.ErrNotExist) {
		return keyMaterial{}, plainErr
	}
	pass, err := readPassphrase(passPath)
	if err != nil {
		return keyMaterial{}, err
	}
	if plainErr == nil {
		block, _ := pem.Decode(plain)
		if block == nil || block.Type != "PRIVATE KEY" {
			return keyMaterial{}, fmt.Errorf("%s 不是 PKCS#8 私钥", plainPath)
		}
		return keyMaterial{DER: block.Bytes, Passphrase: pass, HasKey: true}, nil
	}
	enc, err := os.ReadFile(encPath)
	if errors.Is(err, os.ErrNotExist) {
		return keyMaterial{}, nil
	}
	if err != nil {
		return keyMaterial{}, err
	}
	km := keyMaterial{HasKey: true, Protected: true}
	candidates := append([][]byte{pass}, s.prompted...)
	if len(s.opts.Passphrase) > 0 {
		candidates = append(candidates, s.opts.Passphrase)
	}
	for _, candidate := range candidates {
		if len(candidate) == 0 {
			continue
		}
		der, err := decryptKey(enc, candidate, s.derived)
		if err == nil {
			km.DER, km.Passphrase = der, candidate
			return km, nil
		}
		if !errors.Is(err, store.ErrWrongPassphrase) {
			return keyMaterial{}, err
		}
	}
	if !allowPrompt || s.opts.Prompt == nil {
		return km, nil
	}
	for range promptAttempts {
		candidate, err := s.opts.Prompt()
		if err != nil {
			return keyMaterial{}, err
		}
		der, err := decryptKey(enc, candidate, s.derived)
		if err == nil {
			s.prompted = append(s.prompted, candidate)
			km.DER, km.Passphrase = der, candidate
			return km, nil
		}
		if !errors.Is(err, store.ErrWrongPassphrase) {
			return keyMaterial{}, err
		}
	}
	return keyMaterial{}, store.ErrWrongPassphrase
}

// keyState 返回 dir 下私钥文件的保存情况。
func keyState(dir, base string) (hasKey, protected bool, err error) {
	plainPath, encPath, _ := keyPaths(dir, base)
	if _, err := os.Stat(plainPath); err == nil {
		return true, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, false, err
	}
	if _, err := os.Stat(encPath); err == nil {
		return true, true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, false, err
	}
	return false, false, nil
}

// stageKey 安排写入 dir 下的私钥文件：受保护时只写 <base>.key.enc，否则同时写
// <base>.key、<base>.key.enc 和口令文件 <base>.pass。DER 为 nil 时不写任何文件。
func (t *tx) stageKey(dir, base string, km store.KeyMaterial) error {
	if km.DER == nil {
		return nil
	}
	if km.Protected && len(km.Passphrase) == 0 {
		return errors.New("受保护的私钥必须提供口令")
	}
	plainPath, encPath, passPath := keyPaths(dir, base)
	if km.Protected {
		// 明文私钥和口令文件不再需要。
		t.remove(plainPath)
		t.remove(passPath)
		enc, err := EncryptKey(km.DER, km.Passphrase)
		if err != nil {
			return err
		}
		return t.set(encPath, enc, 0600)
	}
	pass := km.Passphrase
	if len(pass) == 0 {
		var err error
		if pass, err = randomPassphrase(); err != nil {
			return err
		}
	}
	enc, err := EncryptKey(km.DER, pass)
	if err != nil {
		return err
	}
	for path, data := range map[string][]byte{
		plainPath: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: km.DER}),
		encPath:   enc,
		passPath:  append([]byte(pass), '\n'),
	} {
		if err := t.set(path, data, 0600); err != nil {
			return err
		}
	}
	return nil
}

// archiveKey 安排把 dir 下当前的私钥文件移入 archive/，文件名加上序列号前缀：
// 有明文私钥时保留 <serial>.key，否则保留 <serial>.key.enc 和 <serial>.pass。
func (t *tx) archiveKey(dir, base string, serial string) error {
	plainPath, encPath, passPath := keyPaths(dir, base)
	if _, err := os.Stat(plainPath); err == nil {
		t.move(plainPath, filepath.Join(dir, "archive", serial+".key"))
		t.remove(encPath)
		t.remove(passPath)
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(encPath); err == nil {
		t.move(encPath, filepath.Join(dir, "archive", serial+".key.enc"))
		if _, err := os.Stat(passPath); err == nil {
			t.move(passPath, filepath.Join(dir, "archive", serial+".pass"))
		}
	}
	return nil
}

func keyPaths(dir, base string) (plain, enc, pass string) {
	return filepath.Join(dir, base+".key"), filepath.Join(dir, base+".key.enc"), filepath.Join(dir, base+".pass")
}

// readPassphrase 读取口令文件，文件不存在时返回 nil。
func readPassphrase(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(data, "\r\n"), nil
}

func randomPassphrase() ([]byte, error) {
	buf := make([]byte, passphraseBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return []byte(base64.RawURLEncoding.EncodeToString(buf)), nil
}

// KeyFiles 返回条目保存的加密私钥（PEM）和口令文件的内容；没有加密副本时 ok 为 false。
func (s *Store) KeyFiles(ref string) (enc, pass []byte, ok bool, err error) {
	if err := s.refresh(); err != nil {
		return nil, nil, false, err
	}
	e, err := s.lookup(ref)
	if err != nil {
		return nil, nil, false, err
	}
	base := e.name
	if e.kind == kindCA {
		base = "ca"
	}
	_, encPath, passPath := keyPaths(e.dir, base)
	enc, err = os.ReadFile(encPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	pass, err = os.ReadFile(passPath)
	if err != nil {
		return nil, nil, false, err
	}
	return enc, pass, true, nil
}
