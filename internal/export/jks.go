package export

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"hash"
	"time"
	"unicode/utf16"
)

// JKS（Java KeyStore）的常量。
const (
	jksMagic       = 0xFEEDFEED
	jksVersion     = 2
	tagPrivateKey  = 1 // PrivateKeyEntry
	tagTrustedCert = 2 // TrustedCertificateEntry
	keySaltLen     = 20
)

// keyProtectorOID 是 Java 私钥保护算法的标识，参数为空。
var keyProtectorOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 42, 2, 17, 1, 1}

var whitener = []byte("Mighty Aphrodite")

type keyInfo struct {
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

type jksWriter struct {
	buf bytes.Buffer
	md  hash.Hash // 整个文件（不含末尾摘要）的 SHA-1，用于校验口令
}

// JKS 导出 PrivateKeyEntry：私钥、证书和证书链，chain[0] 是证书本身，别名为 alias。
func JKS(alias string, keyDER []byte, chain [][]byte, password []byte, now time.Time) ([]byte, error) {
	if len(keyDER) == 0 {
		return nil, ErrNoKey
	}
	certs, err := parseChain(chain)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("证书链为空")
	}
	encKey, err := protectKey(keyDER, password)
	if err != nil {
		return nil, err
	}
	w := newJKSWriter(1, password)
	w.entryHeader(tagPrivateKey, alias, now)
	w.blob(encKey)
	w.u32(uint32(len(certs)))
	for _, c := range certs {
		w.blob(c.Raw)
	}
	return w.finish()
}

// JKSTrustStore 导出信任库：每张证书是一个 TrustedCertificateEntry。
func JKSTrustStore(entries []TrustEntry, password []byte, now time.Time) ([]byte, error) {
	w := newJKSWriter(len(entries), password)
	for _, e := range entries {
		w.entryHeader(tagTrustedCert, e.Alias, now)
		w.blob(e.Cert.Raw)
	}
	return w.finish()
}

func newJKSWriter(count int, password []byte) *jksWriter {
	w := &jksWriter{md: sha1.New()}
	w.md.Write(utf16be(password))
	w.md.Write(whitener)
	w.u32(jksMagic)
	w.u32(jksVersion)
	w.u32(uint32(count))
	return w
}

func (w *jksWriter) u16(v uint16) { w.bytes(binary.BigEndian.AppendUint16(nil, v)) }

func (w *jksWriter) u32(v uint32) { w.bytes(binary.BigEndian.AppendUint32(nil, v)) }

// bytes 写入数据，并更新摘要。
func (w *jksWriter) bytes(data []byte) {
	w.buf.Write(data)
	w.md.Write(data)
}

// blob 写入带 4 字节长度前缀的数据。
func (w *jksWriter) blob(data []byte) {
	w.u32(uint32(len(data)))
	w.bytes(data)
}

// entryHeader 写入条目头：类型、别名和创建时间。
func (w *jksWriter) entryHeader(tag int, alias string, now time.Time) {
	w.u32(uint32(tag))
	w.string(alias)
	w.bytes(binary.BigEndian.AppendUint64(nil, uint64(now.UnixMilli())))
}

// string 写入 Java 的 UTF 字符串：2 字节长度加 UTF-8 字节。
func (w *jksWriter) string(s string) {
	w.u16(uint16(len(s)))
	w.bytes([]byte(s))
}

// finish 在末尾追加口令校验摘要并返回文件内容。
func (w *jksWriter) finish() ([]byte, error) {
	w.bytes(w.md.Sum(nil))
	return w.buf.Bytes(), nil
}

// utf16be 把口令转换为 Java 使用的 UTF-16 大端编码。
func utf16be(password []byte) []byte {
	units := utf16.Encode([]rune(string(password)))
	out := make([]byte, 0, len(units)*2)
	for _, u := range units {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}

// protectKey 用 Java KeyProtector 的方式加密 PKCS#8 私钥：随机 20 字节盐，
// 逐段生成异或密钥（每段为 SHA-1(口令 || 上一段)），加密后附上 SHA-1(口令 || 明文) 用于校验，
// 最后包装成 AlgorithmIdentifier 为 keyProtectorOID 的 EncryptedPrivateKeyInfo。
func protectKey(plain, password []byte) ([]byte, error) {
	pw := utf16be(password)
	salt := make([]byte, keySaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	rounds := (len(plain) + keySaltLen - 1) / keySaltLen
	xorKey := make([]byte, 0, rounds*keySaltLen)
	digest := salt
	md := sha1.New()
	for range rounds {
		md.Reset()
		md.Write(pw)
		md.Write(digest)
		digest = md.Sum(nil)
		xorKey = append(xorKey, digest...)
	}
	enc := make([]byte, len(plain))
	for i := range plain {
		enc[i] = plain[i] ^ xorKey[i]
	}
	md.Reset()
	md.Write(pw)
	md.Write(plain)
	body := append(append(append([]byte{}, salt...), enc...), md.Sum(nil)...)
	return asn1.Marshal(keyInfo{Algo: pkix.AlgorithmIdentifier{Algorithm: keyProtectorOID}, PrivateKey: body})
}
