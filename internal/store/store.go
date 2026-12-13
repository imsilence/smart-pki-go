// Package store 定义证书库的记录类型和访问接口。
//
// 命令层和证书逻辑只通过 Store 接口访问证书库，不接触目录布局、口令派生等细节。
package store

import (
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"github.com/imsilence/smart-pki-go/internal/pki"
)

// 读取或操作不存在的条目时返回。
var ErrNotFound = errors.New("条目不存在")

// ErrLocked 表示另一个进程正在修改根目录。
var ErrLocked = errors.New("根目录已被锁定")

// ErrPassphraseRequired 表示需要口令才能使用私钥，但无法获得口令。
var ErrPassphraseRequired = errors.New("需要口令")

// ErrNameTaken 表示名称已被中间 CA、证书或待签发的 CSR 占用。
var ErrNameTaken = errors.New("名称已被占用")

// ErrWrongPassphrase 表示口令错误。
var ErrWrongPassphrase = errors.New("口令错误")

// DuplicateError 表示根目录中有同名的中间 CA、证书或待签发 CSR。
type DuplicateError struct{ Names []string }

func (e *DuplicateError) Error() string { return "存在重名的条目" }

// CertInfo 是一个版本的证书。
type CertInfo struct {
	DER                 []byte
	Subject, IssuerName pki.Subject
	SANs                []string
	Serial              *big.Int
	NotBefore, NotAfter time.Time
	IsCA                bool
	AuthorityKeyID      []byte // 签发者的 SKI，用于找到实际签发该版本的 CA
}

// Certificate 解析并返回证书。
func (c CertInfo) Certificate() (*x509.Certificate, error) {
	return x509.ParseCertificate(c.DER)
}

// InfoFromDER 从证书 DER 中提取展示和索引所需的字段。
func InfoFromDER(der []byte) (CertInfo, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return CertInfo{}, err
	}
	return CertInfo{
		DER:            der,
		Subject:        pki.PKIXName(cert.Subject),
		IssuerName:     pki.PKIXName(cert.Issuer),
		SANs:           pki.FormatSANs(cert.DNSNames, cert.IPAddresses, cert.EmailAddresses, cert.URIs),
		Serial:         cert.SerialNumber,
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
		IsCA:           cert.IsCA,
		AuthorityKeyID: cert.AuthorityKeyId,
	}, nil
}

// RevokedInfo 是一条吊销记录。
type RevokedInfo struct {
	Serial    *big.Int
	RevokedAt time.Time
	Reason    int
}

// CRLInfo 是一个 CA 版本的 CRL。
type CRLInfo struct {
	DER                    []byte
	IssuerSerial           *big.Int // 签发该 CRL 的 CA 版本；nil 表示当前版本
	ThisUpdate, NextUpdate time.Time
}

// CARecord 是一个 CA（根 CA 或中间 CA）。
type CARecord struct {
	Ref, Name  string // 根 CA 的 Ref 为 "."，Name 为 "root"
	Current    CertInfo
	Versions   []CertInfo // archive/ 中的历史版本
	HasKey     bool       // 工具是否持有私钥
	PrivateKey []byte     // PKCS#8 DER；未持有或尚未获得口令时为 nil
	Protected  bool       // 私钥只以带口令的形式保存
	Revoked    []RevokedInfo
	CRLs       []CRLInfo
}

// CertRecord 是一张终端证书。
type CertRecord struct {
	Ref, Name string
	Issuer    string // 签发者的 CA 引用
	Current   CertInfo
	Versions  []CertInfo // archive/ 中的历史版本
	HasKey    bool
	// PrivateKey 是 PKCS#8 DER；未持有或尚未获得口令时为 nil。
	PrivateKey []byte
	Protected  bool
}

// HasCurrent 表示证书有当前版本；当前版本被吊销后为 false。
func (r *CertRecord) HasCurrent() bool { return r.Current.DER != nil }

// PendingRecord 是已生成私钥和 CSR、尚未签发的条目。
type PendingRecord struct {
	Name       string
	CSR        []byte // PEM
	HasKey     bool
	PrivateKey []byte
	Protected  bool
}

// DeletedEntry 是已被逻辑删除（*.deleted 目录）的条目。
type DeletedEntry struct {
	Name     string // 带后缀的目录名，如 server1.20261213-091500.deleted
	Kind     string // ca、cert 或 csr
	CN       string
	NotAfter time.Time
}

// RootConfig 是根目录下的 config.json。
type RootConfig struct {
	CRLURL string `json:"crl_url"`
}

// KeyMaterial 是写入私钥时给出的材料。DER 为 nil 表示工具不持有私钥。
type KeyMaterial struct {
	DER        []byte // PKCS#8 DER，已解密
	Passphrase []byte // 未给出时由存储实现生成随机口令
	Protected  bool   // 只保存带口令的私钥，此时必须给出 Passphrase
}

// Store 是证书库的访问接口。读取方法不需要口令，也不提示输入口令；
// CAKey 和 CertKey 在需要时提示输入口令。
type Store interface {
	CA(ref string) (*CARecord, error)
	CAs() ([]*CARecord, error) // 整棵树中的所有 CA，根 CA 在前
	CAKey(ref string) ([]byte, error)
	Cert(ref string) (*CertRecord, error)
	Certs() ([]*CertRecord, error) // 所有签发者下的所有证书，包括没有当前版本的
	CertKey(ref string) ([]byte, error)
	KeyFiles(ref string) (enc, pass []byte, ok bool, err error)
	Pending(name string) (*PendingRecord, error)
	PendingAll() ([]PendingRecord, error)
	Deleted() ([]DeletedEntry, error)
	CABundle() ([]byte, error)    // 根目录下的 ca-bundle.pem
	RootCross() ([][]byte, error) // ca-cross.pem 中各证书的 DER
	Config() (RootConfig, error)

	// 修改方法：证书和私钥文件要么完整生效，要么保持原状。链文件内容由上层计算后传入。
	InitRoot(ca CARecord, key KeyMaterial, config RootConfig) error
	CreateIntermediate(issuerRef string, ca CARecord, key KeyMaterial, chainPEM []byte) error
	CreatePending(pending PendingRecord, key KeyMaterial) error
	// IssueCert 写入证书、私钥和链文件；removePending 为 true 时把 csr/<name>/ 中的私钥移入证书目录。
	IssueCert(issuerRef string, cert CertRecord, key KeyMaterial, chainPEM []byte, removePending bool) error
	// RenewCA 把当前版本移入 archive/ 后写入新版本；key.DER 为 nil 表示沿用原私钥。
	// chains 是其下所有证书刷新后的链文件，键为证书引用。
	RenewCA(ref string, version CertInfo, key KeyMaterial, chains map[string][]byte) error
	WriteRootCross(crossDER []byte) error
	RenewCert(ref string, version CertInfo, key KeyMaterial, chainPEM []byte) error
	// RevokeCert 写入吊销记录；serial 为 nil 表示当前版本，此时把当前版本的文件移入 archive/。
	RevokeCert(certRef string, serial *big.Int, info RevokedInfo) error
	RevokeCA(caRef string, info RevokedInfo) error
	WriteCRL(caRef string, crlDER []byte) error
	MarkDeleted(ref string, timestamp string) error

	Close() error
}
