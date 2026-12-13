// Package dirstore 是以目录形式保存证书库的 store.Store 实现，目录布局见设计文档 4.1。
package dirstore

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

// Options 是打开目录时的可选参数。
type Options struct {
	Passphrase []byte                 // 由 --passphrase-file 或环境变量提供的口令
	Prompt     func() ([]byte, error) // 在终端下提示输入口令；非终端下为 nil
}

// Store 把证书库保存在一个根目录下。
type Store struct {
	root     string
	opts     Options
	index    *index
	derived  map[string][]byte // 派生密钥缓存
	prompted [][]byte          // 本次运行中在终端输入过的口令
}

// Open 打开根目录。目录不存在时延后到第一次修改时创建。
func Open(root string, opts Options) *Store {
	return &Store{root: root, opts: opts, derived: map[string][]byte{}}
}

// Close 释放资源。
func (s *Store) Close() error { return nil }

// refresh 重新扫描根目录，并检查名称是否冲突。
func (s *Store) refresh() error {
	ix, err := scanIndex(s.root)
	if err != nil {
		return err
	}
	if err := ix.checkDuplicates(); err != nil {
		return fmt.Errorf("根目录中存在重名的条目（%s），请手工处理后再执行命令", strings.Join(err.(*store.DuplicateError).Names, "、"))
	}
	s.index = ix
	return nil
}

func (s *Store) caEntry(ref string) (entry, error) {
	path, err := pki.ParseCARef(ref)
	if err != nil {
		return entry{}, err
	}
	return s.index.ca(path)
}

func (s *Store) CA(ref string) (*store.CARecord, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	e, err := s.caEntry(ref)
	if err != nil {
		return nil, err
	}
	return s.loadCA(e)
}

func (s *Store) CAs() ([]*store.CARecord, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	root, err := s.index.ca(nil)
	if err != nil {
		return nil, err
	}
	cas := []*store.CARecord{}
	for _, e := range append([]entry{root}, s.index.cas...) {
		rec, err := s.loadCA(e)
		if err != nil {
			return nil, err
		}
		cas = append(cas, rec)
	}
	return cas, nil
}

// CAKey 返回 CA 的私钥，必要时提示输入口令。
func (s *Store) CAKey(ref string) ([]byte, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	e, err := s.caEntry(ref)
	if err != nil {
		return nil, err
	}
	km, err := s.loadKey(e.dir, "ca", true)
	if err != nil {
		return nil, fmt.Errorf("读取中间 CA %q 的私钥失败：%w", e.name, err)
	}
	if !km.HasKey {
		return nil, fmt.Errorf("CA %q 没有私钥", e.name)
	}
	if km.DER == nil {
		return nil, store.ErrPassphraseRequired
	}
	return km.DER, nil
}

func (s *Store) loadCA(e entry) (*store.CARecord, error) {
	der, err := readPEMFirst(filepath.Join(e.dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	rec := &store.CARecord{Ref: e.ref(), Name: e.name}
	if rec.Current, err = store.InfoFromDER(der); err != nil {
		return nil, fmt.Errorf("解析 %s 失败：%w", filepath.Join(e.dir, "ca.crt"), err)
	}
	if rec.Versions, err = archivedCerts(e.dir); err != nil {
		return nil, err
	}
	if rec.HasKey, rec.Protected, err = keyState(e.dir, "ca"); err != nil {
		return nil, err
	}
	if rec.Revoked, err = readRevoked(e.dir); err != nil {
		return nil, err
	}
	if rec.CRLs, err = readCRLs(e.dir); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *Store) Cert(ref string) (*store.CertRecord, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	e, err := s.index.cert(ref)
	if err != nil {
		return nil, err
	}
	return s.loadCert(e)
}

func (s *Store) Certs() ([]*store.CertRecord, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	certs := []*store.CertRecord{}
	for _, e := range s.index.certs {
		rec, err := s.loadCert(e)
		if err != nil {
			return nil, err
		}
		certs = append(certs, rec)
	}
	return certs, nil
}

// CertKey 返回证书的私钥，必要时提示输入口令。
func (s *Store) CertKey(ref string) ([]byte, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	e, err := s.index.cert(ref)
	if err != nil {
		return nil, err
	}
	km, err := s.loadKey(e.dir, e.name, true)
	if err != nil {
		return nil, fmt.Errorf("读取证书 %q 的私钥失败：%w", e.name, err)
	}
	if !km.HasKey {
		return nil, fmt.Errorf("证书 %q 没有私钥", e.name)
	}
	if km.DER == nil {
		return nil, store.ErrPassphraseRequired
	}
	return km.DER, nil
}

func (s *Store) loadCert(e entry) (*store.CertRecord, error) {
	rec := &store.CertRecord{Ref: e.name, Name: e.name, Issuer: caRef(e.caPath)}
	if der, err := readPEMFirst(filepath.Join(e.dir, e.name+".crt")); err == nil {
		if rec.Current, err = store.InfoFromDER(der); err != nil {
			return nil, fmt.Errorf("解析 %s 失败：%w", filepath.Join(e.dir, e.name+".crt"), err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var err error
	if rec.Versions, err = archivedCerts(e.dir); err != nil {
		return nil, err
	}
	if rec.HasKey, rec.Protected, err = keyState(e.dir, e.name); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *Store) Pending(name string) (*store.PendingRecord, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	e, err := s.index.pending(name)
	if err != nil {
		return nil, err
	}
	csr, err := os.ReadFile(filepath.Join(e.dir, name+".csr"))
	if err != nil {
		return nil, err
	}
	km, err := s.loadKey(e.dir, name, false)
	if err != nil {
		return nil, err
	}
	return &store.PendingRecord{Name: name, CSR: csr, HasKey: km.HasKey, PrivateKey: km.DER, Protected: km.Protected}, nil
}

func (s *Store) PendingAll() ([]*store.PendingRecord, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	out := []*store.PendingRecord{}
	for _, e := range s.index.pendings {
		csr, err := os.ReadFile(filepath.Join(e.dir, e.name+".csr"))
		if err != nil {
			return nil, err
		}
		hasKey, protected, err := keyState(e.dir, e.name)
		if err != nil {
			return nil, err
		}
		out = append(out, &store.PendingRecord{Name: e.name, CSR: csr, HasKey: hasKey, Protected: protected})
	}
	return out, nil
}

func (s *Store) Deleted() ([]store.DeletedEntry, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	sort.Slice(s.index.deleted, func(i, j int) bool { return s.index.deleted[i].Name < s.index.deleted[j].Name })
	return s.index.deleted, nil
}

// CABundle 返回根目录下的 ca-bundle.pem。
func (s *Store) CABundle() ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(s.root, "ca-bundle.pem"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w：根目录下没有 ca-bundle.pem，请先执行 init", store.ErrNotFound)
	}
	return data, err
}

// RootCross 返回 ca-cross.pem 中各证书的 DER；文件不存在时返回空。
func (s *Store) RootCross() ([][]byte, error) {
	data, err := os.ReadFile(filepath.Join(s.root, "ca-cross.pem"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCertificates(data)
	if err != nil {
		return nil, err
	}
	ders := [][]byte{}
	for _, c := range certs {
		ders = append(ders, c.Raw)
	}
	return ders, nil
}

// Config 返回根目录下的 config.json；文件不存在时返回零值。
func (s *Store) Config() (store.RootConfig, error) {
	var cfg store.RootConfig
	data, err := os.ReadFile(filepath.Join(s.root, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

func encodeCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func encodeCRLPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

// archivedCerts 读取 archive/ 中的历史版本，按生效时间排序。
func archivedCerts(dir string) ([]store.CertInfo, error) {
	infos := []store.CertInfo{}
	for _, path := range archiveFiles(dir, ".crt") {
		der, err := readPEMFirst(path)
		if err != nil {
			return nil, err
		}
		info, err := store.InfoFromDER(der)
		if err != nil {
			return nil, fmt.Errorf("解析 %s 失败：%w", path, err)
		}
		infos = append(infos, info)
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].NotBefore.Before(infos[j].NotBefore) })
	return infos, nil
}

// archiveFiles 返回 archive/ 下指定后缀的文件，按文件名排序。
func archiveFiles(dir, ext string) []string {
	paths, _ := filepath.Glob(filepath.Join(dir, "archive", "*"+ext))
	sort.Strings(paths)
	return paths
}

// revokedRecord 是 revoked/<序列号>.json 的内容。
type revokedRecord struct {
	Serial    string `json:"serial"`
	RevokedAt string `json:"revoked_at"`
	Reason    int    `json:"reason"`
}

func readRevoked(dir string) ([]store.RevokedInfo, error) {
	out := []store.RevokedInfo{}
	paths, _ := filepath.Glob(filepath.Join(dir, "revoked", "*.json"))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var r revokedRecord
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, fmt.Errorf("解析 %s 失败：%w", path, err)
		}
		serial, ok := new(big.Int).SetString(r.Serial, 16)
		at, timeErr := time.Parse(time.RFC3339, r.RevokedAt)
		if !ok || timeErr != nil {
			return nil, fmt.Errorf("%s 的内容无效", path)
		}
		out = append(out, store.RevokedInfo{Serial: serial, RevokedAt: at, Reason: r.Reason})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RevokedAt.Before(out[j].RevokedAt) })
	return out, nil
}

// readCRLs 读取当前版本的 ca.crl 和 archive/ 中各历史版本的 CRL。
func readCRLs(dir string) ([]store.CRLInfo, error) {
	out := []store.CRLInfo{}
	current := filepath.Join(dir, "ca.crl")
	if fileExists(current) {
		crl, err := readCRL(current)
		if err != nil {
			return nil, err
		}
		out = append(out, crl)
	}
	for _, path := range archiveFiles(dir, ".crl") {
		crl, err := readCRL(path)
		if err != nil {
			return nil, err
		}
		serial, _ := new(big.Int).SetString(strings.TrimSuffix(filepath.Base(path), ".crl"), 16)
		crl.IssuerSerial = serial
		out = append(out, crl)
	}
	return out, nil
}

func readCRL(path string) (store.CRLInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return store.CRLInfo{}, err
	}
	crls, err := pki.ParseCRLs(data)
	if err != nil || len(crls) != 1 {
		return store.CRLInfo{}, fmt.Errorf("解析 %s 失败：%v", path, err)
	}
	return store.CRLInfo{DER: crls[0].Raw, ThisUpdate: crls[0].ThisUpdate, NextUpdate: crls[0].NextUpdate}, nil
}

func serialHex(serial *big.Int) string { return strings.ToUpper(serial.Text(16)) }

// parseSerial 把十六进制的序列号文本转换为整数。
func parseSerial(text string) (*big.Int, error) {
	serial, ok := new(big.Int).SetString(strings.ToLower(strings.TrimSpace(text)), 16)
	if !ok {
		return nil, fmt.Errorf("无效的序列号 %q", text)
	}
	return serial, nil
}
