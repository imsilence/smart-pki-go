package dirstore

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

const (
	deletedSuffix = ".deleted"
	rootCAName    = "root"
)

// 条目的类型。
const (
	kindCA   = "ca"
	kindCert = "cert"
	kindCSR  = "csr"
)

// entry 是根目录树上的一个条目（CA、证书或待签发 CSR）。
type entry struct {
	kind, name string
	dir        string
	caPath     []string // 所在 CA 的引用路径；根 CA 下为 nil
}

// ref 返回条目的完整引用：CA 为引用路径，证书为“签发者路径/名称”，CSR 为名称。
func (e entry) ref() string {
	switch e.kind {
	case kindCA:
		return caRef(e.caPath)
	case kindCert:
		if issuer := caRef(e.caPath); issuer != "." {
			return issuer + "/" + e.name
		}
	}
	return e.name
}

func caRef(path []string) string {
	if len(path) == 0 {
		return "."
	}
	return strings.Join(path, "/")
}

// index 是扫描根目录得到的全局视图：所有条目及其名称占用情况。
type index struct {
	root     string
	cas      []entry // 所有中间 CA，不含根 CA
	certs    []entry
	pendings []entry
	deleted  []store.DeletedEntry
}

// scanIndex 扫描根目录。根目录不存在时返回空索引。
func scanIndex(root string) (*index, error) {
	ix := &index{root: root}
	if err := scanCA(ix, root, nil); err != nil {
		return nil, err
	}
	pendingRoot := filepath.Join(root, "csr")
	if entries, err := os.ReadDir(pendingRoot); err == nil {
		for _, d := range entries {
			if !d.IsDir() {
				continue
			}
			name := d.Name()
			if strings.HasSuffix(name, deletedSuffix) {
				ix.deleted = append(ix.deleted, describe(filepath.Join(pendingRoot, name), kindCSR, ""))
				continue
			}
			if fileExists(filepath.Join(pendingRoot, name, name+".csr")) {
				ix.pendings = append(ix.pendings, entry{kind: kindCSR, name: name, dir: filepath.Join(pendingRoot, name)})
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return ix, nil
}

// scanCA 递归扫描一个 CA 目录下的证书和下级中间 CA。
func scanCA(ix *index, dir string, path []string) error {
	certsDir, issuersDir := filepath.Join(dir, "certs"), filepath.Join(dir, "issuers")
	entries, err := os.ReadDir(certsDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, d := range entries {
		if !d.IsDir() {
			continue
		}
		name := d.Name()
		full := filepath.Join(certsDir, name)
		if strings.HasSuffix(name, deletedSuffix) {
			ix.deleted = append(ix.deleted, describe(full, kindCert, name[:strings.LastIndex(strings.TrimSuffix(name, deletedSuffix), ".")]+".crt"))
			continue
		}
		if fileExists(filepath.Join(full, name+".crt")) || fileExists(filepath.Join(full, "archive")) {
			ix.certs = append(ix.certs, entry{kind: kindCert, name: name, dir: full, caPath: path})
		}
	}
	entries, err = os.ReadDir(issuersDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, d := range entries {
		if !d.IsDir() {
			continue
		}
		name := d.Name()
		full := filepath.Join(issuersDir, name)
		if strings.HasSuffix(name, deletedSuffix) {
			ix.deleted = append(ix.deleted, describe(full, kindCA, "ca.crt"))
			continue
		}
		if !fileExists(filepath.Join(full, "ca.crt")) {
			continue
		}
		child := entry{kind: kindCA, name: name, dir: full, caPath: append(append([]string{}, path...), name)}
		ix.cas = append(ix.cas, child)
		if err := scanCA(ix, full, child.caPath); err != nil {
			return err
		}
	}
	return nil
}

// describe 读取已删除条目的信息；文件缺失时只返回目录名。
func describe(dir, kind, certFile string) store.DeletedEntry {
	name := filepath.Base(dir)
	if kind == kindCSR { // 目录名是 <name>.<时间戳>.deleted
		certFile = name[:strings.LastIndex(strings.TrimSuffix(name, deletedSuffix), ".")] + ".csr"
	}
	e := store.DeletedEntry{Name: name, Kind: kind}
	der, err := readPEMFirst(filepath.Join(dir, certFile))
	if err != nil {
		return e
	}
	if kind == kindCSR {
		csr, err := pki.ParseCSR(der)
		if err == nil {
			e.CN = csr.Subject.CommonName
		}
		return e
	}
	info, err := store.InfoFromDER(der)
	if err == nil {
		e.CN, e.NotAfter = info.Subject.CN, info.NotAfter
	}
	return e
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// checkDuplicates 在名称被多个条目占用时返回 *store.DuplicateError。
func (ix *index) checkDuplicates() error {
	seen := map[string]string{}
	var names []string
	for _, e := range ix.all() {
		if _, dup := seen[e.name]; dup {
			names = append(names, e.name)
			continue
		}
		seen[e.name] = e.dir
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	return &store.DuplicateError{Names: names}
}

func (ix *index) all() []entry {
	out := []entry{}
	for _, list := range [][]entry{ix.cas, ix.certs, ix.pendings} {
		out = append(out, list...)
	}
	return out
}

// find 返回占用名称 name 的条目。
func (ix *index) find(name string) (entry, bool) {
	for _, e := range ix.all() {
		if e.name == name {
			return e, true
		}
	}
	return entry{}, false
}

// ca 按引用路径返回 CA 的目录条目；根 CA 的路径为空。
func (ix *index) ca(path []string) (entry, error) {
	if len(path) == 0 {
		if !fileExists(filepath.Join(ix.root, "ca.crt")) {
			return entry{}, fmt.Errorf("%w：根目录尚未初始化，请先执行 init", store.ErrNotFound)
		}
		return entry{kind: kindCA, name: rootCAName, dir: ix.root}, nil
	}
	for _, e := range ix.cas {
		if caRef(e.caPath) == caRef(path) {
			return e, nil
		}
	}
	return entry{}, fmt.Errorf("%w：没有中间 CA %q", store.ErrNotFound, caRef(path))
}

// cert 按引用返回证书的目录条目。引用可以只写名称，也可以写"签发者路径/名称"。
func (ix *index) cert(ref string) (entry, error) {
	path, name, err := pki.ParseCertRef(ref)
	if err != nil {
		return entry{}, err
	}
	var matches []entry
	for _, e := range ix.certs {
		if e.name != name {
			continue
		}
		if len(path) == 0 || caRef(e.caPath) == caRef(path) {
			matches = append(matches, e)
		}
	}
	switch len(matches) {
	case 0:
		return entry{}, fmt.Errorf("%w：没有证书 %q", store.ErrNotFound, ref)
	case 1:
		return matches[0], nil
	}
	return entry{}, fmt.Errorf("%w：引用 %q 对应多个位置", store.ErrNotFound, ref)
}

// pending 按名称返回待签发 CSR 的目录条目。
func (ix *index) pending(name string) (entry, error) {
	for _, e := range ix.pendings {
		if e.name == name {
			return e, nil
		}
	}
	return entry{}, fmt.Errorf("%w：没有待签发的 CSR %q", store.ErrNotFound, name)
}

// location 用中文描述条目的类型和位置，用于报错。
func (ix *index) location(e entry) string {
	rel, _ := filepath.Rel(ix.root, e.dir)
	switch e.kind {
	case kindCA:
		return fmt.Sprintf("中间 CA %q（%s）", e.name, filepath.ToSlash(rel))
	case kindCSR:
		return fmt.Sprintf("待签发的 CSR %q（%s）", e.name, filepath.ToSlash(rel))
	}
	return fmt.Sprintf("证书 %q（%s）", e.name, filepath.ToSlash(rel))
}

// readPEMFirst 读取文件中第一个 PEM 块的 DER 内容。
func readPEMFirst(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s 中没有 PEM 内容", path)
	}
	return block.Bytes, nil
}
