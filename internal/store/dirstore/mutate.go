package dirstore

import (
	"bytes"
	"encoding/json"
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

func (s *Store) InitRoot(ca store.CARecord, key store.KeyMaterial, config store.RootConfig) error {
	if err := s.refresh(); err != nil {
		return err
	}
	if _, err := s.index.ca(nil); err == nil {
		return errors.New("根目录已经初始化，不能重复执行 init")
	}
	return s.update(func(t *tx) error {
		cfg, err := json.MarshalIndent(config, "", "  ")
		if err != nil {
			return err
		}
		if err := t.set(filepath.Join(s.root, "config.json"), append(cfg, '\n'), 0644); err != nil {
			return err
		}
		if err := t.stageKey(s.root, "ca", key); err != nil {
			return err
		}
		if err := t.set(filepath.Join(s.root, "ca.crt"), encodeCertPEM(ca.Current.DER), 0644); err != nil {
			return err
		}
		return t.writeBundle(s)
	})
}

// checkNameFree 确认名称可以用于新的中间 CA、证书或 CSR。
func (s *Store) checkNameFree(name string) error {
	if err := pki.ValidateName(name); err != nil {
		return err
	}
	if e, ok := s.index.find(name); ok {
		return fmt.Errorf("%w：%s %q 已经存在，如需替换请先吊销或删除", store.ErrNameTaken, e.kind, name)
	}
	return nil
}

// checkNameForIssue 允许给当前版本已被吊销的证书重新签发，其余情况与 checkNameFree 相同。
func (s *Store) checkNameForIssue(name string) error {
	if err := pki.ValidateName(name); err != nil {
		return err
	}
	if e, ok := s.index.find(name); ok {
		if e.kind == kindCert && !fileExists(filepath.Join(e.dir, name+".crt")) {
			return nil
		}
		return fmt.Errorf("%w：%s %q 已经存在，如需替换请先吊销或删除", store.ErrNameTaken, e.kind, name)
	}
	return nil
}

func (s *Store) CreateIntermediate(issuerRef string, ca store.CARecord, key store.KeyMaterial, chainPEM []byte) error {
	if err := s.refresh(); err != nil {
		return err
	}
	if err := s.checkNameFree(ca.Name); err != nil {
		return err
	}
	issuer, err := s.caEntry(issuerRef)
	if err != nil {
		return err
	}
	dir := filepath.Join(issuer.dir, "issuers", ca.Name)
	return s.update(func(t *tx) error {
		if err := t.stageKey(dir, "ca", key); err != nil {
			return err
		}
		if err := t.set(filepath.Join(dir, "ca.crt"), encodeCertPEM(ca.Current.DER), 0644); err != nil {
			return err
		}
		t.writeChain(dir, "ca", encodeCertPEM(ca.Current.DER), chainPEM)
		return t.writeBundle(s)
	})
}

func (s *Store) CreatePending(pending store.PendingRecord, key store.KeyMaterial) error {
	if err := s.refresh(); err != nil {
		return err
	}
	if err := s.checkNameFree(pending.Name); err != nil {
		return err
	}
	dir := filepath.Join(s.root, "csr", pending.Name)
	return s.update(func(t *tx) error {
		if key.DER != nil {
			if err := t.stageKey(dir, pending.Name, key); err != nil {
				return err
			}
		}
		return t.set(filepath.Join(dir, pending.Name+".csr"), pending.CSR, 0644)
	})
}

func (s *Store) IssueCert(issuerRef string, cert store.CertRecord, key store.KeyMaterial, chainPEM []byte, removePending bool) error {
	if err := s.refresh(); err != nil {
		return err
	}
	var pending entry
	if removePending {
		var err error
		if pending, err = s.index.pending(cert.Name); err != nil {
			return err
		}
	} else if err := s.checkNameForIssue(cert.Name); err != nil {
		return err
	}
	issuer, err := s.caEntry(issuerRef)
	if err != nil {
		return err
	}
	dir := filepath.Join(issuer.dir, "certs", cert.Name)
	certPEM := encodeCertPEM(cert.Current.DER)
	return s.update(func(t *tx) error {
		if err := t.mkdir(filepath.Join(dir, "archive")); err != nil {
			return err
		}
		if removePending && key.DER == nil {
			t.clearKeys(dir, cert.Name)
			for _, name := range []string{cert.Name + ".key", cert.Name + ".key.enc", cert.Name + ".pass"} {
				t.move(filepath.Join(pending.dir, name), filepath.Join(dir, name))
			}
		} else if err := t.stageKey(dir, cert.Name, key); err != nil {
			return err
		}
		if err := t.set(filepath.Join(dir, cert.Name+".crt"), certPEM, 0644); err != nil {
			return err
		}
		t.writeChain(dir, cert.Name, certPEM, chainPEM)
		if removePending {
			t.removeDir(pending.dir)
		}
		return nil
	})
}

// clearKeys 安排删除 dir 下 base 的所有私钥文件。
func (t *tx) clearKeys(dir, base string) {
	plain, enc, pass := keyPaths(dir, base)
	for _, p := range []string{plain, enc, pass} {
		t.remove(p)
	}
}

func (s *Store) RenewCA(ref string, version store.CertInfo, key store.KeyMaterial, chains map[string][]byte) error {
	if err := s.refresh(); err != nil {
		return err
	}
	e, err := s.caEntry(ref)
	if err != nil {
		return err
	}
	old, err := readPEMFirst(filepath.Join(e.dir, "ca.crt"))
	if err != nil {
		return err
	}
	oldInfo, err := store.InfoFromDER(old)
	if err != nil {
		return err
	}
	// 改名之前取出各证书的当前版本，用于拼接完整链。
	chainCerts := map[string][]byte{}
	for certRef := range chains {
		c, err := s.index.cert(certRef)
		if err != nil {
			return err
		}
		if chainCerts[certRef], err = os.ReadFile(filepath.Join(c.dir, c.name+".crt")); err != nil {
			return err
		}
	}
	return s.update(func(t *tx) error {
		certPEM := encodeCertPEM(version.DER)
		if err := t.stageKey(e.dir, "ca", key); err != nil {
			return err
		}
		if err := t.archiveVersion(e.dir, "ca", serialHex(oldInfo.Serial), ".crl"); err != nil {
			return err
		}
		if err := t.set(filepath.Join(e.dir, "ca.crt"), certPEM, 0644); err != nil {
			return err
		}
		for certRef, chain := range chains {
			c, _ := s.index.cert(certRef)
			t.writeChain(c.dir, c.name, chainCerts[certRef], chain)
		}
		return t.writeBundle(s)
	})
}

func (s *Store) WriteRootCross(crossDER []byte) error {
	if err := s.refresh(); err != nil {
		return err
	}
	path := filepath.Join(s.root, "ca-cross.pem")
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.update(func(t *tx) error {
		if err := t.set(path, append(encodeCertPEM(crossDER), withNewline(old)...), 0644); err != nil {
			return err
		}
		return t.writeBundle(s)
	})
}

func (s *Store) RenewCert(ref string, version store.CertInfo, key store.KeyMaterial, chainPEM []byte) error {
	if err := s.refresh(); err != nil {
		return err
	}
	e, err := s.index.cert(ref)
	if err != nil {
		return err
	}
	old, err := readPEMFirst(filepath.Join(e.dir, e.name+".crt"))
	if err != nil {
		return err
	}
	oldInfo, err := store.InfoFromDER(old)
	if err != nil {
		return err
	}
	return s.update(func(t *tx) error {
		if key.DER != nil {
			if err := t.stageKey(e.dir, e.name, key); err != nil {
				return err
			}
		}
		if err := t.archiveVersion(e.dir, e.name, serialHex(oldInfo.Serial), ".chain.pem", ".fullchain.pem"); err != nil {
			return err
		}
		certPEM := encodeCertPEM(version.DER)
		if err := t.set(filepath.Join(e.dir, e.name+".crt"), certPEM, 0644); err != nil {
			return err
		}
		t.writeChain(e.dir, e.name, certPEM, chainPEM)
		return nil
	})
}

func (s *Store) RevokeCert(certRef string, serial *big.Int, info store.RevokedInfo) error {
	if err := s.refresh(); err != nil {
		return err
	}
	e, err := s.index.cert(certRef)
	if err != nil {
		return err
	}
	issuer, err := s.index.ca(e.caPath)
	if err != nil {
		return err
	}
	revokedDir := filepath.Join(issuer.dir, "revoked")
	return s.update(func(t *tx) error {
		// 吊销的是当前版本时，把它的文件移入 archive/，名称随后可以重新签发。
		target := serial
		if target == nil {
			target = info.Serial
		}
		if current, err := readPEMFirst(filepath.Join(e.dir, e.name+".crt")); err == nil {
			if curInfo, err := store.InfoFromDER(current); err != nil {
				return err
			} else if curInfo.Serial.Cmp(target) == 0 {
				if err := t.archiveVersion(e.dir, e.name, serialHex(curInfo.Serial), ".chain.pem", ".fullchain.pem"); err != nil {
					return err
				}
			}
		}
		record, err := json.MarshalIndent(revokedRecord{
			Serial:    serialHex(info.Serial),
			RevokedAt: info.RevokedAt.UTC().Format(time.RFC3339),
			Reason:    info.Reason,
		}, "", "  ")
		if err != nil {
			return err
		}
		return t.set(filepath.Join(revokedDir, serialHex(info.Serial)+".json"), append(record, '\n'), 0644)
	})
}

// archiveVersion 安排把 dir 下 base 的当前版本移入 archive/：证书、私钥以及 extra 列出的其他文件。
// 私钥有明文时只保留明文，否则保留加密私钥和口令文件。
func (t *tx) archiveVersion(dir, base, serial string, extra ...string) error {
	archive := filepath.Join(dir, "archive")
	t.move(filepath.Join(dir, base+".crt"), filepath.Join(archive, serial+".crt"))
	if err := t.archiveKey(dir, base, serial); err != nil {
		return err
	}
	for _, suffix := range extra {
		t.move(filepath.Join(dir, base+suffix), filepath.Join(archive, serial+suffix))
	}
	return nil
}

func (s *Store) WriteCRL(caRef string, crlDER []byte) error {
	if err := s.refresh(); err != nil {
		return err
	}
	e, err := s.caEntry(caRef)
	if err != nil {
		return err
	}
	return s.update(func(t *tx) error {
		return t.set(filepath.Join(e.dir, "ca.crl"), encodeCRLPEM(crlDER), 0644)
	})
}

// MarkDeleted 通过改名目录把条目标记为已删除。
func (s *Store) MarkDeleted(ref string, timestamp string) error {
	if err := s.refresh(); err != nil {
		return err
	}
	e, err := s.lookup(ref)
	if err != nil {
		return err
	}
	dst := filepath.Join(filepath.Dir(e.dir), e.name+"."+timestamp+deletedSuffix)
	return s.update(func(t *tx) error {
		t.move(e.dir, dst)
		return nil
	})
}

// lookup 按引用查找中间 CA、证书或待签发 CSR。
func (s *Store) lookup(ref string) (entry, error) {
	if path, err := pki.ParseCARef(ref); err == nil {
		if len(path) == 0 {
			return entry{}, errors.New("根 CA 不能删除")
		}
		e, err := s.index.ca(path)
		if err == nil || !errors.Is(err, store.ErrNotFound) {
			return e, err
		}
	}
	if e, err := s.index.pending(ref); err == nil {
		return e, nil
	}
	return s.index.cert(ref)
}

// writeChain 写入链文件；chain 为空时删除链文件。fullchain 始终与当前证书一起重新生成。
func (t *tx) writeChain(dir, name string, certPEM, chain []byte) {
	chainPath := filepath.Join(dir, name+".chain.pem")
	if len(chain) == 0 {
		t.remove(chainPath)
	} else {
		t.set(chainPath, withNewline(chain), 0644)
	}
	t.set(filepath.Join(dir, name+".fullchain.pem"), append(withNewline(certPEM), withNewline(chain)...), 0644)
}

// writeBundle 重新生成根目录下的 ca-bundle.pem：根证书、其历史版本和交叉签名，
// 然后是各中间 CA 的证书及其历史版本。
func (t *tx) writeBundle(s *Store) error {
	var buf bytes.Buffer
	add := func(path string) {
		if tmp, ok := t.temps[path]; ok { // 本次操作中尚未生效的文件
			path = tmp
		}
		for _, m := range t.moves { // 本次操作中将改名到 path 的文件
			if m[1] == path {
				path = m[0]
			}
		}
		if data, err := os.ReadFile(path); err == nil {
			buf.Write(withNewline(data))
		}
	}
	add(filepath.Join(s.root, "ca.crt"))
	for _, p := range t.archiveFiles(s.root, ".crt") {
		add(p)
	}
	add(filepath.Join(s.root, "ca-cross.pem"))
	// 按目录而不是按索引遍历，本次操作新建的中间 CA 也会被包含进来。
	for _, dir := range t.caDirs(s.root) {
		add(filepath.Join(dir, "ca.crt"))
		for _, p := range t.archiveFiles(dir, ".crt") {
			add(p)
		}
	}
	return t.set(filepath.Join(s.root, "ca-bundle.pem"), buf.Bytes(), 0644)
}

// withNewline 保证 PEM 内容以换行结尾，拼接时不会把两个块连在同一行。
func withNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] != '\n' {
		return append(append([]byte{}, b...), '\n')
	}
	return b
}

// archiveFiles 在 archiveFiles 的基础上，加上本次操作中即将移入 archive/ 的文件。
func (t *tx) archiveFiles(dir, ext string) []string {
	paths := archiveFiles(dir, ext)
	for _, m := range t.moves {
		if filepath.Dir(m[1]) == filepath.Join(dir, "archive") && strings.HasSuffix(m[1], ext) {
			paths = append(paths, m[1])
		}
	}
	sort.Strings(paths)
	return paths
}

// caDirs 返回根目录下所有含 ca.crt 的中间 CA 目录，按路径排序；目录内容在本次操作中尚未生效时也能找到。
func (t *tx) caDirs(root string) []string {
	var dirs []string
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && path != root && (fileExists(filepath.Join(path, "ca.crt")) || t.temps[filepath.Join(path, "ca.crt")] != "") {
			dirs = append(dirs, path)
		}
		return nil
	})
	sort.Strings(dirs)
	return dirs
}

// RevokeCA 由上级 CA 吊销一个中间 CA：在上级 CA 的 revoked/ 下写入记录。
func (s *Store) RevokeCA(caRef string, info store.RevokedInfo) error {
	if err := s.refresh(); err != nil {
		return err
	}
	path, err := pki.ParseCARef(caRef)
	if err != nil {
		return err
	}
	if len(path) == 0 {
		return errors.New("根 CA 不能吊销")
	}
	parent, err := s.index.ca(path[:len(path)-1])
	if err != nil {
		return err
	}
	record, err := json.MarshalIndent(revokedRecord{
		Serial:    serialHex(info.Serial),
		RevokedAt: info.RevokedAt.UTC().Format(time.RFC3339),
		Reason:    info.Reason,
	}, "", "  ")
	if err != nil {
		return err
	}
	return s.update(func(t *tx) error {
		return t.set(filepath.Join(parent.dir, "revoked", serialHex(info.Serial)+".json"), append(record, '\n'), 0644)
	})
}
