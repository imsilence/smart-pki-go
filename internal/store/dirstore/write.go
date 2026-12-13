package dirstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/imsilence/smart-pki-go/internal/store"
)

const (
	lockFile  = ".smart-pki.lock"
	staleLock = 30 * time.Minute // 超过这个时间的锁文件视为陈旧锁，自动清除
)

// tx 把一次修改操作中要写入的文件先写成临时文件，全部准备好后再统一改名生效。
// 准备阶段出错时不影响任何已有文件；改名阶段出错时旧文件仍在原位置或已在 archive/ 中。
type tx struct {
	s       *Store
	temps   map[string]string // 最终路径 → 临时文件
	moves   [][2]string       // 提交时按顺序执行的改名
	removes []string          // 提交时删除的文件
	dirs    map[string]bool   // 提交后需要刷盘的目录
}

// update 在锁的保护下执行一次修改操作。
func (s *Store) update(fn func(*tx) error) error {
	if err := s.lock(); err != nil {
		return err
	}
	t := &tx{s: s, temps: map[string]string{}, dirs: map[string]bool{}}
	if err := fn(t); err != nil {
		t.rollback()
		return err
	}
	err := t.commit()
	if unlockErr := s.unlock(); err == nil {
		err = unlockErr
	}
	return err
}

// lock 独占创建锁文件；锁文件存在且不陈旧时返回包装了 store.ErrLocked 的错误。
func (s *Store) lock() error {
	if err := os.MkdirAll(s.root, 0755); err != nil {
		return err
	}
	path := filepath.Join(s.root, lockFile)
	for range 2 {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			return f.Close()
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		info, statErr := os.Stat(path)
		if statErr == nil && time.Since(info.ModTime()) < staleLock {
			return fmt.Errorf("%w：另一个进程（PID %s）正在修改这个根目录；如果没有这样的进程，请删除 %s",
				store.ErrLocked, strings.TrimSpace(readFileOr(path)), path)
		}
		os.Remove(path)
	}
	return fmt.Errorf("%w：无法创建锁文件 %s", store.ErrLocked, path)
}

func (s *Store) unlock() error {
	return os.Remove(filepath.Join(s.root, lockFile))
}

func readFileOr(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func (t *tx) mkdir(dir string) error {
	t.dirs[dir] = true
	return os.MkdirAll(dir, 0755)
}

// set 安排把 data 写到 path：先写入同目录下的临时文件并刷盘，提交时改名为 path。
func (t *tx) set(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := t.mkdir(dir); err != nil {
		return err
	}
	if old, ok := t.temps[path]; ok {
		os.Remove(old)
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	t.temps[path] = f.Name()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("写入 %s 失败：%w", path, err)
	}
	return os.Chmod(f.Name(), mode)
}

// move 安排把 src 改名为 dst；src 不存在时不做任何事。
func (t *tx) move(src, dst string) {
	if !fileExists(src) {
		return
	}
	t.moves = append(t.moves, [2]string{src, dst})
}

// remove 安排删除文件；文件不存在时不做任何事。
func (t *tx) remove(path string) {
	if fileExists(path) {
		t.removes = append(t.removes, path)
	}
}

// removeDir 安排删除整个目录。
func (t *tx) removeDir(dir string) {
	if fileExists(dir) {
		t.removes = append(t.removes, dir)
	}
}

func (t *tx) commit() error {
	for _, m := range t.moves {
		if err := os.MkdirAll(filepath.Dir(m[1]), 0755); err != nil {
			return err
		}
		if err := os.Rename(m[0], m[1]); err != nil {
			return fmt.Errorf("移动 %s 到 %s 失败：%w", m[0], m[1], err)
		}
		t.dirs[filepath.Dir(m[0])] = true
		t.dirs[filepath.Dir(m[1])] = true
	}
	paths := make([]string, 0, len(t.temps))
	for p := range t.temps {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if err := os.Rename(t.temps[p], p); err != nil {
			return fmt.Errorf("写入 %s 失败：%w", p, err)
		}
		delete(t.temps, p)
	}
	for _, p := range t.removes {
		var err error
		if st, statErr := os.Stat(p); statErr == nil && st.IsDir() {
			err = os.RemoveAll(p)
		} else {
			err = os.Remove(p)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	t.syncDirs()
	t.rollback()
	return nil
}

// rollback 删除尚未生效的临时文件。
func (t *tx) rollback() {
	for _, tmp := range t.temps {
		os.Remove(tmp)
	}
	t.temps = nil
}

// syncDir 刷新目录项，使改名结果在断电后也不丢失；平台不支持时忽略。
func (t *tx) syncDirs() {
	for dir := range t.dirs {
		if f, err := os.Open(dir); err == nil {
			f.Sync()
			f.Close()
		}
	}
}
