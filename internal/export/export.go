// Package export 按不同的格式导出证书、私钥和证书链：PEM 文件、PKCS#12 和 JKS。
package export

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf8"
)

// TrustEntry 是信任库中的一个条目：一张 CA 证书及其别名。
type TrustEntry struct {
	Alias string
	Cert  *x509.Certificate
}

// ErrNoKey 表示证书没有私钥，不能导出为密钥库。
var ErrNoKey = errors.New("证书没有私钥，不能导出为密钥库")

// CheckPassword 检查导出口令是否满足格式要求：不能为空，JKS 至少 6 个字符。
func CheckPassword(format string, password []byte) error {
	if len(password) == 0 {
		return errors.New("导出口令不能为空")
	}
	if format == "jks" && utf8.RuneCount(password) < 6 {
		return errors.New("JKS 要求导出口令至少 6 个字符")
	}
	return nil
}

// Files 把证书目录中的文件写到 dir：私钥和口令文件的权限为 0600，其余为 0644。同名文件会被覆盖。
func Files(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		mode := os.FileMode(0644)
		if isSecret(name) {
			mode = 0600
		}
		if err := os.WriteFile(filepath.Join(dir, name), files[name], mode); err != nil {
			return err
		}
	}
	return nil
}

func isSecret(name string) bool {
	switch filepath.Ext(name) {
	case ".key", ".enc", ".pass", ".p12", ".jks":
		return true
	}
	return false
}

// parseChain 解析证书链，chain[0] 是证书本身。
func parseChain(chain [][]byte) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, len(chain))
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("证书链中第 %d 张证书无效：%w", i+1, err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}
