package cli

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
	"github.com/imsilence/smart-pki-go/internal/tlstest"
)

func newServerCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "用一张证书启动临时的 HTTPS 服务，验证证书在真实连接中的表现",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			ref := stringFlag(cmd, "cert")
			if ref == "" {
				return usagef("必须用 --cert 指定服务器证书（根目录中的引用，或证书文件）")
			}
			keyPath := stringFlag(cmd, "key")
			certPEM, chainFile, keyPEM, err := serverKeyPair(e, ref, keyPath, stringFlag(cmd, "chain"))
			if err != nil {
				return err
			}
			clientCAs, err := e.caCerts(stringFlag(cmd, "client-ca"))
			if err != nil {
				return err
			}
			duration, err := periodFlag(cmd, "duration", 0)
			if err != nil {
				return usagef("%v", err)
			}
			s, err := tlstest.NewServer(tlstest.ServerOptions{
				Addr: stringFlag(cmd, "addr"), CertPEM: certPEM, ChainPEM: chainFile, KeyPEM: keyPEM,
				ClientCAs: clientCAs, Duration: duration, Log: func(line string) { fmt.Fprintln(e.out, line) },
			})
			if err != nil {
				return err
			}
			printServerCert(e.out, s)
			if err := s.LocalCheck(); err != nil {
				fmt.Fprintf(e.out, "本地检查：%v（不阻止启动）\n", err)
			} else {
				fmt.Fprintln(e.out, "本地检查：通过")
			}
			fmt.Fprintf(e.out, "服务地址：%s\n按 Ctrl-C 结束\n", s.URL)
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			if duration > 0 {
				var cancel func()
				ctx, cancel = context.WithTimeout(ctx, duration)
				defer cancel()
			}
			return s.Serve(ctx)
		},
	}
	cmd.Flags().String("cert", "", "服务器证书：根目录中的引用，或证书文件（必填）")
	cmd.Flags().String("key", "", "服务器私钥文件（--cert 为文件时必填，可以是带口令的加密私钥）")
	cmd.Flags().String("chain", "", "中间证书链文件（PEM，不含根 CA）；给出时以它为准")
	cmd.Flags().String("addr", "127.0.0.1:8443", "监听地址；端口写 0 时由系统分配")
	cmd.Flags().String("client-ca", "", "要求并校验客户端证书（双向认证）：CA 证书文件或根目录中的 CA 引用，逗号分隔")
	cmd.Flags().String("duration", "0", "运行时长，例如 30s、5m；0 表示运行到按 Ctrl-C")
	return cmd
}

// serverKeyPair 取得服务器证书、证书链和私钥的 PEM：根目录中的证书，或任意的 PEM 文件。
func serverKeyPair(e *env, ref, keyPath, chainPath string) (certPEM, chainFile, keyPEM []byte, err error) {
	if st, cert, ok, err := e.localCert(ref); err != nil {
		return nil, nil, nil, err
	} else if ok {
		key, err := st.CertKey(cert.Ref)
		if err != nil {
			return nil, nil, nil, err
		}
		signer, err := pki.ParsePrivateKey(key)
		if err != nil {
			return nil, nil, nil, err
		}
		keyPEM, err = pki.EncodePrivateKeyPEM(signer)
		if err != nil {
			return nil, nil, nil, err
		}
		chain, err := chainPEM(st, leafOf(cert), "", nil)
		if err != nil {
			return nil, nil, nil, err
		}
		return pki.EncodeCertificatePEM(leafOf(cert)), chain, keyPEM, nil
	}
	if keyPath == "" {
		return nil, nil, nil, usagef("--cert 是文件时必须用 --key 给出私钥文件")
	}
	if certPEM, err = os.ReadFile(ref); err != nil {
		return nil, nil, nil, err
	}
	if _, err = loadCertFile(ref); err != nil {
		return nil, nil, nil, err
	}
	if keyPEM, err = readKeyPEM(e, keyPath); err != nil {
		return nil, nil, nil, err
	}
	if chainPath != "" {
		if chainFile, err = os.ReadFile(chainPath); err != nil {
			return nil, nil, nil, err
		}
	}
	return certPEM, chainFile, keyPEM, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// maybeOpen 打开已初始化的根目录；目录没有初始化时返回 nil。
func (e *env) maybeOpen() (store.Store, error) {
	if !fileExists(filepath.Join(e.root, "config.json")) {
		return nil, nil
	}
	return e.open(false)
}

// localCert 在 ref 是根目录中的终端证书时返回它；否则 ok 为 false，ref 按文件处理。
func (e *env) localCert(ref string) (store.Store, *store.CertRecord, bool, error) {
	if fileExists(ref) || strings.ContainsRune(ref, filepath.Separator) {
		return nil, nil, false, nil
	}
	st, err := e.maybeOpen()
	if st == nil || err != nil {
		return nil, nil, false, err
	}
	cert, err := st.Cert(ref)
	if err != nil {
		return nil, nil, false, usagef("--cert %s：%v", ref, err)
	}
	if !cert.HasCurrent() {
		return nil, nil, false, fmt.Errorf("证书 %s 的当前版本已被吊销", cert.Ref)
	}
	if !cert.HasKey {
		return nil, nil, false, fmt.Errorf("工具不持有证书 %s 的私钥", cert.Ref)
	}
	return st, cert, true, nil
}

func leafOf(rec *store.CertRecord) *x509.Certificate {
	c, _ := x509.ParseCertificate(rec.Current.DER)
	return c
}

// readKeyPEM 读取私钥文件；加密的私钥按口令顺序（私钥同目录的口令文件、
// --passphrase-file、环境变量、终端输入）解密后以明文 PEM 返回。
func readKeyPEM(e *env, path string) ([]byte, error) {
	if len(e.passphrase) == 0 {
		base := strings.TrimSuffix(path, ".enc")
		base = strings.TrimSuffix(base, filepath.Ext(base))
		if data, err := os.ReadFile(base + ".pass"); err == nil {
			if pass := strings.TrimRight(string(data), "\r\n"); pass != "" {
				e.passphrase = []byte(pass)
			}
		}
	}
	key, err := e.loadKey(path)
	if err != nil {
		return nil, err
	}
	return pki.EncodePrivateKeyPEM(key)
}

// caCerts 把逗号分隔的 CA 证书文件或根目录中的 CA 引用转换为 PEM。
func (e *env) caCerts(spec string) ([][]byte, error) {
	var out [][]byte
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	st, err := e.maybeOpen()
	if err != nil {
		return nil, err
	}
	for _, item := range splitPaths(spec) {
		pemData, err := os.ReadFile(item)
		if err != nil && st != nil {
			var cert *x509.Certificate
			if rec, e2 := caByName(st, item); e2 == nil {
				cert, err = caCert(rec)
				pemData = pki.EncodeCertificatePEM(cert)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("读取 CA 证书 %s 失败：%w", item, err)
		}
		out = append(out, pemData)
	}
	return out, nil
}

func printServerCert(w io.Writer, s *tlstest.Server) {
	cert := s.Certificate()
	fmt.Fprintf(w, "服务器证书：%s\n", cert.Subject.CommonName)
	if sans := pki.FormatSANs(cert.DNSNames, cert.IPAddresses, cert.EmailAddresses, cert.URIs); len(sans) > 0 {
		fmt.Fprintf(w, "SAN：%s\n", strings.Join(sans, ", "))
	}
	fmt.Fprintf(w, "到期时间：%s\n", cert.NotAfter.Local().Format(time.DateTime))
}
