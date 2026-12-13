package cli

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
	"github.com/imsilence/smart-pki-go/internal/tlstest"
)

func newClientCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "client",
		Short: "连接 TLS 服务并验证它返回的证书",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			ctx := cmd.Context()
			opts, err := e.clientOptions()
			if err != nil {
				return err
			}
			timeout, err := periodFlag(cmd, "timeout", 10*time.Second)
			if err != nil {
				return usagef("%v", err)
			}
			opts.Timeout = timeout
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}
			res, err := tlstest.Connect(ctx, *opts)
			if err != nil {
				return err
			}
			if boolFlag(cmd, "json") {
				return writeJSON(e.out, res)
			}
			printClientResult(e.out, res, opts.Insecure, e.localSerials)
			if !res.Verified && !opts.Insecure {
				return &foundError{msg: "证书验证失败"}
			}
			return nil
		},
	}
	cmd.Flags().String("url", "", "要连接的地址，例如 https://example.com:8443（必填）")
	cmd.Flags().String("addr", "", "实际连接的地址；省略时使用 --url 中的地址")
	cmd.Flags().String("ca", "", "信任的 CA 证书文件，逗号分隔")
	cmd.Flags().Bool("system", false, "使用操作系统的信任库")
	cmd.Flags().String("cert", "", "客户端证书：根目录中的引用，或证书文件（双向认证时使用）")
	cmd.Flags().String("key", "", "客户端私钥文件（--cert 为文件时必须给出，可以是带口令的加密私钥）")
	cmd.Flags().Bool("insecure", false, "不校验证书，只输出服务端返回的证书链和校验失败的原因")
	cmd.Flags().String("timeout", "10s", "连接和握手超时")
	cmd.Flags().Bool("json", false, "以 JSON 输出结果")
	return cmd
}

// clientOptions 检查参数并组装连接选项。信任来源必须且只能指定一个。
func (e *env) clientOptions() (*tlstest.ClientOptions, error) {
	f := e.cmd.Flags()
	url := stringFlag(e.cmd, "url")
	if url == "" {
		return nil, usagef("必须用 --url 指定要连接的地址")
	}
	if !strings.HasPrefix(strings.ToLower(url), "https://") {
		return nil, usagef("--url 必须是以 https:// 开头的完整地址")
	}
	given := 0
	for _, changed := range []bool{e.rootGiven(), f.Changed("ca"), boolFlag(e.cmd, "system")} {
		if changed {
			given++
		}
	}
	if given != 1 {
		return nil, usagef("信任来源必须且只能指定一个：--root、--ca、--system")
	}
	opts := &tlstest.ClientOptions{URL: url, Addr: stringFlag(e.cmd, "addr"), Insecure: boolFlag(e.cmd, "insecure")}
	switch {
	case e.rootGiven():
		st, err := e.open(false)
		if err != nil {
			return nil, err
		}
		defer st.Close()
		cas, err := st.CAs()
		if err != nil {
			return nil, err
		}
		certs, err := st.Certs()
		if err != nil {
			return nil, err
		}
		opts.Roots, _ = caPools(cas)
		for _, c := range caVersions(cas, "", nil) {
			opts.Intermediates = append(opts.Intermediates, c)
		}
		if opts.CRLs, err = allCRLs(cas); err != nil {
			return nil, err
		}
		e.localSerials = map[string]bool{}
		mark := func(certs ...*x509.Certificate) {
			for _, c := range certs {
				e.localSerials[string(c.SerialNumber.Bytes())] = true
			}
		}
		mark(caVersions(cas, "", nil)...)
		for _, rec := range certs {
			for _, v := range append([]store.CertInfo{rec.Current}, rec.Versions...) {
				if c, err := x509.ParseCertificate(v.DER); err == nil {
					mark(c)
				}
			}
		}
	case f.Changed("ca"):
		opts.Roots = x509.NewCertPool()
		for _, path := range splitPaths(stringFlag(e.cmd, "ca")) {
			certs, err := loadCertFile(path)
			if err != nil {
				return nil, err
			}
			for _, c := range certs {
				opts.Roots.AddCert(c)
			}
		}
	}
	if ref := stringFlag(e.cmd, "cert"); ref != "" {
		var err error
		if opts.CertPEM, opts.KeyPEM, err = e.clientKeyPair(ref, stringFlag(e.cmd, "key")); err != nil {
			return nil, err
		}
	}
	return opts, nil
}

// clientKeyPair 取得客户端证书和私钥的 PEM：根目录中的证书，或任意的 PEM 文件。
func (e *env) clientKeyPair(ref, keyPath string) (certPEM, keyPEM []byte, err error) {
	if st, cert, ok, err := e.localCert(ref); err != nil {
		return nil, nil, err
	} else if ok {
		defer st.Close()
		key, err := st.CertKey(cert.Ref)
		if err != nil {
			return nil, nil, err
		}
		signer, err := pki.ParsePrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		if keyPEM, err = pki.EncodePrivateKeyPEM(signer); err != nil {
			return nil, nil, err
		}
		return pki.EncodeCertificatePEM(leafOf(cert)), keyPEM, nil
	}
	if keyPath == "" {
		return nil, nil, usagef("--cert 是文件时必须用 --key 给出私钥文件")
	}
	if certPEM, err = os.ReadFile(ref); err != nil {
		return nil, nil, err
	}
	if _, err = loadCertFile(ref); err != nil {
		return nil, nil, err
	}
	if keyPEM, err = readKeyPEM(e, keyPath); err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

func printClientResult(w io.Writer, res tlstest.Result, insecure bool, local map[string]bool) {
	switch {
	case insecure && res.Reason == "":
		fmt.Fprintln(w, "未验证（--insecure）；证书可以校验通过")
	case insecure:
		fmt.Fprintf(w, "未验证（--insecure）；如果校验，会失败：%s\n", res.Reason)
	case res.Verified:
		fmt.Fprintln(w, "验证通过")
	default:
		fmt.Fprintf(w, "验证失败：%s\n", res.Reason)
	}
	fmt.Fprintf(w, "HTTP 状态：%s\n", res.Status)
	if res.Version != "" {
		fmt.Fprintf(w, "TLS 版本：%s，加密套件：%s\n", res.Version, res.Cipher)
	}
	if len(res.Chain) > 0 {
		fmt.Fprintln(w, "服务端返回的证书链：")
		for i, c := range res.Chain {
			fmt.Fprintf(w, "  %d. %s\n", i+1, certLine(c, local))
		}
		sans := pki.FormatSANs(res.Chain[0].DNSNames, res.Chain[0].IPAddresses, res.Chain[0].EmailAddresses, res.Chain[0].URIs)
		if len(sans) > 0 {
			fmt.Fprintf(w, "服务器证书 SAN：%s\n", strings.Join(sans, ", "))
		}
		fmt.Fprintf(w, "剩余有效期：%s\n", validityLeft(res.Chain[0]))
	}
	fmt.Fprintf(w, "响应：%s\n", res.Body)
}

// certLine 是证书链中一张证书的说明。
func certLine(c *x509.Certificate, local map[string]bool) string {
	line := fmt.Sprintf("%s，签发者 %s，到期 %s，SHA-256 指纹 %s",
		c.Subject.CommonName, c.Issuer.CommonName, c.NotAfter.UTC().Format(time.RFC3339), pki.Describe(c).Fingerprint)
	if local[string(c.SerialNumber.Bytes())] {
		line += "（本根目录签发）"
	}
	return line
}

func validityLeft(c *x509.Certificate) string {
	d := time.Until(c.NotAfter).Hours() / 24
	if d < 0 {
		return fmt.Sprintf("已过期 %.0f 天", -d)
	}
	return fmt.Sprintf("%.0f 天", d)
}
