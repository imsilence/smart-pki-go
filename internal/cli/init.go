package cli

import (
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

func newInitCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "init",
		Short: "初始化根目录并生成自签根 CA",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			if _, err := os.Stat(filepath.Join(e.root, "ca.crt")); err == nil {
				return fmt.Errorf("%s 中已经有根 CA，不能重复执行 init", e.root)
			}
			o := pki.Options{Subject: subject(cmd, "")}
			if o.Subject.CN == "" {
				return usagef("必须用 --cn 指定根 CA 的通用名")
			}
			o.IsCA, o.IsRoot = true, true
			if err := setValidity(cmd, &o); err != nil {
				return err
			}
			st, err := e.open(true)
			if err != nil {
				return err
			}
			key, km, err := newKey(cmd, e)
			if err != nil {
				return err
			}
			cert, der, truncated, err := pki.Sign(o, pki.Issuer{Key: key}, key.Public(), time.Now())
			if err != nil {
				return err
			}
			info, err := store.InfoFromDER(der)
			if err != nil {
				return err
			}
			ca := store.CARecord{Ref: ".", Name: "root", Current: info, HasKey: true, Protected: km.Protected}
			if err := st.InitRoot(ca, km, store.RootConfig{CRLURL: stringFlag(cmd, "crl-url")}); err != nil {
				return err
			}
			printIssued(e.out, "根 CA", ".", cert, truncated)
			return nil
		},
	}
	subjectFlags(cmd)
	issueFlags(cmd)
	cmd.Flags().String("crl-url", "", "CRL 分发地址模板，其中的 {ca} 替换为 CA 的引用路径（根 CA 为 root）")
	return cmd
}

// setValidity 把 --days 和 --backdate 写入签发参数。
func setValidity(cmd *cobra.Command, o *pki.Options) error {
	if err := daysFlag(cmd, o); err != nil {
		return err
	}
	return backdate(cmd, o)
}

// printIssued 打印签发结果。
func printIssued(w io.Writer, kind, ref string, cert *x509.Certificate, truncated bool) {
	fmt.Fprintf(w, "已签发%s %s\n", kind, ref)
	fmt.Fprintf(w, "  %s\n  序列号：%s\n  生效时间：%s\n  到期时间：%s\n", subjectLine("主题", pki.PKIXName(cert.Subject)),
		pki.FormatSerial(cert.SerialNumber), cert.NotBefore.Local().Format(timeLayout), cert.NotAfter.Local().Format(timeLayout))
	if truncated {
		fmt.Fprintln(w, "提示：有效期超过签发者，已截断到签发者的到期时间")
	}
	if slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && cert.NotAfter.Sub(cert.NotBefore) > 825*24*time.Hour {
		fmt.Fprintln(w, "提示：macOS 和 iOS 不接受有效期超过 825 天的 TLS 服务器证书，需要在这类设备上访问时请加 --days 398")
	}
}
