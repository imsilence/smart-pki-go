package cli

import (
	"crypto/x509"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

func newCACmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ca",
		Short: "管理根目录中的 CA：初始化、创建、导入、查看、续签、删除",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newInitCmd(), newCACreateCmd(), newListCmd(), newCARenewCmd(), newCAImportCmd(), newCADeleteCmd(), newShowCmds()[0])
	return cmd
}

func newCACreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create",
		Short: "由一个已有 CA 签发中间 CA",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			st, err := e.open(false)
			if err != nil {
				return err
			}
			name := stringFlag(cmd, "name")
			if err := pki.ValidateName(name); err != nil {
				return usagef("%v", err)
			}
			issuerRef := stringFlag(cmd, "issuer")
			issuer, err := e.issuer(st, issuerRef)
			if err != nil {
				return err
			}
			o := pki.Options{Subject: subject(cmd, name), IsCA: true, CRLURL: crlPointFor(e.crlURL(st), issuerRef)}
			if err := setValidity(cmd, &o); err != nil {
				return err
			}
			key, km, err := newKey(cmd, e)
			if err != nil {
				return err
			}
			cert, der, truncated, err := pki.Sign(o, issuer, key.Public(), time.Now())
			if err != nil {
				return err
			}
			chain, err := chainPEM(st, cert, "", nil)
			if err != nil {
				return err
			}
			info, err := store.InfoFromDER(der)
			if err != nil {
				return err
			}
			ref := issuerRef + "/" + name
			if issuerRef == "." {
				ref = name
			}
			ca := store.CARecord{Ref: ref, Name: name, Current: info, HasKey: true, Protected: km.Protected}
			if err := st.CreateIntermediate(issuerRef, ca, km, chain); err != nil {
				return err
			}
			printIssued(e.out, "中间 CA", ref, cert, truncated)
			return nil
		},
	}
	cmd.Flags().String("issuer", ".", "签发者 CA 的引用（默认为根 CA）")
	cmd.Flags().String("name", "", "中间 CA 的名称（必填）")
	subjectFlags(cmd)
	issueFlags(cmd)
	return cmd
}

func newCertListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出全部终端证书",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runList(cmd, listOptions{types: []string{typeCert}})
		},
	}
	addIssuerFilter(cmd)
	cmd.Flags().Bool("include-archived", false, "同时列出 archive/ 中的历史版本")
	cmd.Flags().Bool("include-deleted", false, "同时列出已删除的条目")
	cmd.Flags().Bool("json", false, "每行输出一个 JSON 对象")
	return cmd
}

// notYetWarning 在证书生效时间晚于当前时间时给出提示。
func notYetWarning(w io.Writer, cert *x509.Certificate) {
	if time.Now().Before(cert.NotBefore) {
		fmt.Fprintf(w, "提示：证书在 %s 之后才生效\n", cert.NotBefore.Local().Format(timeLayout))
	}
}
