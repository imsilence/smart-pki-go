package cli

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

const protectHelp = "只保存带口令的加密私钥，不保存明文私钥和口令文件；口令必须由使用者提供"

// confirm 在终端中询问一次；--yes 时直接同意。不在终端中时拒绝。
func confirm(e *env, question string, yes bool) bool {
	if yes {
		return true
	}
	if !e.terminal() {
		fmt.Fprintln(os.Stderr, question+"（加 --yes 确认）")
		return false
	}
	fmt.Fprint(os.Stderr, question+" [y/N] ")
	var answer string
	fmt.Fscanln(os.Stdin, &answer)
	return answer == "y" || answer == "Y"
}

func newCARenewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "renew",
		Short: "续签一个 CA（根 CA 或中间 CA），可以同时更换私钥",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			st, err := e.open(false)
			if err != nil {
				return err
			}
			ref := stringFlag(cmd, "ca")
			if ref == "" {
				return usagef("必须用 --ca 指定 CA")
			}
			rec, err := st.CA(ref)
			if err != nil {
				return err
			}
			old, err := e.issuerOf(st, ref, false)
			if err != nil {
				return err
			}
			o := pki.RenewOptions(old.Cert)
			if err := setValidity(cmd, &o); err != nil {
				return err
			}
			var key crypto.Signer
			var km store.KeyMaterial
			if boolFlag(cmd, "new-key") {
				if key, km, err = newKey(cmd, e); err != nil {
					return err
				}
			} else {
				if key, km, err = keepKey(old.Key, e, rec.Protected); err != nil {
					return err
				}
			}
			// 根 CA 用自己的新私钥自签；中间 CA 由上级 CA 签发。
			signer := pki.Issuer{Key: key}
			kind := "根 CA"
			if ref != "." {
				if signer, err = e.issuer(st, parentRef(ref)); err != nil {
					return err
				}
				kind = "中间 CA"
			}
			cert, der, truncated, err := pki.Sign(o, signer, key.Public(), time.Now())
			if err != nil {
				return err
			}
			version, err := store.InfoFromDER(der)
			if err != nil {
				return err
			}
			var cross []*x509.Certificate
			if ref == "." && boolFlag(cmd, "new-key") {
				crossPEM, err := pki.CrossSign(cert, old)
				if err != nil {
					return err
				}
				block, _ := pem.Decode(crossPEM)
				crossCert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return err
				}
				cross = []*x509.Certificate{crossCert}
			}
			chains, err := refreshChains(st, ref, cert, old.Cert, cross)
			if err != nil {
				return err
			}
			if err := st.RenewCA(ref, version, km, chains); err != nil {
				return err
			}
			// 续签前有 CRL 的 CA，用新版本重新生成 ca.crl。
			for _, c := range rec.CRLs {
				if c.IssuerSerial == nil {
					if err := regenCRL(e, st, ref); err != nil {
						return err
					}
					break
				}
			}
			printIssued(e.out, kind, ref, cert, truncated)
			if cross != nil {
				if err := st.WriteRootCross(cross[0].Raw); err != nil {
					return err
				}
				fmt.Fprintln(e.out, "已用旧私钥生成交叉签名 ca-cross.pem；请尽快用 ca renew 续签各中间 CA")
			}
			return nil
		},
	}
	cmd.Flags().String("ca", "", "要续签的 CA 的引用（必填；根 CA 为 .）")
	cmd.Flags().Bool("new-key", false, "生成新的私钥")
	cmd.Flags().String("key", "ecdsa-p256", "私钥算法：ecdsa-p256（默认）、ecdsa-p384、ecdsa-p521、rsa-2048、rsa-4096、rsa-8192、ed25519")
	cmd.Flags().Bool("protect", false, protectHelp)
	cmd.Flags().Int("days", 0, "有效天数；省略时根 CA 为 60 年、中间 CA 为 10 年")
	cmd.Flags().String("backdate", "1d", "证书生效时间比当前时间提前的时长（如 1d、1h、0）")
	return cmd
}

// keepKey 把已有私钥按原有的保护方式重新保存。
func keepKey(key crypto.Signer, e *env, protected bool) (crypto.Signer, store.KeyMaterial, error) {
	der, err := pki.MarshalPrivateKey(key)
	if err != nil {
		return nil, store.KeyMaterial{}, err
	}
	km, err := e.keyMaterial(protected, der)
	return key, km, err
}

// refreshChains 为被续签 CA 之下的所有终端证书重新生成证书链；CA 换钥后链中会附上交叉签名证书。
// 换钥时旧证书 old 仍然签发着下级 CA，建链时需要它。
func refreshChains(st store.Store, caRef string, newCert, old *x509.Certificate, cross []*x509.Certificate) (map[string][]byte, error) {
	certs, err := st.Certs()
	if err != nil {
		return nil, err
	}
	chains := map[string][]byte{}
	for _, c := range certs {
		if c.Current.DER == nil || !underCA(caRef, c.Ref) {
			continue
		}
		cert, err := x509.ParseCertificate(c.Current.DER)
		if err != nil {
			return nil, err
		}
		if chains[c.Ref], err = chainPEMWith(st, cert, newCert, caRef, []*x509.Certificate{old}, cross); err != nil {
			return nil, err
		}
	}
	return chains, nil
}

func newCAImportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import",
		Short: "导入已有的根 CA 证书和私钥",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			if _, err := os.Stat(filepath.Join(e.root, "ca.crt")); err == nil {
				return fmt.Errorf("%s 中已经有根 CA，不能导入", e.root)
			}
			certPEM, err := os.ReadFile(stringFlag(cmd, "cert"))
			if err != nil {
				return err
			}
			certs, err := pki.ParseCertificates(certPEM)
			if err != nil {
				return err
			}
			if len(certs) != 1 {
				return usagef("--cert 文件中应只有一张根 CA 证书")
			}
			cert := certs[0]
			if !cert.IsCA || string(cert.RawIssuer) != string(cert.RawSubject) {
				return usagef("--cert 不是自签的根 CA 证书")
			}
			key, err := e.loadKey(stringFlag(cmd, "key"))
			if err != nil {
				return err
			}
			if err := pki.CheckKeyMatches(key, cert); err != nil {
				return fmt.Errorf("私钥与证书不匹配：%w", err)
			}
			der, err := pki.MarshalPrivateKey(key)
			if err != nil {
				return err
			}
			km, err := e.keyMaterial(boolFlag(cmd, "protect"), der)
			if err != nil {
				return err
			}
			info, err := store.InfoFromDER(cert.Raw)
			if err != nil {
				return err
			}
			st, err := e.open(true)
			if err != nil {
				return err
			}
			ca := store.CARecord{Ref: ".", Name: "root", Current: info, HasKey: true, Protected: km.Protected}
			if err := st.InitRoot(ca, km, store.RootConfig{CRLURL: stringFlag(cmd, "crl-url")}); err != nil {
				return err
			}
			printIssued(e.out, "根 CA", ".", cert, false)
			return nil
		},
	}
	cmd.Flags().String("cert", "", "根 CA 证书文件（PEM，必填）")
	cmd.Flags().String("key", "", "根 CA 私钥文件（PEM，必填）")
	cmd.Flags().Bool("protect", false, protectHelp)
	cmd.Flags().String("crl-url", "", "CRL 分发地址模板，其中的 {ca} 替换为 CA 的引用路径（根 CA 为 root）")
	return cmd
}

func newCADeleteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "删除一个中间 CA 及其全部内容",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			st, err := e.open(false)
			if err != nil {
				return err
			}
			ref := stringFlag(cmd, "ca")
			if ref == "" || ref == "." {
				return usagef("必须用 --ca 指定要删除的中间 CA")
			}
			if _, err := st.CA(ref); err != nil {
				return err
			}
			cas, err := st.CAs()
			if err != nil {
				return err
			}
			revoked := revokedSerials(cas)
			var subs []string
			for _, ca := range cas {
				if underCA(ref, ca.Ref) && ca.Ref != ref && !revoked[serialKey(ca.Current.Serial)] {
					subs = append(subs, ca.Ref)
				}
			}
			if len(subs) > 0 {
				return fmt.Errorf("请先删除或吊销 %s 之下的中间 CA：%s", ref, strings.Join(subs, "、"))
			}
			certs, err := st.Certs()
			if err != nil {
				return err
			}
			var names []string
			for _, c := range certs {
				// 当前版本已吊销的证书不阻止删除。
				if underCA(ref, c.Ref) && c.HasCurrent() {
					names = append(names, c.Ref)
				}
			}
			if len(names) > 0 {
				return fmt.Errorf("%s 之下还有 %d 张证书（%s），请先用 cert delete 删除", ref, len(names), strings.Join(names, "、"))
			}
			ca, err := st.CA(ref)
			if err != nil {
				return err
			}
			needRevoke := false
			if ca.Current.DER != nil {
				parent, err := st.CA(parentRef(ref))
				if err != nil {
					return err
				}
				needRevoke = !isRevoked(parent, ca.Current.Serial)
			}
			note := ""
			if needRevoke {
				note = "；尚未吊销，会先由上级 CA 吊销并更新其 CRL"
			}
			if !confirm(e, fmt.Sprintf("删除中间 CA %s 及其私钥%s？", ref, note), boolFlag(cmd, "yes")) {
				return errors.New("已取消")
			}
			if needRevoke {
				if err := st.RevokeCA(ref, store.RevokedInfo{Serial: ca.Current.Serial, RevokedAt: time.Now()}); err != nil {
					return err
				}
				if err := regenCRL(e, st, parentRef(ref)); err != nil {
					return err
				}
			}
			if err := st.MarkDeleted(ref, time.Now().Format("20060102-150405")); err != nil {
				return err
			}
			fmt.Fprintf(e.out, "已删除中间 CA %s\n", ref)
			return nil
		},
	}
	cmd.Flags().String("ca", "", "要删除的中间 CA 的引用（必填）")
	cmd.Flags().Bool("yes", false, "不再确认")
	return cmd
}
