package cli

import (
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

func intFlag(cmd *cobra.Command, name string, def int) int {
	if !cmd.Flags().Changed(name) {
		return def
	}
	v, _ := cmd.Flags().GetInt(name)
	return v
}

// regenCRL 用 CA 的私钥重新生成 ca.crl。
func regenCRL(e *env, st store.Store, caRef string) error {
	ca, err := st.CA(caRef)
	if err != nil {
		return err
	}
	issuer, err := e.issuerOf(st, caRef, false)
	if err != nil {
		return err
	}
	backdate, err := periodFlag(e.cmd, "backdate", 0)
	if err != nil {
		return usagef("%v", err)
	}
	der, err := pki.CreateCRL(issuer, revokedEntries(ca), backdate, intFlag(e.cmd, "days", 30), time.Now())
	if err != nil {
		return err
	}
	return st.WriteCRL(caRef, der)
}

func revokedEntries(ca *store.CARecord) []pki.RevokedEntry {
	entries := make([]pki.RevokedEntry, 0, len(ca.Revoked))
	for _, r := range ca.Revoked {
		entries = append(entries, pki.RevokedEntry{Serial: r.Serial, Time: r.RevokedAt, Reason: r.Reason})
	}
	return entries
}

func addCRLFlags(cmd *cobra.Command) {
	cmd.Flags().String("backdate", "0", "CRL 的签发时间比当前时间提前的时长")
	cmd.Flags().Int("days", 30, "CRL 的有效期天数")
}

func newCertRevokeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "吊销一张终端证书",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			st, err := e.open(false)
			if err != nil {
				return err
			}
			ref := stringFlag(cmd, "cert")
			if ref == "" {
				return usagef("必须用 --cert 指定证书")
			}
			cert, err := st.Cert(ref)
			if err != nil {
				return certRefError(st, ref, err)
			}
			reason, err := pki.ParseReason(stringFlag(cmd, "reason"))
			if err != nil {
				return usagef("%v", err)
			}
			serial, err := revokedSerial(cert, stringFlag(cmd, "serial"))
			if err != nil {
				return err
			}
			info := store.RevokedInfo{Serial: serial, RevokedAt: time.Now(), Reason: reason}
			if err := st.RevokeCert(ref, serial, info); err != nil {
				return err
			}
			if err := regenCRL(e, st, cert.Issuer); err != nil {
				return err
			}
			fmt.Fprintf(e.out, "已吊销 %s（序列号 %s）\n", ref, pki.FormatSerial(serial))
			return nil
		},
	}
	cmd.Flags().String("cert", "", "证书的引用或名称（必填）")
	cmd.Flags().String("serial", "", "要吊销的旧版本的序列号；省略时吊销当前版本")
	cmd.Flags().String("reason", "unspecified", "吊销原因，可选 "+strings.Join(pki.RevocationReasons, "、"))
	addCRLFlags(cmd)
	return cmd
}

// revokedSerial 确定要吊销的序列号：给出 --serial 时在归档版本中查找，否则为当前版本。
func revokedSerial(cert *store.CertRecord, serialFlag string) (*big.Int, error) {
	if serialFlag == "" {
		if cert.Current.DER == nil {
			return nil, fmt.Errorf("证书 %s 的当前版本已被吊销", cert.Ref)
		}
		return cert.Current.Serial, nil
	}
	serial, ok := new(big.Int).SetString(strings.TrimPrefix(serialFlag, "0x"), 16)
	if !ok {
		return nil, usagef("--serial 应为十六进制的序列号")
	}
	for _, v := range cert.Versions {
		if v.Serial.Cmp(serial) == 0 {
			return serial, nil
		}
	}
	return nil, fmt.Errorf("证书 %s 没有序列号为 %s 的版本", cert.Ref, serialFlag)
}

func newCRLCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "crl",
		Short: "生成和查看 CRL",
	}
	cmd.AddCommand(newCRLGenCmd())
	return cmd
}

func newCRLGenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gen",
		Short: "重新生成 CRL",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			st, err := e.open(false)
			if err != nil {
				return err
			}
			var refs []string
			if ref := stringFlag(cmd, "ca"); ref != "" {
				if _, err := st.CA(ref); err != nil {
					return err
				}
				refs = []string{ref}
			} else {
				cas, err := st.CAs()
				if err != nil {
					return err
				}
				for _, ca := range cas {
					if ca.Current.DER != nil {
						refs = append(refs, ca.Ref)
					}
				}
			}
			for _, ref := range refs {
				if err := regenCRL(e, st, ref); err != nil {
					return err
				}
				fmt.Fprintf(e.out, "已生成 %s 的 CRL\n", ref)
			}
			return nil
		},
	}
	cmd.Flags().String("ca", "", "CA 的引用；省略时为全部 CA")
	addCRLFlags(cmd)
	return cmd
}

func serialKey(serial *big.Int) string { return serial.String() }

// revokedSerials 返回全部 CA 的吊销记录中出现的序列号。
func revokedSerials(cas []*store.CARecord) map[string]bool {
	set := map[string]bool{}
	for _, ca := range cas {
		for _, r := range ca.Revoked {
			set[serialKey(r.Serial)] = true
		}
	}
	return set
}

// isRevoked 报告 CA 的吊销记录中是否有这个序列号。
func isRevoked(ca *store.CARecord, serial *big.Int) bool {
	for _, r := range ca.Revoked {
		if r.Serial.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}
