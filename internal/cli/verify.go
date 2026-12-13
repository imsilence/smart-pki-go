package cli

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

// verifyResult 是 cert verify 的 JSON 输出。
type verifyResult struct {
	Valid    bool        `json:"valid"`
	Reason   string      `json:"reason,omitempty"`
	Subject  pki.Subject `json:"subject"`
	Chain    []chainLink `json:"chain"`
	SANs     []string    `json:"sans,omitempty"`
	DaysLeft int         `json:"days_left"`
	Local    []string    `json:"local,omitempty"` // 链上由本根目录签发的证书（序列号）
}

type chainLink struct {
	Subject     pki.Subject `json:"subject"`
	Issuer      pki.Subject `json:"issuer"`
	NotAfter    string      `json:"not_after"`
	Fingerprint string      `json:"sha256_fingerprint"`
}

func newCertVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "验证一张终端证书：证书链、有效期、名称、用途、吊销状态",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			ref := stringFlag(cmd, "cert")
			if ref == "" {
				return usagef("必须用 --cert 指定证书（根目录中的引用，或文件）")
			}
			var cert *x509.Certificate
			o := pki.VerifyOptions{Host: stringFlag(cmd, "host"), Purpose: stringFlag(cmd, "purpose")}
			if ip := stringFlag(cmd, "ip"); ip != "" {
				o.IP = net.ParseIP(ip)
				if o.IP == nil {
					return usagef("--ip %q 不是合法的 IP 地址", ip)
				}
			}
			var local map[string]bool
			fromRoot := false
			if _, err := os.Stat(ref); err != nil && e.rootGiven() {
				fromRoot = true
			}
			if fromRoot {
				st, err := e.open(false)
				if err != nil {
					return err
				}
				rec, err := st.Cert(ref)
				if err != nil {
					return certRefError(st, ref, err)
				}
				if !rec.HasCurrent() {
					return &foundError{fmt.Sprintf("验证失败：证书 %s 的当前版本已被吊销", ref)}
				}
				if cert, err = x509.ParseCertificate(rec.Current.DER); err != nil {
					return err
				}
				cas, err := st.CAs()
				if err != nil {
					return err
				}
				o.Roots, o.Intermediates = caPools(cas)
				o.CRLs, err = allCRLs(cas)
				if err != nil {
					return err
				}
				local = map[string]bool{}
				for _, c := range caVersions(cas, "", nil) {
					local[c.SerialNumber.String()] = true
				}
			} else {
				certs, err := loadCertFile(ref)
				if err != nil {
					return err
				}
				cert = certs[0]
				if err := leafError(cert, true); err != nil {
					return err
				}
				o.Intermediates = x509.NewCertPool()
				o.Roots = x509.NewCertPool()
				for _, c := range certs[1:] {
					o.Intermediates.AddCert(c)
					if c.IsCA && string(c.RawIssuer) == string(c.RawSubject) {
						o.Roots.AddCert(c)
					}
				}
				for _, path := range splitPaths(stringFlag(cmd, "crl")) {
					crls, err := readCRLs(path)
					if err != nil {
						return fmt.Errorf("解析 CRL 文件 %s 失败：%w", path, err)
					}
					o.CRLs = append(o.CRLs, crls...)
				}
				for _, path := range splitPaths(stringFlag(cmd, "chain")) {
					for _, c := range readChainFile(path) {
						o.Intermediates.AddCert(c)
						if c.IsCA && string(c.RawIssuer) == string(c.RawSubject) {
							o.Roots.AddCert(c)
						}
					}
				}
			}
			chain, err := pki.Verify(cert, o)
			r := verifyResult{Subject: pki.PKIXName(cert.Subject), SANs: pki.FormatSANs(cert.DNSNames, cert.IPAddresses, cert.EmailAddresses, cert.URIs), DaysLeft: daysLeft(cert)}
			if err != nil {
				var ve *pki.ValidationError
				if !errors.As(err, &ve) {
					return err
				}
				r.Valid, r.Reason = false, ve.Reason
			} else {
				r.Valid = true
				for _, c := range chain {
					r.Chain = append(r.Chain, chainLink{Subject: pki.PKIXName(c.Subject), Issuer: pki.PKIXName(c.Issuer), NotAfter: c.NotAfter.Local().Format(timeLayout), Fingerprint: pki.Describe(c).Fingerprint})
					if local[c.SerialNumber.String()] {
						r.Local = append(r.Local, c.Subject.CommonName)
					}
				}
			}
			if boolFlag(cmd, "json") {
				if err := writeJSON(e.out, r); err != nil {
					return err
				}
			} else {
				printVerify(e.out, r)
			}
			if !r.Valid {
				return &foundError{}
			}
			return nil
		},
	}
	cmd.Flags().String("cert", "", "证书的引用（如 dev-issuer/server1）或证书文件")
	cmd.Flags().String("chain", "", "证书链文件（PEM，可含根 CA），逗号分隔；不需要根目录时使用")
	cmd.Flags().String("crl", "", "CRL 文件（PEM，可含多个），逗号分隔；文件模式下用于检查吊销状态")
	cmd.Flags().String("host", "", "要求证书的 SAN 包含的域名")
	cmd.Flags().String("ip", "", "要求证书的 SAN 包含的 IP 地址")
	cmd.Flags().String("purpose", "", "要求的用途：server 或 client")
	cmd.Flags().Bool("json", false, "输出 JSON")
	return cmd
}

func splitPaths(spec string) []string {
	if spec == "" {
		return nil
	}
	return strings.Split(spec, ",")
}

func readCRLs(path string) ([]*x509.RevocationList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return pki.ParseCRLs(data)
}

func readChainFile(path string) []*x509.Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	certs, _ := pki.ParseCertificates(data)
	return certs
}

// caPools 返回信任锚和中间证书池：根 CA 的全部版本作为信任锚，其余 CA 的全部版本作为中间证书。
func caPools(cas []*store.CARecord) (roots, inters *x509.CertPool) {
	roots, inters = x509.NewCertPool(), x509.NewCertPool()
	for _, c := range caVersions(cas, "", nil) {
		if c.IsCA && string(c.RawIssuer) == string(c.RawSubject) {
			roots.AddCert(c)
		} else {
			inters.AddCert(c)
		}
	}
	return roots, inters
}

func allCRLs(cas []*store.CARecord) ([]*x509.RevocationList, error) {
	var crls []*x509.RevocationList
	for _, ca := range cas {
		for _, c := range ca.CRLs {
			if crl, err := x509.ParseRevocationList(c.DER); err == nil {
				crls = append(crls, crl)
			}
		}
	}
	return crls, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func daysLeft(cert *x509.Certificate) int {
	d := int(time.Until(cert.NotAfter).Hours() / 24)
	if d < 0 {
		return 0
	}
	return d
}

func printVerify(w io.Writer, r verifyResult) {
	if r.Valid {
		fmt.Fprintln(w, "验证通过")
	} else {
		fmt.Fprintf(w, "验证失败：%s\n", r.Reason)
	}
	fmt.Fprintf(w, "  主题：%s\n", r.Subject.CN)
	if len(r.SANs) > 0 {
		fmt.Fprintf(w, "  SAN：%s\n", strings.Join(r.SANs, ", "))
	}
	if r.DaysLeft >= 0 {
		fmt.Fprintf(w, "  剩余天数：%d\n", r.DaysLeft)
	}
	for i, l := range r.Chain {
		mark := ""
		if len(r.Local) > 0 && contains(r.Local, l.Subject.CN) {
			mark = "  [本根目录签发]"
		}
		fmt.Fprintf(w, "  证书链 %d：%s（签发者 %s，到期 %s）%s\n", i+1, l.Subject.CN, l.Issuer.CN, l.NotAfter, mark)
	}
}
