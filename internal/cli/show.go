package cli

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

// certView 是 show 命令的结构化输出：选中的版本，以及根目录中的附加信息。
type certView struct {
	Certificate      pki.Details    `json:"certificate"`
	HasKey           bool           `json:"has_key"`
	Protected        bool           `json:"protected"`
	ArchivedVersions []archivedView `json:"archived_versions,omitempty"`
}

type archivedView struct {
	Serial    string    `json:"serial"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Status    string    `json:"status"`
}

func addShowFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("json", false, "输出 JSON")
	cmd.Flags().String("field", "", "只输出一个字段，如 enddate、serial、san")
}

// pickVersion 选择要显示的版本：--serial 指定归档版本，否则为当前版本。
func pickVersion(current store.CertInfo, versions []store.CertInfo, serial string) (store.CertInfo, error) {
	if serial == "" {
		if current.DER == nil {
			return store.CertInfo{}, errors.New("当前版本已被吊销，请用 --serial 指定归档版本")
		}
		return current, nil
	}
	want := strings.ToUpper(strings.ReplaceAll(serial, ":", ""))
	for _, v := range versions {
		if pki.FormatSerial(v.Serial) == want || fmt.Sprintf("%X", v.Serial) == want {
			return v, nil
		}
	}
	if current.DER != nil && (pki.FormatSerial(current.Serial) == want || fmt.Sprintf("%X", current.Serial) == want) {
		return current, nil
	}
	return store.CertInfo{}, fmt.Errorf("找不到序列号为 %s 的版本", serial)
}

// viewOf 生成一条记录的结构化输出。
func viewOf(current, chosen store.CertInfo, versions []store.CertInfo, hasKey, protected bool) (certView, error) {
	cert, err := chosen.Certificate()
	if err != nil {
		return certView{}, err
	}
	v := certView{Certificate: pki.Describe(cert), HasKey: hasKey, Protected: protected}
	for _, a := range versions {
		if a.Serial.Cmp(chosen.Serial) == 0 {
			continue
		}
		v.ArchivedVersions = append(v.ArchivedVersions, archivedView{
			Serial: pki.FormatSerial(a.Serial), NotBefore: a.NotBefore, NotAfter: a.NotAfter, Status: infoStatus(a),
		})
	}
	return v, nil
}

// infoStatus 返回一个归档版本在当前时间的状态。
func infoStatus(info store.CertInfo) string {
	switch {
	case time.Now().Before(info.NotBefore):
		return pki.StatusNotYetValid
	case time.Now().After(info.NotAfter):
		return pki.StatusExpired
	}
	return pki.StatusValid
}

func newShowCmds() []*cobra.Command {
	caShow := &cobra.Command{
		Use:   "show",
		Short: "打印一个 CA 的证书内容",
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
			rec, err := caByName(st, ref)
			if err != nil {
				return err
			}
			chosen, err := pickVersion(rec.Current, rec.Versions, stringFlag(cmd, "serial"))
			if err != nil {
				return err
			}
			v, err := viewOf(rec.Current, chosen, rec.Versions, rec.HasKey, rec.Protected)
			if err != nil {
				return err
			}
			return outputCert(e.out, v, boolFlag(cmd, "json"), stringFlag(cmd, "field"))
		},
	}
	caShow.Flags().String("ca", "", "CA 的引用（必填）")
	caShow.Flags().String("serial", "", "显示 archive/ 中的某个版本（十六进制序列号）")
	addShowFlags(caShow)

	certShow := &cobra.Command{
		Use:   "show",
		Short: "打印一张证书或 CSR 的内容",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			asJSON, field := boolFlag(cmd, "json"), stringFlag(cmd, "field")
			if csr := stringFlag(cmd, "csr"); csr != "" {
				data, err := os.ReadFile(csr)
				if err != nil {
					return err
				}
				req, err := pki.ParseCSR(data)
				if err != nil {
					return fmt.Errorf("解析 CSR %s 失败：%w", csr, err)
				}
				if err := req.CheckSignature(); err != nil {
					return fmt.Errorf("CSR %s 的签名无效：%w", csr, err)
				}
				d := pki.DescribeCSR(req)
				if asJSON {
					return writeJSON(e.out, d)
				}
				if field != "" {
					return outputField(e.out, d, field)
				}
				printCSRText(e.out, csr, d)
				return nil
			}
			path := stringFlag(cmd, "cert")
			if path == "" {
				return usagef("必须用 --cert 指定证书（根目录中的引用或文件），或用 --csr 指定 CSR 文件")
			}
			if _, err := os.Stat(path); err == nil {
				return showCertFile(e, path, asJSON, field)
			}
			st, err := e.open(false)
			if err != nil {
				return err
			}
			rec, err := st.Cert(path)
			if err != nil {
				if _, caErr := caByName(st, path); caErr == nil {
					return leafRefError
				}
				return err
			}
			chosen, err := pickVersion(rec.Current, rec.Versions, stringFlag(cmd, "serial"))
			if err != nil {
				return err
			}
			v, err := viewOf(rec.Current, chosen, rec.Versions, rec.HasKey, rec.Protected)
			if err != nil {
				return err
			}
			return outputCert(e.out, v, asJSON, field)
		},
	}
	certShow.Flags().String("cert", "", "证书的引用（如 dev-issuer/server1）或证书文件")
	certShow.Flags().String("csr", "", "CSR 文件")
	certShow.Flags().String("serial", "", "显示 archive/ 中的某个版本（十六进制序列号）")
	addShowFlags(certShow)
	return []*cobra.Command{caShow, certShow}
}

var leafRefError = errors.New("--cert 指向的是中间 CA，不是终端证书；查看 CA 请用 ca show --ca")

// showCertFile 逐张显示文件中的证书。
func showCertFile(e *env, path string, asJSON bool, field string) error {
	certs, err := loadCertFile(path)
	if err != nil {
		return err
	}
	var views []pki.Details
	for _, c := range certs {
		views = append(views, pki.Describe(c))
	}
	if asJSON {
		if len(views) == 1 {
			return writeJSON(e.out, views[0])
		}
		return writeJSON(e.out, views)
	}
	for i, c := range certs {
		if field != "" {
			if err := outputField(e.out, views[i], field); err != nil {
				return err
			}
			continue
		}
		if len(certs) > 1 {
			fmt.Fprintf(e.out, "== 证书 %d/%d ==\n", i+1, len(certs))
		}
		printCertText(e.out, c, views[i])
	}
	return nil
}

// outputCert 输出根目录中条目的一个版本，并附上私钥和历史版本信息。
func outputCert(w io.Writer, v certView, asJSON bool, field string) error {
	if asJSON {
		return writeJSON(w, v)
	}
	if field != "" {
		return outputField(w, v.Certificate, field)
	}
	fmt.Fprintln(w, subjectLine("主题", v.Certificate.Subject))
	fmt.Fprintln(w, subjectLine("签发者", v.Certificate.Issuer))
	fmt.Fprintf(w, "序列号：%s\n版本：%d\n生效时间：%s\n到期时间：%s\n状态：%s\n", v.Certificate.Serial, v.Certificate.Version,
		v.Certificate.NotBefore.Local().Format(timeLayout), v.Certificate.NotAfter.Local().Format(timeLayout), statusText[v.Certificate.Status])
	fmt.Fprintf(w, "签名算法：%s\n公钥算法：%s\n公钥指纹：%s\n", v.Certificate.SignatureAlgorithm, v.Certificate.PublicKeyAlgorithm, v.Certificate.PublicKeyFingerprint)
	fmt.Fprintf(w, "SAN：%s\n", orDash(strings.Join(v.Certificate.SANs, ", ")))
	fmt.Fprintf(w, "是否 CA：%t\n", v.Certificate.IsCA)
	if v.Certificate.PathLength != nil {
		fmt.Fprintf(w, "路径长度：%d\n", *v.Certificate.PathLength)
	}
	fmt.Fprintf(w, "密钥用途：%s\n扩展密钥用途：%s\n", orDash(v.Certificate.KeyUsage), orDash(v.Certificate.ExtendedKeyUsage))
	fmt.Fprintf(w, "SKI：%s\nAKI：%s\n", v.Certificate.SubjectKeyID, v.Certificate.AuthorityKeyID)
	fmt.Fprintf(w, "CRL 分发点：%s\n", orDash(strings.Join(v.Certificate.CRLDistributionPoints, ", ")))
	fmt.Fprintf(w, "SHA-256 指纹：%s\n", v.Certificate.Fingerprint)
	fmt.Fprintf(w, "持有私钥：%s", yesNo(v.HasKey))
	if v.HasKey {
		if v.Protected {
			fmt.Fprint(w, "（只保存了带口令的加密私钥）")
		} else {
			fmt.Fprint(w, "（明文私钥和带口令的加密私钥）")
		}
	}
	fmt.Fprintln(w)
	if len(v.ArchivedVersions) > 0 {
		fmt.Fprintln(w, "归档版本：")
		for _, a := range v.ArchivedVersions {
			fmt.Fprintf(w, "  %s  %s  %s  %s\n", a.Serial, a.NotBefore.Local().Format(timeLayout), a.NotAfter.Local().Format(timeLayout), statusText[a.Status])
		}
	}
	return nil
}

func yesNo(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

// subjectLine 把主题格式化为 "CN=…, O=…, OU=…, C=…"。
func subjectLine(label string, s pki.Subject) string {
	var parts []string
	for _, kv := range []struct{ k, v string }{{"CN", s.CN}, {"O", s.Org}, {"OU", s.OU}, {"C", s.Country}} {
		if kv.v != "" {
			parts = append(parts, kv.k+"="+kv.v)
		}
	}
	return label + "：" + strings.Join(parts, ", ")
}

// printCertText 打印证书文件中的一张证书。
func printCertText(w io.Writer, cert *x509.Certificate, d pki.Details) {
	outputCert(w, certView{Certificate: d, HasKey: false}, false, "")
}

func printCSRText(w io.Writer, path string, d pki.CSRDetails) {
	fmt.Fprintf(w, "%s\n", path)
	fmt.Fprintln(w, subjectLine("主题", d.Subject))
	fmt.Fprintf(w, "公钥算法：%s\n公钥指纹：%s\nSAN：%s\n签名算法：%s\n", d.PublicKeyAlgorithm, d.PublicKeyFingerprint,
		orDash(strings.Join(d.SANs, ", ")), d.SignatureAlgorithm)
}

// outputField 只输出一个字段的值；时间字段按 2006-01-02 15:04 输出。
func outputField(w io.Writer, v any, field string) error {
	m, err := toMap(v)
	if err != nil {
		return err
	}
	name, ok := fieldAliases[field]
	if !ok {
		name = field
	}
	if strings.Contains(name, ".") {
		parts := strings.SplitN(name, ".", 2)
		if sub, ok := m[parts[0]].(map[string]any); ok {
			m = sub
			name = parts[1]
		} else {
			m = nil
		}
	}
	val, ok := m[name]
	if !ok {
		return usagef("没有字段 %q", field)
	}
	text := formatValue(val)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, text); err == nil {
			text = t.Local().Format(timeLayout)
			break
		}
	}
	fmt.Fprintln(w, text)
	return nil
}

var fieldAliases = map[string]string{
	"startdate": "not_before", "enddate": "not_after",
	"subject": "subject", "issuer": "issuer", "cn": "subject.common_name",
	"notbefore": "not_before", "notafter": "not_after", "daysleft": "days_left",
	"pubkey": "public_key_algorithm", "key": "public_key_algorithm",
	"san": "sans", "fqdn": "sans",
	"spki":        "public_key_fingerprint",
	"fingerprint": "fingerprint",
	"serial":      "serial", "version": "version",
}

// toMap 把结构体转换成字段名到取值的映射。
func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	err = json.Unmarshal(b, &m)
	return m, err
}

func formatValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return fmt.Sprintf("%d", int64(x))
	case bool:
		if x {
			return "true"
		}
		return "false"
	case nil:
		return ""
	case []any:
		parts := make([]string, len(x))
		for i, item := range x {
			parts[i] = formatValue(item)
		}
		return strings.Join(parts, ", ")
	case map[string]any:
		return formatValue(dnOf(x))
	default:
		return fmt.Sprint(x)
	}
}

// dnOf 把主题对象转换为 RFC 2253 风格的字符串。
func dnOf(m map[string]any) string {
	var parts []string
	for _, kv := range []struct{ key, name string }{{"c", "C"}, {"o", "O"}, {"ou", "OU"}, {"cn", "CN"}} {
		if v, ok := m[kv.key].(string); ok && v != "" {
			parts = append(parts, kv.name+"="+v)
		}
	}
	return strings.Join(parts, ", ")
}
