package cli

import (
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

// 列表中的类型（--json 的 type 取值）。
const (
	typeRoot     = "root ca"
	typeInter    = "intermediate ca"
	typeCert     = "cert"
	typePending  = "pending"
	typeArchived = "archived"
)

// 列表中的状态（--json 的 status 取值）。
const (
	statusRevoked = "revoked"
	statusDeleted = "deleted"
)

var statusText = map[string]string{
	pki.StatusValid:       "有效",
	pki.StatusNotYetValid: "未生效",
	pki.StatusExpired:     "已过期",
	statusRevoked:         "已吊销",
	statusDeleted:         "已删除",
}

type listRow struct {
	Type       string       `json:"type"`
	Name       string       `json:"name"`
	Ref        string       `json:"ref"`
	CommonName string       `json:"common_name"`
	Issuer     string       `json:"issuer"`
	Purpose    string       `json:"purpose"`
	NotBefore  *time.Time   `json:"not_before"`
	NotAfter   *time.Time   `json:"not_after"`
	DaysLeft   *int         `json:"days_left"`
	Status     string       `json:"status"`
	Serial     string       `json:"serial,omitempty"`
	SANs       []string     `json:"sans,omitempty"`
	IssuerName *pki.Subject `json:"issuer_name,omitempty"`
	KeyAlgo    string       `json:"key_algorithm,omitempty"`
	HasKey     bool         `json:"has_key"`
	Protected  bool         `json:"protected"`
	RevokedAt  *time.Time   `json:"revoked_at,omitempty"`
	Reason     string       `json:"revocation_reason,omitempty"`
}

// revokedSet 记录根目录中全部 CA 的吊销记录，按序列号索引。
type revokedSet map[string]store.RevokedInfo

func revokedOf(cas []*store.CARecord) revokedSet {
	set := revokedSet{}
	for _, ca := range cas {
		for _, r := range ca.Revoked {
			set[r.Serial.String()] = r
		}
	}
	return set
}

// purpose 返回证书的用途列：CA 为 ca；终端证书按 EKU 划分。
func purpose(cert *x509.Certificate) string {
	if cert.IsCA {
		return "ca"
	}
	var server, client bool
	var others []string
	for _, eku := range cert.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageServerAuth:
			server = true
		case x509.ExtKeyUsageClientAuth:
			client = true
		default:
			others = append(others, ekuName(eku))
		}
	}
	switch {
	case len(others) > 0:
		return strings.Join(others, ",")
	case server && client:
		return "server+client"
	case server:
		return "server"
	case client:
		return "client"
	}
	return "-"
}

func ekuName(eku x509.ExtKeyUsage) string {
	switch eku {
	case x509.ExtKeyUsageCodeSigning:
		return "code-signing"
	case x509.ExtKeyUsageEmailProtection:
		return "email-protection"
	case x509.ExtKeyUsageTimeStamping:
		return "time-stamping"
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto, x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return "server-gated-crypto"
	case x509.ExtKeyUsageAny:
		return "any"
	}
	return fmt.Sprintf("other-%d", eku)
}

// certRow 用一个证书版本生成一行；status 和 extra 由调用者补充。
func certRow(typ, name, ref string, info store.CertInfo, issuer string, revoked revokedSet, hasKey, protected bool) listRow {
	cert, _ := info.Certificate()
	row := listRow{Type: typ, Name: name, Ref: ref, Issuer: issuer, HasKey: hasKey, Protected: protected}
	row.NotBefore, row.NotAfter = &info.NotBefore, &info.NotAfter
	row.CommonName = info.Subject.CN
	row.Serial = pki.FormatSerial(info.Serial)
	row.SANs = info.SANs
	row.IssuerName = &info.IssuerName
	if cert == nil {
		row.Status = "-"
		return row
	}
	row.Purpose = purpose(cert)
	row.KeyAlgo = pki.DescribePublicKey(cert.PublicKey)
	row.Status = pki.Status(cert, time.Now())
	if days := int(time.Until(cert.NotAfter).Hours() / 24); days >= 0 {
		row.DaysLeft = &days
	}
	if r, ok := revoked[info.Serial.String()]; ok {
		row.Status, row.RevokedAt, row.Reason = statusRevoked, &r.RevokedAt, pki.ReasonName(r.Reason)
	}
	return row
}

// issuerLabel 返回签发者一列：根 CA 为 (self)，根 CA 直接签发为 (root)，其余为 CA 的名称。
func issuerLabel(ref string) string {
	switch ref {
	case ".":
		return "(root)"
	case "":
		return "(self)"
	}
	return ref[strings.LastIndex(ref, "/")+1:]
}

func newListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出根目录下的全部 CA、证书和待签发的 CSR",
		Args:  cobra.NoArgs,
	}
	cmd.Flags().String("type", "", "只列出一种类型：root、ca、cert、pending")
	cmd.Flags().Bool("include-archived", false, "同时列出 archive/ 中的历史版本")
	cmd.Flags().Bool("include-deleted", false, "同时列出已删除的条目")
	cmd.Flags().Bool("json", false, "每行输出一个 JSON 对象")
	addIssuerFilter(cmd)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runList(cmd, listOptions{issuer: stringFlag(cmd, "issuer")})
	}
	return cmd
}

type listOptions struct {
	types  []string // 为空时列出全部类型
	issuer string
}

func addIssuerFilter(cmd *cobra.Command) {
	cmd.Flags().String("issuer", "", "只列出这个 CA 直接签发的条目（CA 引用）")
}

func runList(cmd *cobra.Command, o listOptions) error {
	e := newEnv(cmd)
	st, err := e.open(false)
	if err != nil {
		return err
	}
	types, err := listTypes(stringFlag(cmd, "type"), o.types)
	if err != nil {
		return err
	}
	rows, err := collectRows(st, types, o.issuer, boolFlag(cmd, "include-archived"), boolFlag(cmd, "include-deleted"))
	if err != nil {
		return err
	}
	if boolFlag(cmd, "json") {
		return writeJSONLines(e.out, rows)
	}
	return writeListText(e.out, rows)
}

// listTypes 把 --type 转换为类型列表；固定为 want 时忽略 --type。
func listTypes(flag string, want []string) ([]string, error) {
	if want != nil {
		return want, nil
	}
	switch flag {
	case "":
		return nil, nil
	case "root":
		return []string{typeRoot}, nil
	case "ca":
		return []string{typeRoot, typeInter}, nil
	case "cert":
		return []string{typeCert}, nil
	case "pending":
		return []string{typePending}, nil
	}
	return nil, usagef("--type 只能是 root、ca、cert、pending")
}

func selected(types []string, t string) bool {
	if len(types) == 0 {
		return true
	}
	for _, v := range types {
		if v == t {
			return true
		}
	}
	return false
}

// collectRows 收集要列出的条目，按类型分组，组内按名称排序。
func collectRows(st store.Store, types []string, issuer string, archived, withDeleted bool) ([]listRow, error) {
	cas, err := st.CAs()
	if err != nil {
		return nil, err
	}
	certs, err := st.Certs()
	if err != nil {
		return nil, err
	}
	revoked := revokedOf(cas)
	var rows []listRow
	add := func(r listRow) {
		if selected(types, r.Type) {
			rows = append(rows, r)
		}
	}

	for _, ca := range cas {
		typ, parent := typeInter, parentRef(ca.Ref)
		if ca.Ref == "." {
			typ, parent = typeRoot, ""
		}
		if ca.Current.DER != nil && underFilter(issuer, parent) {
			add(certRow(typ, ca.Name, ca.Ref, ca.Current, issuerLabel(parent), revoked, ca.HasKey, ca.Protected))
		}
		if archived {
			for _, v := range ca.Versions {
				add(certRow(typeArchived+" "+typ, ca.Name, archivedRef(ca.Ref, v.Serial), v, issuerLabel(parent), revoked, ca.HasKey, ca.Protected))
			}
		}
	}

	for _, c := range certs {
		if c.Current.DER != nil && underFilter(issuer, c.Issuer) {
			add(certRow(typeCert, c.Name, c.Ref, c.Current, issuerLabel(c.Issuer), revoked, c.HasKey, c.Protected))
		} else if len(c.Versions) > 0 && underFilter(issuer, c.Issuer) {
			// 当前版本已吊销时仍然列出，状态为已吊销。
			add(certRow(typeCert, c.Name, c.Ref, lastRevoked(c.Versions, revoked), issuerLabel(c.Issuer), revoked, c.HasKey, c.Protected))
		}
		if archived {
			for _, v := range c.Versions {
				add(certRow(typeArchived+" "+typeCert, c.Name, archivedRef(c.Ref, v.Serial), v, issuerLabel(c.Issuer), revoked, c.HasKey, c.Protected))
			}
		}
	}

	if selected(types, typePending) {
		pending, err := st.PendingAll()
		if err != nil {
			return nil, err
		}
		for _, p := range pending {
			rows = append(rows, pendingRow(&p))
		}
	}

	if withDeleted {
		deleted, err := st.Deleted()
		if err != nil {
			return nil, err
		}
		for _, d := range deleted {
			typ := map[string]string{"ca": typeInter, "cert": typeCert, "csr": typePending}[d.Kind]
			if selected(types, typ) {
				row := listRow{Type: typ, Name: d.Name, Ref: "-", CommonName: d.CN, Issuer: "-", Purpose: "-", Status: statusDeleted, KeyAlgo: "-"}
				if !d.NotAfter.IsZero() {
					row.NotAfter = &d.NotAfter
				}
				rows = append(rows, row)
			}
		}
	}

	if err := checkUniqueNames(rows); err != nil {
		return nil, err
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Type != rows[j].Type {
			return typeOrder(rows[i].Type) < typeOrder(rows[j].Type)
		}
		return rows[i].Name < rows[j].Name
	})
	return rows, nil
}

// checkUniqueNames 报告名称是否全局唯一；目录被手工改动后可能出现重名。
func checkUniqueNames(rows []listRow) error {
	refs := map[string][]string{}
	for _, r := range rows {
		if r.Status != statusDeleted {
			refs[r.Name] = append(refs[r.Name], r.Ref)
		}
	}
	var dup []string
	for name, list := range refs {
		if len(list) > 1 {
			dup = append(dup, fmt.Sprintf("%s（%s）", name, strings.Join(list, "、")))
		}
	}
	sort.Strings(dup)
	if len(dup) > 0 {
		return fmt.Errorf("目录中存在重名的条目，请先处理：%s", strings.Join(dup, "；"))
	}
	return nil
}

// underFilter 报告签发者 ref 是否满足 --issuer 过滤。
func underFilter(issuer, ref string) bool {
	return issuer == "" || ref == issuer
}

// lastRevoked 返回最后被吊销的版本，找不到时返回最新的版本。
func lastRevoked(versions []store.CertInfo, revoked revokedSet) store.CertInfo {
	last := versions[len(versions)-1]
	for _, v := range versions {
		if _, ok := revoked[v.Serial.String()]; ok {
			return v
		}
	}
	return last
}

func archivedRef(ref string, serial *big.Int) string {
	return ref + "@" + pki.FormatSerial(serial)
}

func typeOrder(typ string) int {
	switch typ {
	case typeRoot:
		return 0
	case typeInter:
		return 1
	case typeCert:
		return 2
	case typePending:
		return 3
	}
	return 4
}

func pendingRow(p *store.PendingRecord) listRow {
	row := listRow{Type: typePending, Name: p.Name, Ref: "(待签发)", Issuer: "-", Purpose: "-", Status: "-", HasKey: p.HasKey, Protected: p.Protected}
	if csr, err := pki.ParseCSR(p.CSR); err == nil {
		row.CommonName = csr.Subject.CommonName
		row.SANs = pki.FormatSANs(csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs)
		row.KeyAlgo = pki.DescribePublicKey(csr.PublicKey)
	}
	return row
}

func writeListText(w io.Writer, rows []listRow) error {
	table := [][]string{strings.Split("类型|名称|引用|通用名|签发者|用途|有效期起始|到期时间|剩余天数|状态", "|")}
	for _, r := range rows {
		table = append(table, []string{r.Type, r.Name, r.Ref, orDash(r.CommonName), orDash(r.Issuer), orDash(r.Purpose),
			timeCell(r.NotBefore), timeCell(r.NotAfter), daysCell(r.DaysLeft), statusText[r.Status]})
	}
	_, err := io.WriteString(w, alignColumns(table))
	return err
}

// alignColumns 按显示宽度对齐表格的各列（中文等宽字符占两列），返回以换行结尾的文本。
func alignColumns(table [][]string) string {
	widths := make([]int, len(table[0]))
	for _, row := range table {
		for i, c := range row {
			if n := displayWidth(c); n > widths[i] {
				widths[i] = n
			}
		}
	}
	var b strings.Builder
	for _, row := range table {
		for i, c := range row {
			b.WriteString(c)
			if i < len(row)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-displayWidth(c)+2))
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// displayWidth 返回字符串在等宽字体中占的列数。
func displayWidth(s string) int {
	n := 0
	for _, r := range s {
		n++
		if isWide(r) {
			n++
		}
	}
	return n
}

// isWide 判断字符在等宽字体中是否占两列。
func isWide(r rune) bool {
	switch {
	case r >= 0x1100 && r <= 0x115F, r >= 0x2E80 && r <= 0xA4CF, r >= 0xAC00 && r <= 0xD7A3,
		r >= 0xF900 && r <= 0xFAFF, r >= 0xFE30 && r <= 0xFE4F, r >= 0xFF00 && r <= 0xFF60, r >= 0xFFE0 && r <= 0xFFE6:
		return true
	}
	return false
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func timeCell(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Local().Format(timeLayout)
}

func daysCell(d *int) string {
	if d == nil {
		return "-"
	}
	return fmt.Sprint(*d)
}
