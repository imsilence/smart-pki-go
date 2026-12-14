package cli

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/imsilence/smart-pki-go/internal/passphrase"
	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
	"github.com/imsilence/smart-pki-go/internal/store/dirstore"
)

const (
	passphraseEnv = "SMART_PKI_PASSPHRASE"
	timeLayout    = "2006-01-02 15:04"
)

const passphraseHelp = "私钥口令文件（--protect，或目录中没有口令文件时使用；也可用环境变量 " + passphraseEnv + "）"

// env 是一次命令执行的环境：命令、根目录、输出和已经获取的口令。
type env struct {
	cmd          *cobra.Command
	root         string
	out          io.Writer
	passphrase   []byte          // 由 --passphrase-file、环境变量或终端输入得到
	localSerials map[string]bool // 根目录中签发的证书序列号，用于在输出中标注
}

func newEnv(cmd *cobra.Command) *env {
	root, _ := cmd.Flags().GetString("root")
	return &env{cmd: cmd, root: root, out: cmd.OutOrStdout()}
}

// rootGiven 表示使用者显式给出了 --root 或环境变量。
func (e *env) rootGiven() bool {
	return e.cmd.Flags().Changed("root") || os.Getenv(EnvRoot) != ""
}

// open 打开根目录。create 为 true 时目录不存在就创建；否则要求已经初始化。
// 口令先从 --passphrase-file 和环境变量获取，之后需要时才在终端输入。
func (e *env) open(create bool) (store.Store, error) {
	if create {
		if err := os.MkdirAll(e.root, 0755); err != nil {
			return nil, err
		}
	} else if _, err := os.Stat(filepath.Join(e.root, "ca.crt")); err != nil {
		return nil, fmt.Errorf("根目录 %s 尚未初始化，请先执行 smart-pki init", e.root)
	}
	if len(e.passphrase) == 0 {
		file, _ := e.cmd.Flags().GetString("passphrase-file")
		if file != "" || os.Getenv(passphraseEnv) != "" {
			pass, err := passphrase.Resolve(file, passphraseEnv)
			if err != nil {
				return nil, err
			}
			e.passphrase = pass
		}
	}
	return dirstore.Open(e.root, dirstore.Options{Passphrase: e.passphrase, Prompt: e.prompt}), nil
}

// prompt 在终端下输入一遍口令。
func (e *env) prompt() ([]byte, error) {
	if !e.terminal() {
		return nil, errors.New("需要私钥口令：请用 --passphrase-file 或环境变量 " + passphraseEnv + " 提供，或在终端中运行并输入")
	}
	pass, err := passphrase.Prompt(os.Stdin)
	if err != nil {
		return nil, err
	}
	e.passphrase = pass
	return pass, nil
}

func (e *env) terminal() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// keyMaterial 返回保存私钥所需的信息。protect 为 true 时只保存带口令的私钥，
// 口令必须由使用者提供：命令行、环境变量，或在终端下输入两遍。
func (e *env) keyMaterial(protect bool, der []byte) (store.KeyMaterial, error) {
	if !protect {
		return store.KeyMaterial{DER: der, Passphrase: e.passphrase}, nil
	}
	if len(e.passphrase) == 0 {
		if !e.terminal() {
			return store.KeyMaterial{}, errors.New("--protect 需要口令：请用 --passphrase-file 或环境变量 " + passphraseEnv + " 提供，或在终端中运行并输入")
		}
		pass, err := passphrase.PromptTwice(os.Stdin, os.Stderr)
		if err != nil {
			return store.KeyMaterial{}, err
		}
		e.passphrase = pass
	}
	return store.KeyMaterial{DER: der, Passphrase: e.passphrase, Protected: true}, nil
}

// loadKey 读取私钥文件：PKCS#8（明文或加密）或 openssl 传统格式；加密的私钥按口令顺序解密。
func (e *env) loadKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil && block.Type == "ENCRYPTED PRIVATE KEY" {
		if len(e.passphrase) == 0 {
			if _, err := e.prompt(); err != nil {
				return nil, err
			}
		}
		der, err := dirstore.DecryptKey(data, e.passphrase)
		if err != nil {
			return nil, fmt.Errorf("解密私钥 %s 失败：%w", path, err)
		}
		return pki.ParsePrivateKey(der)
	}
	key, err := pki.ParsePrivateKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("解析私钥 %s 失败：%w", path, err)
	}
	return key, nil
}

// issuer 加载一个 CA 的当前证书和私钥，用于签发。
func (e *env) issuer(st store.Store, ref string) (pki.Issuer, error) {
	return e.issuerOf(st, ref, true)
}

// issuerOf 加载 CA 的证书和私钥；check 为 false 时不检查有效期（续签已过期的 CA 时使用）。
func (e *env) issuerOf(st store.Store, ref string, check bool) (pki.Issuer, error) {
	rec, err := st.CA(ref)
	if err != nil {
		return pki.Issuer{}, err
	}
	cert, err := caCert(rec)
	if err != nil {
		return pki.Issuer{}, err
	}
	if check {
		if err := checkIssuerValid(cert, ref); err != nil {
			return pki.Issuer{}, err
		}
	}
	der, err := st.CAKey(ref)
	if err != nil {
		return pki.Issuer{}, err
	}
	key, err := pki.ParsePrivateKey(der)
	if err != nil {
		return pki.Issuer{}, err
	}
	return pki.Issuer{Cert: cert, Key: key}, nil
}

// ca 按引用查找 CA；名称全局唯一，所以只写名称也可以。
func caByName(st store.Store, ref string) (*store.CARecord, error) {
	if rec, err := st.CA(ref); err == nil {
		return rec, nil
	}
	cas, err := st.CAs()
	if err != nil {
		return nil, err
	}
	for _, ca := range cas {
		if ca.Name == ref {
			return ca, nil
		}
	}
	return nil, fmt.Errorf("条目不存在：没有 CA %q", ref)
}

// caCert 解析 CA 的当前证书。
func caCert(rec *store.CARecord) (*x509.Certificate, error) {
	if rec.Current.DER == nil {
		return nil, fmt.Errorf("CA %q 没有当前版本", rec.Name)
	}
	return x509.ParseCertificate(rec.Current.DER)
}

// caVersions 返回全部 CA 的全部版本，当前版本在前；replaced 是刚续签的 CA 的引用，其当前版本换成 newCert。
func caVersions(cas []*store.CARecord, replaced string, newCert *x509.Certificate) []*x509.Certificate {
	var certs []*x509.Certificate
	add := func(info store.CertInfo) {
		if cert, err := x509.ParseCertificate(info.DER); err == nil {
			certs = append(certs, cert)
		}
	}
	for _, ca := range cas {
		if ca.Ref == replaced && newCert != nil {
			certs = append(certs, newCert)
		} else {
			add(ca.Current)
		}
		for _, v := range ca.Versions {
			add(v)
		}
	}
	return certs
}

// checkIssuerValid 拒绝用已过期或尚未生效的 CA 签发。
func checkIssuerValid(cert *x509.Certificate, ref string) error {
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf("CA %q 已过期，请先执行 smart-pki ca renew --ca %s 续签", cert.Subject.CommonName, ref)
	}
	return nil
}

// leafError 在 cert 是 CA 证书时返回错误。
func leafError(cert *x509.Certificate, fromFile bool) error {
	if !cert.IsCA {
		return nil
	}
	if fromFile {
		return errors.New("文件中的第一张证书是 CA 证书，不是终端证书；查看 CA 请用 ca show")
	}
	return errors.New("指定的证书是中间 CA，不是终端证书；请用 --cert 指定终端证书，查看 CA 用 ca show")
}

// parentRef 返回 CA 引用的上级引用；根 CA 的上级是它自己。
func parentRef(ref string) string {
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		return ref[:i]
	}
	return "."
}

// underCA 报告 cert 的签发者 ref 是否在 CA 引用 ca 之下（含 ca 自己）；ca 为 "." 时总是 true。
func underCA(ca, ref string) bool {
	return ca == "." || ref == ca || strings.HasPrefix(ref, ca+"/")
}

// parsePeriod 解析时长：支持 Go 的写法，也支持 30d 这样的天数。
func parsePeriod(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		if days, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil {
			return time.Duration(days) * 24 * time.Hour, nil
		}
	}
	return time.ParseDuration(s)
}

// periodFlag 读取时长参数；没有给出时返回 def。
func periodFlag(cmd *cobra.Command, name string, def time.Duration) (time.Duration, error) {
	s, _ := cmd.Flags().GetString(name)
	if s == "" {
		return def, nil
	}
	d, err := parsePeriod(s)
	if err != nil || d < 0 {
		return 0, usagef("--%s %q 不是合法的时长（例如 30d、12h、500ms）", name, s)
	}
	return d, nil
}

func stringFlag(cmd *cobra.Command, name string) string {
	s, _ := cmd.Flags().GetString(name)
	return s
}

func boolFlag(cmd *cobra.Command, name string) bool {
	b, _ := cmd.Flags().GetBool(name)
	return b
}

// subjectFlags 添加主题参数。
func subjectFlags(cmd *cobra.Command) {
	cmd.Flags().String("cn", "", "通用名（CN），默认等于名称")
	cmd.Flags().String("org", "", "组织（O）")
	cmd.Flags().String("ou", "", "组织单位（OU）")
	cmd.Flags().String("country", "", "国家代码（C）")
}

// subject 返回主题参数；--cn 省略时等于 name。
func subject(cmd *cobra.Command, name string) pki.Subject {
	s := pki.Subject{
		CN:      stringFlag(cmd, "cn"),
		Org:     stringFlag(cmd, "org"),
		OU:      stringFlag(cmd, "ou"),
		Country: stringFlag(cmd, "country"),
	}
	if s.CN == "" {
		s.CN = name
	}
	return s
}

// issueFlags 添加签发类命令的通用参数：--key、--protect、--backdate、--days。
func issueFlags(cmd *cobra.Command) {
	cmd.Flags().String("key", "ecdsa-p256", "私钥算法：ecdsa-p256（默认）、ecdsa-p384、ecdsa-p521、rsa-2048、rsa-4096、rsa-8192、ed25519")
	cmd.Flags().Bool("protect", false, protectHelp)
	cmd.Flags().String("backdate", "1d", "证书生效时间比当前时间提前的时长（如 1d、1h、0）")
	cmd.Flags().Int("days", 0, "有效期天数；省略时根 CA 为 60 年、中间 CA 为 10 年、终端证书为 5 年")
}

// backdate 返回 --backdate 的时长，并写入选项。
func backdate(cmd *cobra.Command, o *pki.Options) error {
	d, err := periodFlag(cmd, "backdate", 0)
	o.Backdate = d
	return err
}

// newKey 按 --key 生成私钥，返回私钥和保存时所需的信息。
func newKey(cmd *cobra.Command, e *env) (crypto.Signer, store.KeyMaterial, error) {
	key, err := pki.GenerateKey(stringFlag(cmd, "key"))
	if err != nil {
		return nil, store.KeyMaterial{}, usagef("%v", err)
	}
	der, err := pki.MarshalPrivateKey(key)
	if err != nil {
		return nil, store.KeyMaterial{}, err
	}
	km, err := e.keyMaterial(boolFlag(cmd, "protect"), der)
	return key, km, err
}

// daysFlag 读取 --days；给出时写入选项。
func daysFlag(cmd *cobra.Command, o *pki.Options) error {
	if cmd.Flags().Changed("days") {
		days, _ := cmd.Flags().GetInt("days")
		if days <= 0 {
			return usagef("--days 必须大于 0")
		}
		o.Days = days
	}
	return nil
}

// writeJSON 以缩进格式输出 JSON。
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// writeJSONLines 每行输出一个 JSON 对象。
func writeJSONLines(w io.Writer, rows []listRow) error {
	enc := json.NewEncoder(w)
	for i := range rows {
		if err := enc.Encode(rows[i]); err != nil {
			return err
		}
	}
	return nil
}

// loadCertFile 读取证书文件（PEM 或 DER），返回全部证书。
func loadCertFile(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := pki.ParseCertificates(data)
	if err != nil {
		return nil, fmt.Errorf("解析证书文件 %s 失败：%w", path, err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("证书文件 %s 中没有证书", path)
	}
	return certs, nil
}

// chainPEM 计算证书的中间证书链（不含证书自身和根 CA，末尾附上交叉签名证书）。
// replaced 是刚续签、尚未写入目录的 CA；其新证书 newCert 代替目录中的当前版本参与计算。
// extra 是除根目录中的版本之外，还要参与建链的 CA 证书（如换钥前的根证书）。
func chainPEM(st store.Store, cert *x509.Certificate, replaced string, newCert *x509.Certificate, extra ...*x509.Certificate) ([]byte, error) {
	return chainPEMWith(st, cert, newCert, replaced, extra, nil)
}

// chainPEMWith 建链并编码；cross 为 nil 时使用 ca-cross.pem 中的交叉签名证书。
func chainPEMWith(st store.Store, cert, newCert *x509.Certificate, replaced string, extra, cross []*x509.Certificate) ([]byte, error) {
	cas, err := st.CAs()
	if err != nil {
		return nil, err
	}
	if cross == nil {
		derList, err := st.RootCross()
		if err != nil {
			return nil, err
		}
		for _, der := range derList {
			if c, err := x509.ParseCertificate(der); err == nil {
				cross = append(cross, c)
			}
		}
	}
	chain, err := pki.BuildChain(cert, append(caVersions(cas, replaced, newCert), extra...), cross)
	if err != nil {
		return nil, err
	}
	return pki.EncodeChain(chain), nil
}

// crlURL 返回根目录设置的 CRL 分发地址模板；未设置时返回空字符串。
func (e *env) crlURL(st store.Store) string {
	cfg, err := st.Config()
	if err != nil {
		return ""
	}
	return cfg.CRLURL
}

// issuerOptions 返回用 CA 引用 issuerRef 签发时的 CRL 分发点。
func crlPointFor(template, issuerRef string) string {
	if template == "" {
		return ""
	}
	name := issuerRef
	if name == "." {
		name = "root"
	}
	return strings.ReplaceAll(template, "{ca}", name)
}

// parseEKUs 解析 --eku；为空时为 ServerAuth。
func parseEKUs(spec string) ([]x509.ExtKeyUsage, error) {
	if spec == "" {
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil
	}
	return pki.ParseEKUs(strings.Split(spec, ","))
}

func parseSANs(spec string) ([]string, error) {
	if spec == "" {
		return nil, nil
	}
	parts := strings.Split(spec, ",")
	if _, _, _, _, err := pki.ParseSANs(parts); err != nil {
		return nil, usagef("%v", err)
	}
	return parts, nil
}
