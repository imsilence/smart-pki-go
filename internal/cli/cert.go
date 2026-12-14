package cli

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

func newCertCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cert",
		Short: "管理终端证书：生成、签发、导入、续签、验证、吊销、删除",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newCertGenCmd(), newCertIssueCmd(), newCertImportCmd(), newCertRenewCmd(), newCertRevokeCmd(), newCertVerifyCmd(), newCertCheckCmd(), newCertDeleteCmd())
	cmd.AddCommand(newCertListCmd(), newShowCmds()[1])
	return cmd
}

const (
	sanHelp  = "主体备用名称，逗号分隔，如 dns:a.com,ip:10.0.0.1,email:a@b.com,uri:https://a.com"
	ekuHelp  = "扩展密钥用途，逗号分隔：server、client（默认 server）"
	keyFlag  = "私钥算法：ecdsa-p256（默认）、ecdsa-p384、ecdsa-p521、rsa-2048、rsa-4096、rsa-8192、ed25519"
	daysHelp = "有效期天数；省略时根 CA 为 60 年、中间 CA 为 10 年、终端证书为 5 年（根 CA 21900 天，中间 CA 3650 天）"
)

func newCertGenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gen",
		Short: "只生成私钥和 CSR，不签发",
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
			sans, err := parseSANs(stringFlag(cmd, "san"))
			if err != nil {
				return err
			}
			key, km, err := newKey(cmd, e)
			if err != nil {
				return err
			}
			csr, err := pki.CreateCSR(key, subject(cmd, name), sans)
			if err != nil {
				return err
			}
			pending := store.PendingRecord{Name: name, CSR: csr, HasKey: true, Protected: km.Protected}
			if err := st.CreatePending(pending, km); err != nil {
				return err
			}
			fmt.Fprintf(e.out, "已生成 %s 和 %s\n", filepath.Join("csr", name, name+".csr"), filepath.Join("csr", name, name+".key"))
			return nil
		},
	}
	cmd.Flags().String("name", "", "证书名称（必填）")
	subjectFlags(cmd)
	cmd.Flags().String("san", "", sanHelp+"；省略时为 dns:<CN>")
	cmd.Flags().String("key", "ecdsa-p256", keyFlag)
	cmd.Flags().Bool("protect", false, protectHelp)
	return cmd
}

func newCertIssueCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "issue",
		Short: "签发终端证书：由工具生成私钥，或签发一个 CSR，或以现有证书为模板",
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
			if stringFlag(cmd, "csr") != "" && stringFlag(cmd, "from-cert") != "" {
				return usagef("--csr 和 --from-cert 不能同时使用")
			}
			var o pki.Options
			var pub crypto.PublicKey
			var km store.KeyMaterial
			var removePending bool
			switch {
			case stringFlag(cmd, "csr") != "":
				o, pub, km, removePending, err = csrIssueOptions(cmd, e, st, name)
			case stringFlag(cmd, "from-cert") != "":
				o, pub, km, err = templateIssueOptions(cmd, e)
			default:
				o, pub, km, removePending, err = nameIssueOptions(cmd, e, st, name)
			}
			if err != nil {
				return err
			}
			o.CRLURL = crlPointFor(e.crlURL(st), issuerRef)
			if err := setValidity(cmd, &o); err != nil {
				return err
			}
			cert, der, truncated, err := pki.Sign(o, issuer, pub, time.Now())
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
			rec := store.CertRecord{Ref: certRef(issuerRef, name), Name: name, Issuer: issuerRef, Current: info, HasKey: km.DER != nil, Protected: km.Protected}
			if err := st.IssueCert(issuerRef, rec, km, chain, removePending); err != nil {
				return err
			}
			printIssued(e.out, "终端证书", rec.Ref, cert, truncated)
			return nil
		},
	}
	cmd.Flags().String("name", "", "证书名称（必填）")
	cmd.Flags().String("issuer", ".", "签发者 CA 的引用（默认为根 CA）")
	cmd.Flags().String("csr", "", "要签发的 CSR 文件（PEM）")
	cmd.Flags().String("from-cert", "", "作为模板的现有证书文件（PEM）")
	cmd.Flags().String("key-file", "", "--from-cert 时，与模板证书公钥对应的私钥文件（PEM）")
	cmd.Flags().Bool("new-key", false, "生成新的私钥（--from-cert 时使用，需要重新部署私钥）")
	subjectFlags(cmd)
	cmd.Flags().String("san", "", sanHelp+"；省略时为 dns:<CN>")
	cmd.Flags().String("eku", "server", ekuHelp)
	issueFlags(cmd)
	cmd.Flags().Lookup("key").Usage = keyFlag + "；--from-cert 时为 --new-key 选择算法"
	return cmd
}

// certRef 拼出证书的引用：根 CA 直接签发的证书没有签发者前缀。
func certRef(issuerRef, name string) string {
	if issuerRef == "." {
		return name
	}
	return issuerRef + "/" + name
}

// csrIssueOptions 处理 --csr 模式：主题和 SAN 取自 CSR；csr/<name>/ 中有匹配的私钥时一并移入证书目录。
func csrIssueOptions(cmd *cobra.Command, e *env, st store.Store, name string) (pki.Options, crypto.PublicKey, store.KeyMaterial, bool, error) {
	data, err := os.ReadFile(stringFlag(cmd, "csr"))
	if err != nil {
		return pki.Options{}, nil, store.KeyMaterial{}, false, err
	}
	req, err := pki.ParseCSR(data)
	if err != nil {
		return pki.Options{}, nil, store.KeyMaterial{}, false, fmt.Errorf("解析 CSR 失败：%w", err)
	}
	if err := req.CheckSignature(); err != nil {
		return pki.Options{}, nil, store.KeyMaterial{}, false, fmt.Errorf("CSR 的签名无效：%w", err)
	}
	var km store.KeyMaterial
	removePending := false
	if pending, err := st.Pending(name); err == nil && pending.HasKey && pending.PrivateKey != nil {
		key, err := pki.ParsePrivateKey(pending.PrivateKey)
		if err == nil && pki.PublicKeysEqual(key.Public(), req.PublicKey) {
			km = store.KeyMaterial{DER: pending.PrivateKey, Passphrase: e.passphrase, Protected: pending.Protected}
			removePending = true
		}
	}
	o := pki.CSRToOptions(req)
	o.EKUs, err = parseEKUs(stringFlag(cmd, "eku"))
	return o, req.PublicKey, km, removePending, err
}

// templateIssueOptions 处理 --from-cert 模式。
func templateIssueOptions(cmd *cobra.Command, e *env) (pki.Options, crypto.PublicKey, store.KeyMaterial, error) {
	certs, err := loadCertFile(stringFlag(cmd, "from-cert"))
	if err != nil {
		return pki.Options{}, nil, store.KeyMaterial{}, err
	}
	tmpl := certs[0]
	if err := leafError(tmpl, true); err != nil {
		return pki.Options{}, nil, store.KeyMaterial{}, err
	}
	o := pki.RenewOptions(tmpl)
	o.Days = 0 // 有效期取终端证书的默认值，不沿用模板证书
	var key crypto.Signer
	var km store.KeyMaterial
	switch {
	case stringFlag(cmd, "key-file") != "":
		if boolFlag(cmd, "new-key") {
			return pki.Options{}, nil, store.KeyMaterial{}, usagef("--key-file 和 --new-key 不能同时使用")
		}
		if key, err = e.loadKey(stringFlag(cmd, "key-file")); err != nil {
			return pki.Options{}, nil, store.KeyMaterial{}, err
		}
		if err := pki.CheckKeyMatches(key, tmpl); err != nil {
			return pki.Options{}, nil, store.KeyMaterial{}, fmt.Errorf("私钥与模板证书不匹配：%w", err)
		}
	case boolFlag(cmd, "new-key"):
		if key, km, err = newKey(cmd, e); err != nil {
			return pki.Options{}, nil, store.KeyMaterial{}, err
		}
	}
	if key != nil {
		if km.DER == nil {
			der, err := pki.MarshalPrivateKey(key)
			if err != nil {
				return pki.Options{}, nil, store.KeyMaterial{}, err
			}
			km, err = e.keyMaterial(boolFlag(cmd, "protect"), der)
			if err != nil {
				return pki.Options{}, nil, store.KeyMaterial{}, err
			}
		}
		return o, key.Public(), km, nil
	}
	// 没有私钥：沿用模板证书中的公钥，工具不持有私钥。
	return o, tmpl.PublicKey, store.KeyMaterial{}, nil
}

// nameIssueOptions 处理 --name 模式：生成私钥并签发；csr/<name>/ 中有待签发的私钥时复用它。
func nameIssueOptions(cmd *cobra.Command, e *env, st store.Store, name string) (pki.Options, crypto.PublicKey, store.KeyMaterial, bool, error) {
	o := pki.Options{Subject: subject(cmd, name), SANs: []string{"dns:" + subject(cmd, name).CN}}
	var err error
	if o.SANs, err = parseSANs(stringFlag(cmd, "san")); err != nil {
		return o, nil, store.KeyMaterial{}, false, err
	}
	if o.EKUs, err = parseEKUs(stringFlag(cmd, "eku")); err != nil {
		return o, nil, store.KeyMaterial{}, false, err
	}
	var key crypto.Signer
	var km store.KeyMaterial
	if pending, perr := st.Pending(name); perr == nil && pending.HasKey {
		// 复用待签发的私钥。
		if pending.PrivateKey == nil {
			return o, nil, store.KeyMaterial{}, false, errors.New("csr/" + name + " 中的私钥受口令保护，请提供口令")
		}
		if key, err = pki.ParsePrivateKey(pending.PrivateKey); err != nil {
			return o, nil, store.KeyMaterial{}, false, err
		}
		km = store.KeyMaterial{DER: pending.PrivateKey, Passphrase: e.passphrase, Protected: pending.Protected}
		return o, key.Public(), km, true, nil
	}
	if key, km, err = newKey(cmd, e); err != nil {
		return o, nil, store.KeyMaterial{}, false, err
	}
	return o, key.Public(), km, false, nil
}

func newCertImportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import",
		Short: "导入一张已有的终端证书",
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
			rec, err := st.CA(issuerRef)
			if err != nil {
				return err
			}
			ca, err := caCert(rec)
			if err != nil {
				return err
			}
			certs, err := loadCertFile(stringFlag(cmd, "cert"))
			if err != nil {
				return err
			}
			cert := certs[0]
			if err := leafError(cert, true); err != nil {
				return err
			}
			if err := ca.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
				return fmt.Errorf("证书不是由 CA %s 签发的，请确认 --issuer 是否正确", issuerRef)
			}
			for _, r := range rec.Revoked {
				if r.Serial.Cmp(cert.SerialNumber) == 0 {
					return fmt.Errorf("证书已被 CA %s 吊销，不能导入", issuerRef)
				}
			}
			var km store.KeyMaterial
			if path := stringFlag(cmd, "key"); path != "" {
				key, err := e.loadKey(path)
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
				if km, err = e.keyMaterial(boolFlag(cmd, "protect"), der); err != nil {
					return err
				}
			}
			chain, err := chainPEM(st, cert, "", nil)
			if err != nil {
				return err
			}
			info, err := store.InfoFromDER(cert.Raw)
			if err != nil {
				return err
			}
			cr := store.CertRecord{Ref: certRef(issuerRef, name), Name: name, Issuer: issuerRef, Current: info, HasKey: km.DER != nil, Protected: km.Protected}
			if err := st.IssueCert(issuerRef, cr, km, chain, false); err != nil {
				return err
			}
			printIssued(e.out, "导入的证书", cr.Ref, cert, false)
			if time.Now().After(cert.NotAfter) {
				fmt.Fprintln(e.out, "提示：这张证书已经过期，可以用 cert renew 续签")
			}
			return nil
		},
	}
	cmd.Flags().String("issuer", "", "签发这张证书的 CA 的引用（必填）")
	cmd.Flags().String("name", "", "证书名称（必填）")
	cmd.Flags().String("cert", "", "证书文件（PEM，必填）")
	cmd.Flags().String("key", "", "私钥文件（PEM，可选）")
	cmd.Flags().Bool("protect", false, protectHelp)
	return cmd
}

func newCertRenewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "renew",
		Short: "续签一张终端证书",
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
			rec, err := st.Cert(ref)
			if err != nil {
				return certRefError(st, ref, err)
			}
			if !rec.HasCurrent() {
				return fmt.Errorf("证书 %s 的当前版本已被吊销，请改用 cert issue 重新签发", ref)
			}
			cur, err := x509.ParseCertificate(rec.Current.DER)
			if err != nil {
				return err
			}
			issuer, err := e.issuer(st, rec.Issuer)
			if err != nil {
				return err
			}
			o := pki.RenewOptions(cur)
			if cmd.Flags().Changed("san") {
				if o.SANs, err = parseSANs(stringFlag(cmd, "san")); err != nil {
					return err
				}
			}
			if err := setValidity(cmd, &o); err != nil {
				return err
			}
			var key crypto.Signer
			var km store.KeyMaterial
			if boolFlag(cmd, "new-key") || !rec.HasKey {
				if !rec.HasKey && !boolFlag(cmd, "new-key") {
					return errors.New("工具不持有这张证书的私钥，续签必须加 --new-key，并重新部署私钥")
				}
				if key, km, err = newKey(cmd, e); err != nil {
					return err
				}
			} else {
				der, err := st.CertKey(ref)
				if err != nil {
					return err
				}
				if key, err = pki.ParsePrivateKey(der); err != nil {
					return err
				}
				if _, km, err = keepKey(key, e, rec.Protected); err != nil {
					return err
				}
			}
			cert, der, truncated, err := pki.Sign(o, issuer, key.Public(), time.Now())
			if err != nil {
				return err
			}
			chain, err := chainPEM(st, cert, "", nil)
			if err != nil {
				return err
			}
			version, err := store.InfoFromDER(der)
			if err != nil {
				return err
			}
			if err := st.RenewCert(ref, version, km, chain); err != nil {
				return err
			}
			printIssued(e.out, "终端证书", rec.Ref, cert, truncated)
			notYetWarning(e.out, cert)
			return nil
		},
	}
	cmd.Flags().String("cert", "", "要续签的证书的引用（必填）")
	cmd.Flags().Bool("new-key", false, "生成新的私钥（需要重新部署）")
	cmd.Flags().String("san", "", "新的主体备用名称；省略时沿用原证书的 SAN")
	issueFlags(cmd)
	return cmd
}

// certRefError 在引用指向 CA 时给出提示。
func certRefError(st store.Store, ref string, err error) error {
	if _, caErr := st.CA(ref); caErr == nil {
		return leafRefError
	}
	return err
}

func newCertCheckCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check",
		Short: "列出指定时间内到期（含已过期）的证书、中间 CA 和 CRL",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			st, err := e.open(false)
			if err != nil {
				return err
			}
			within, err := periodFlag(cmd, "within", 30*24*time.Hour)
			if err != nil {
				return err
			}
			deadline := time.Now().Add(within)
			var rows []listRow
			cas, err := st.CAs()
			if err != nil {
				return err
			}
			for _, ca := range cas {
				c, err := caCert(ca)
				if err != nil {
					continue
				}
				if c.NotAfter.After(deadline) {
					continue
				}
				typ := "intermediate ca"
				if ca.Ref == "." {
					typ = "root ca"
				}
				rows = append(rows, certRow(typ, ca.Name, ca.Ref, ca.Current, issuerLabel(ca.Ref), nil, ca.HasKey, ca.Protected))
				for _, crl := range ca.CRLs {
					if !crl.NextUpdate.IsZero() && !crl.NextUpdate.After(deadline) {
						rows = append(rows, listRow{Type: "crl", Name: ca.Name, Ref: ca.Ref, NotAfter: &crl.NextUpdate})
					}
				}
			}
			certs, err := st.Certs()
			if err != nil {
				return err
			}
			for _, c := range certs {
				if c.Current.DER == nil || c.Current.NotAfter.After(deadline) {
					continue
				}
				rows = append(rows, certRow("cert", c.Name, c.Ref, c.Current, issuerLabel(c.Issuer), revokedOf(cas), c.HasKey, c.Protected))
			}
			if boolFlag(cmd, "json") {
				return writeJSONLines(e.out, rows)
			}
			if err := writeListText(e.out, rows); err != nil {
				return err
			}
			if len(rows) > 0 {
				return &foundError{fmt.Sprintf("%d 项将在 %s 内到期", len(rows), stringFlag(cmd, "within"))}
			}
			fmt.Fprintln(e.out, "没有临期项")
			return nil
		},
	}
	cmd.Flags().String("within", "30d", "检查的时间范围（如 30d、12h）")
	cmd.Flags().Bool("json", false, "每行输出一个 JSON 对象")
	return cmd
}

func newCertDeleteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "删除一张终端证书（或待签发的 CSR）及其私钥",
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
			kind, needRevoke := "证书", false
			cert, err := st.Cert(ref)
			switch {
			case err == nil:
				needRevoke = cert.Current.DER != nil
			default:
				if _, perr := st.Pending(ref); perr != nil {
					return certRefError(st, ref, err)
				}
				kind = "待签发的 CSR"
			}
			note := ""
			if needRevoke {
				note = "；尚未吊销，会先吊销并更新签发 CA 的 CRL"
			}
			if !confirm(e, fmt.Sprintf("删除%s %s（私钥会一并删除，无法恢复%s）？", kind, ref, note), boolFlag(cmd, "yes")) {
				return errors.New("已取消")
			}
			if needRevoke {
				if err := st.RevokeCert(ref, nil, store.RevokedInfo{Serial: cert.Current.Serial, RevokedAt: time.Now()}); err != nil {
					return err
				}
				if err := regenCRL(e, st, cert.Issuer); err != nil {
					return err
				}
			}
			if err := st.MarkDeleted(ref, time.Now().Format("20060102-150405")); err != nil {
				return err
			}
			fmt.Fprintf(e.out, "已删除%s %s\n", kind, ref)
			return nil
		},
	}
	cmd.Flags().String("cert", "", "证书的引用或名称（必填）")
	cmd.Flags().Bool("yes", false, "不再确认")
	return cmd
}
