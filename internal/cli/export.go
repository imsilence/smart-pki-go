package cli

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/imsilence/smart-pki-go/internal/export"
	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store"
)

const exportPassEnv = "SMART_PKI_EXPORT_PASS"

func newExportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export",
		Short: "把证书、私钥和证书链复制到根目录之外，或导出为 PKCS#12 / JKS",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e := newEnv(cmd)
			st, err := e.open(false)
			if err != nil {
				return err
			}
			caRef, certRef := stringFlag(cmd, "ca"), stringFlag(cmd, "cert")
			truststore := boolFlag(cmd, "truststore")
			format := stringFlag(cmd, "format")
			if truststore && (caRef != "" || certRef != "") {
				return usagef("--truststore 不能与 --ca 或 --cert 同时使用")
			}
			if !truststore && (caRef == "") == (certRef == "") {
				return usagef("必须用 --ca 或 --cert 指定要导出的内容，二者只能给出其中一个")
			}
			if truststore && format == "pem" {
				return usagef("--truststore 只用于 p12 和 jks 格式")
			}
			out := stringFlag(cmd, "out")
			if out == "" {
				return usagef("必须用 --out 指定输出目录")
			}
			if caRef == "root" {
				caRef = "."
			}
			var files map[string][]byte
			switch {
			case truststore:
				files, err = truststoreFiles(st, format, cmd)
			case format == "pem":
				files, err = pemFiles(st, caRef, certRef, boolFlag(cmd, "encrypted-key"))
			default:
				files, err = keystoreFiles(st, caRef, certRef, format, cmd)
			}
			if err != nil {
				return err
			}
			if err := export.Files(out, files); err != nil {
				return err
			}
			names := make([]string, 0, len(files))
			for name := range files {
				names = append(names, name)
			}
			sort.Strings(names)
			fmt.Fprintf(e.out, "已导出到 %s：%s\n", out, strings.Join(names, "、"))
			return nil
		},
	}
	cmd.Flags().String("cert", "", "证书的引用或名称")
	cmd.Flags().String("ca", "", "CA 的引用（根 CA 写 root）")
	cmd.Flags().String("out", "", "输出目录（必填）")
	cmd.Flags().String("format", "pem", "导出格式：pem（默认）、p12、jks")
	cmd.Flags().Bool("encrypted-key", false, "pem 格式：同时导出带口令的加密私钥（key.enc 和 pass）")
	cmd.Flags().Bool("truststore", false, "导出信任库（全部 CA 证书，不含私钥），只用于 p12 和 jks")
	cmd.Flags().Bool("legacy", false, "p12 格式：使用旧算法（RC2-40 + 3DES）以兼容老系统")
	cmd.Flags().String("export-pass", "", "导出文件自己的口令")
	cmd.Flags().String("export-pass-file", "", "从文件读取导出口令")
	return cmd
}

// exportPassword 返回导出口令：依次取 --export-pass、--export-pass-file、环境变量，终端中则提示输入。
func (e *env) exportPassword(cmd *cobra.Command, format string) ([]byte, error) {
	var password []byte
	switch file := stringFlag(cmd, "export-pass-file"); {
	case stringFlag(cmd, "export-pass") != "":
		password = []byte(stringFlag(cmd, "export-pass"))
	case file != "":
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		password = []byte(strings.TrimRight(string(data), "\r\n"))
	case os.Getenv(exportPassEnv) != "":
		password = []byte(os.Getenv(exportPassEnv))
	case e.terminal():
		var err error
		if password, err = e.prompt(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("导出 %s 需要口令：请用 --export-pass、--export-pass-file 或环境变量 %s 提供", format, exportPassEnv)
	}
	return password, export.CheckPassword(format, password)
}

// exportTarget 是一次导出的对象：CA 或终端证书的当前版本。
type exportTarget struct {
	name string
	cert *x509.Certificate
	ref  string
	key  []byte // PKCS#8 DER；工具不持有私钥时为 nil
}

func loadExportTarget(st store.Store, caRef, certRef string) (exportTarget, error) {
	if caRef != "" {
		rec, err := st.CA(caRef)
		if err != nil {
			return exportTarget{}, err
		}
		cert, err := caCert(rec)
		if err != nil {
			return exportTarget{}, err
		}
		t := exportTarget{name: rec.Name, cert: cert, ref: rec.Ref}
		if rec.HasKey {
			if t.key, err = st.CAKey(caRef); err != nil {
				return exportTarget{}, err
			}
		}
		return t, nil
	}
	rec, err := st.Cert(certRef)
	if err != nil {
		return exportTarget{}, certRefError(st, certRef, err)
	}
	if !rec.HasCurrent() {
		return exportTarget{}, fmt.Errorf("证书 %s 的当前版本已被吊销，没有可导出的内容", rec.Ref)
	}
	cert, err := x509.ParseCertificate(rec.Current.DER)
	if err != nil {
		return exportTarget{}, err
	}
	t := exportTarget{name: rec.Name, cert: cert, ref: rec.Ref}
	if rec.HasKey {
		if t.key, err = st.CertKey(rec.Ref); err != nil {
			return exportTarget{}, err
		}
	}
	return t, nil
}

// chain 返回中间证书链（不含自身和根 CA，末尾为交叉签名证书）。
func (t exportTarget) chain(st store.Store) ([]*x509.Certificate, error) {
	pemChain, err := chainPEM(st, t.cert, "", nil)
	if err != nil {
		return nil, err
	}
	if len(pemChain) == 0 {
		return nil, nil
	}
	return pki.ParseCertificates(pemChain)
}

func certDERs(certs []*x509.Certificate) [][]byte {
	var ders [][]byte
	for _, c := range certs {
		ders = append(ders, c.Raw)
	}
	return ders
}

func (t exportTarget) requireKey() ([]byte, error) {
	if t.key == nil {
		return nil, fmt.Errorf("工具不持有 %s 的私钥，不能导出为密钥库", t.ref)
	}
	return t.key, nil
}

func pemFiles(st store.Store, caRef, certRef string, encryptedKey bool) (map[string][]byte, error) {
	t, err := loadExportTarget(st, caRef, certRef)
	if err != nil {
		return nil, err
	}
	chain, err := t.chain(st)
	if err != nil {
		return nil, err
	}
	chainPEM := pki.EncodeChain(chain)
	base := "ca"
	if caRef == "" {
		base = t.name
	}
	files := map[string][]byte{base + ".crt": pki.EncodeCertificatePEM(t.cert)}
	if len(chain) > 0 {
		files[base+".chain.pem"] = chainPEM
		files[base+".fullchain.pem"] = append(pki.EncodeCertificatePEM(t.cert), chainPEM...)
	}
	if t.key != nil {
		key, err := pki.ParsePrivateKey(t.key)
		if err != nil {
			return nil, err
		}
		enc, err := pki.EncodePrivateKeyPEM(key)
		if err != nil {
			return nil, err
		}
		files[base+".key"] = enc
	}
	if caRef != "" {
		if crl, err := currentCRL(st, caRef); err != nil {
			return nil, err
		} else if crl != nil {
			files["ca.crl"] = crl
		}
	}
	if encryptedKey {
		if t.key == nil {
			return nil, fmt.Errorf("工具不持有 %s 的私钥，没有可导出的加密私钥", t.ref)
		}
		enc, pass, ok, err := st.KeyFiles(t.ref)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%s 的目录中没有加密私钥文件，无法导出", t.ref)
		}
		files[base+".key.enc"], files[base+".pass"] = enc, pass
	}
	return files, nil
}

// currentCRL 返回 CA 当前版本签发的 CRL 的 PEM；没有时返回 nil。
func currentCRL(st store.Store, caRef string) ([]byte, error) {
	rec, err := st.CA(caRef)
	if err != nil {
		return nil, err
	}
	for _, c := range rec.CRLs {
		if c.IssuerSerial == nil {
			return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: c.DER}), nil
		}
	}
	return nil, nil
}

func keystoreFiles(st store.Store, caRef, certRef, format string, cmd *cobra.Command) (map[string][]byte, error) {
	password, err := newEnv(cmd).exportPassword(cmd, format)
	if err != nil {
		return nil, err
	}
	t, err := loadExportTarget(st, caRef, certRef)
	if err != nil {
		return nil, err
	}
	key, err := t.requireKey()
	if err != nil {
		return nil, err
	}
	chain, err := t.chain(st)
	if err != nil {
		return nil, err
	}
	var data []byte
	if format == "jks" {
		data, err = export.JKS(t.name, key, append([][]byte{t.cert.Raw}, certDERs(chain)...), password, time.Now())
	} else {
		data, err = export.P12(key, append([][]byte{t.cert.Raw}, certDERs(chain)...), password, boolFlag(cmd, "legacy"))
	}
	if err != nil {
		return nil, err
	}
	return map[string][]byte{t.name + "." + format: data}, nil
}

func trustEntry(name string, der []byte) export.TrustEntry {
	cert, _ := x509.ParseCertificate(der)
	return export.TrustEntry{Alias: fmt.Sprintf("%s-%s", name, pki.FormatSerial(cert.SerialNumber)[:8]), Cert: cert}
}

// truststoreFiles 导出 ca-bundle.pem 中的全部 CA 证书。
func truststoreFiles(st store.Store, format string, cmd *cobra.Command) (map[string][]byte, error) {
	password, err := newEnv(cmd).exportPassword(cmd, format)
	if err != nil {
		return nil, err
	}
	cas, err := st.CAs()
	if err != nil {
		return nil, err
	}
	var entries []export.TrustEntry
	for _, ca := range cas {
		for _, v := range ca.Versions {
			entries = append(entries, trustEntry(ca.Name, v.DER))
		}
		entries = append(entries, trustEntry(ca.Name, ca.Current.DER))
	}
	var data []byte
	if format == "jks" {
		data, err = export.JKSTrustStore(entries, password, time.Now())
	} else {
		data, err = export.P12TrustStore(entries, password, boolFlag(cmd, "legacy"))
	}
	if err != nil {
		return nil, err
	}
	return map[string][]byte{"truststore." + format: data}, nil
}
