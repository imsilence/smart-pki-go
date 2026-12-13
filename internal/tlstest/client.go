package tlstest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/imsilence/smart-pki-go/internal/pki"
)

// ClientOptions 是连接 HTTPS 服务的参数。
type ClientOptions struct {
	URL           string                 // https://主机名[:端口]/路径；证书按其中的主机名验证
	Addr          string                 // 实际连接的地址；为空时使用 URL 中的地址
	Roots         *x509.CertPool         // 信任锚；为空时使用系统信任的根证书
	Intermediates []*x509.Certificate    // 额外的中间 CA 证书；服务器发来的证书链会自动加入
	CRLs          []*x509.RevocationList // 吊销列表
	CertPEM       []byte                 // 客户端证书，可以附带中间证书；为空时不发送客户端证书
	KeyPEM        []byte                 // 客户端私钥，明文或受保护的 PEM
	Passphrase    []byte                 // 私钥的口令
	Insecure      bool                   // 只报告验证结果，不因验证失败而中断连接
	Timeout       time.Duration          // 超时时间，默认 10 秒
	Now           time.Time              // 验证使用的时间；零值表示当前时间
}

// Result 是一次连接的结果。
type Result struct {
	Verified bool                `json:"verified"` // 是否通过了证书验证
	Reason   string              `json:"reason"`   // 没有通过验证的原因；Verified 为 true 时为空
	Chain    []*x509.Certificate `json:"-"`        // 服务器返回的证书链，第一张是服务器证书
	Version  string              `json:"version"`  // 协议版本
	Cipher   string              `json:"cipher"`   // 加密套件
	Status   string              `json:"status"`   // HTTP 状态，例如 200 OK
	Body     string              `json:"body"`     // 响应正文
}

// Connect 连接 HTTPS 服务并验证服务器证书。
// 验证失败时返回 Result（Reason 为原因）和 nil 错误；连接本身失败时返回错误。
func Connect(ctx context.Context, o ClientOptions) (Result, error) {
	var res Result
	var verifyErr error
	u, err := url.Parse(o.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return res, errors.New("地址必须是以 https:// 开头的完整 URL")
	}
	addr := o.Addr
	if addr == "" {
		addr = u.Host
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	roots := o.Roots
	if roots == nil {
		if roots, err = x509.SystemCertPool(); err != nil {
			return res, err
		}
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         u.Hostname(),
		InsecureSkipVerify: true, // 证书由下面的 VerifyConnection 验证
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				res.Reason = "服务器没有发送证书"
			} else {
				res.Chain, res.Version, res.Cipher = state.PeerCertificates, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite)
				intermediates := x509.NewCertPool()
				for _, cert := range o.Intermediates {
					intermediates.AddCert(cert)
				}
				for _, cert := range state.PeerCertificates[1:] {
					intermediates.AddCert(cert)
				}
				_, err := pki.Verify(state.PeerCertificates[0], pki.VerifyOptions{
					Roots: roots, Intermediates: intermediates, Host: u.Hostname(), Purpose: "server", CRLs: o.CRLs, Time: o.Now,
				})
				if err != nil {
					verifyErr, res.Reason = err, err.Error()
				}
			}
			if res.Reason != "" && !o.Insecure {
				return errors.New(res.Reason)
			}
			return nil
		},
	}
	if len(o.CertPEM) > 0 || len(o.KeyPEM) > 0 {
		pair, err := loadKeyPair(o.CertPEM, o.KeyPEM, o.Passphrase)
		if err != nil {
			return res, fmt.Errorf("客户端证书和私钥：%w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: o.Timeout}
	client := &http.Client{
		Transport: &http.Transport{
			// 始终连接 addr，证书仍按 URL 中的主机名验证。
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			TLSClientConfig:       cfg,
			ResponseHeaderTimeout: o.Timeout,
		},
		Timeout: o.Timeout,
	}
	resp, err := client.Get(o.URL)
	if err != nil {
		if verifyErr != nil {
			res.Reason = verifyErr.Error()
			return res, nil
		}
		return res, fmt.Errorf("连接失败：%w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	res.Status, res.Body = resp.Status, strings.TrimSpace(string(body))
	res.Verified = res.Reason == ""
	return res, nil
}
