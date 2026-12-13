package tlstest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/imsilence/smart-pki-go/internal/pki"
)

// ServerOptions 是启动测试用 HTTPS 服务的参数。
type ServerOptions struct {
	Addr       string        // 监听地址；端口为 0 时由系统分配，默认 127.0.0.1:8443
	CertPEM    []byte        // 服务器证书；含多张时第一张是服务器证书，其余是中间证书
	ChainPEM   []byte        // 中间证书链（不含根 CA）；不为空时以它为准
	KeyPEM     []byte        // 服务器私钥，明文或受保护的 PEM
	Passphrase []byte        // 私钥的口令
	ClientCAs  [][]byte      // 要求客户端证书并由这些 CA 校验；为空时不要求客户端证书
	Duration   time.Duration // 运行时长；0 表示运行到 ctx 结束
	Now        time.Time     // 本地检查使用的时间；零值表示当前时间
	Log        func(string)  // 日志输出；nil 表示不输出
}

// Server 是测试用 HTTPS 服务。
type Server struct {
	URL      string // 服务地址，例如 https://127.0.0.1:8443
	listener net.Listener
	server   *http.Server
	cert     *x509.Certificate
	chain    []*x509.Certificate
	now      time.Time
	log      func(string)
}

// NewServer 启动 HTTPS 服务并立即返回，之后由 Serve 处理请求。
func NewServer(o ServerOptions) (*Server, error) {
	cert, chain, err := splitChain(o.CertPEM, o.ChainPEM)
	if err != nil {
		return nil, err
	}
	pair, err := loadKeyPair(pki.EncodeChain(append([]*x509.Certificate{cert}, chain...)), o.KeyPEM, o.Passphrase)
	if err != nil {
		return nil, fmt.Errorf("服务器证书和私钥：%w", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	if len(o.ClientCAs) > 0 {
		if cfg.ClientCAs, err = loadCertificatePool(o.ClientCAs...); err != nil {
			return nil, fmt.Errorf("客户端 CA：%w", err)
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if o.Addr == "" {
		o.Addr = "127.0.0.1:8443"
	}
	listener, err := tls.Listen("tcp", o.Addr, cfg)
	if err != nil {
		return nil, err
	}
	s := &Server{
		URL:      "https://" + listener.Addr().String(),
		listener: listener,
		cert:     cert,
		chain:    chain,
		now:      o.Now,
		log:      o.Log,
	}
	if s.log == nil {
		s.log = func(string) {}
	}
	// 握手失败由 handshakeListener 记录，不使用 http.Server 自带的日志。
	s.server = &http.Server{
		Handler:           http.HandlerFunc(s.handler),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	return s, nil
}

// LocalCheck 按访问地址中的主机名检查服务器证书：证书链是否完整、是否在有效期内、
// 主机名是否在 SAN 中、用途是否为服务器证书。失败时返回 *pki.ValidationError。
func (s *Server) LocalCheck() error {
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for i, cert := range s.chain {
		if i == len(s.chain)-1 {
			roots.AddCert(cert)
		} else {
			intermediates.AddCert(cert)
		}
	}
	if len(s.chain) == 0 {
		roots.AddCert(s.cert)
	}
	host, _, _ := net.SplitHostPort(s.listener.Addr().String())
	_, err := pki.Verify(s.cert, pki.VerifyOptions{Roots: roots, Intermediates: intermediates, Host: host, Purpose: "server", Time: s.now})
	return err
}

// Serve 处理请求，直到 ctx 结束；每次握手都会通过日志输出一行结果。
func (s *Server) Serve(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		s.server.Close()
		close(done)
	}()
	err := s.server.Serve(handshakeListener{s.listener, s.log})
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// handshakeListener 在 TLS 握手完成后记录结果。
type handshakeListener struct {
	net.Listener
	log func(string)
}

func (l handshakeListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tlsConn := conn.(*tls.Conn)
	remote := conn.RemoteAddr().String()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			l.log(fmt.Sprintf("连接 %s 握手失败：%v", remote, err))
			return
		}
		line := fmt.Sprintf("连接 %s 握手成功：%s", remote, peerLine(tlsConn.ConnectionState()))
		if name := peerName(tlsConn.ConnectionState()); name != "" {
			line += "，客户端证书 " + name
		}
		l.log(line)
	}()
	return conn, nil
}

func (s *Server) handler(w http.ResponseWriter, r *http.Request) {
	state := r.TLS
	s.log(fmt.Sprintf("收到请求 %s %s，来自 %s", r.Method, r.URL.Path, r.RemoteAddr))
	lines := []string{
		"TLS 连接成功",
		"协议版本：" + tls.VersionName(state.Version),
		"加密套件：" + tls.CipherSuiteName(state.CipherSuite),
		"服务器证书：" + s.cert.Subject.CommonName,
		"序列号：" + pki.FormatSerial(s.cert.SerialNumber),
		"到期时间：" + s.cert.NotAfter.UTC().Format(time.RFC3339),
		"SHA-256 指纹：" + fingerprint(s.cert),
		"客户端证书：无",
	}
	if name := peerName(*state); name != "" {
		lines[len(lines)-1] = "客户端证书：" + name
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, strings.Join(lines, "\n"))
}

// Certificate 返回服务器证书。
func (s *Server) Certificate() *x509.Certificate { return s.cert }
