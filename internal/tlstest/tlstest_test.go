package tlstest

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imsilence/smart-pki-go/internal/pki"
	"github.com/imsilence/smart-pki-go/internal/store/dirstore"
)

var now = time.Now()

// logBuffer 收集服务日志；日志来自多个连接协程，读写都要加锁。
type logBuffer struct {
	mu    sync.Mutex
	lines string
}

func (b *logBuffer) add(line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines += line + "\n"
}

func (b *logBuffer) text() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lines
}

// hierarchy 是测试用的根 CA、中间 CA 和各自的私钥。
type hierarchy struct {
	root, inter *x509.Certificate
	rootKey     pki.Issuer
	interKey    pki.Issuer
}

// issue 签发一张终端证书，返回证书、私钥和中间证书组成的 PEM 文件。
func (h *hierarchy) issue(t *testing.T, o pki.Options) (certPEM, keyPEM []byte, cert *x509.Certificate) {
	t.Helper()
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	cert, _, _, err = pki.Sign(o, h.interKey, key.Public(), now)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, _ = pki.EncodePrivateKeyPEM(key)
	return append(pki.EncodeCertificatePEM(cert), pki.EncodeCertificatePEM(h.inter)...), keyPEM, cert
}

func newHierarchy(t *testing.T) *hierarchy {
	t.Helper()
	h := &hierarchy{}
	var err error
	h.root, _, h.rootKey.Key, err = pki.CreateRoot(pki.Options{Subject: pki.Subject{CN: "TLS Test Root"}}, "ecdsa-p256", now)
	if err != nil {
		t.Fatal(err)
	}
	h.rootKey.Cert = h.root
	interKey, _ := pki.GenerateKey("ecdsa-p256")
	h.inter, _, _, err = pki.Sign(pki.Options{Subject: pki.Subject{CN: "TLS Test Intermediate"}, IsCA: true}, h.rootKey, interKey.Public(), now)
	if err != nil {
		t.Fatal(err)
	}
	h.interKey = pki.Issuer{Cert: h.inter, Key: interKey}
	return h
}

func (h *hierarchy) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(h.root)
	return pool
}

func serverOptions() pki.Options {
	return pki.Options{Subject: pki.Subject{CN: "server1"}, SANs: []string{"dns:localhost", "ip:127.0.0.1"}, Days: 1}
}

// start 启动测试服务，测试结束时停止。
func start(t *testing.T, o ServerOptions) *Server {
	t.Helper()
	o.Addr = "127.0.0.1:0"
	s, err := NewServer(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx)
	return s
}

func connect(t *testing.T, s *Server, o ClientOptions) Result {
	t.Helper()
	res, err := Connect(context.Background(), o)
	if err != nil {
		t.Fatalf("连接失败：%v", err)
	}
	return res
}

func TestConnectVerified(t *testing.T) {
	h := newHierarchy(t)
	certPEM, keyPEM, cert := h.issue(t, serverOptions())
	s := start(t, ServerOptions{CertPEM: certPEM, KeyPEM: keyPEM})
	if err := s.LocalCheck(); err != nil {
		t.Errorf("本地检查应通过，实际 %v", err)
	}
	res := connect(t, s, ClientOptions{URL: s.URL, Roots: h.roots()})
	if !res.Verified || res.Reason != "" || res.Status != "200 OK" {
		t.Errorf("应验证通过，实际 %+v", res)
	}
	if len(res.Chain) != 2 || res.Chain[0].SerialNumber.Cmp(cert.SerialNumber) != 0 || res.Chain[1].SerialNumber.Cmp(h.inter.SerialNumber) != 0 {
		t.Errorf("证书链应为服务器证书和中间证书，实际 %d 张", len(res.Chain))
	}
	if res.Version == "" || res.Cipher == "" || !strings.Contains(res.Body, "server1") {
		t.Errorf("应返回协议版本、加密套件和响应正文，实际 %+v", res)
	}
}

func TestConnectFailures(t *testing.T) {
	h := newHierarchy(t)
	certPEM, keyPEM, cert := h.issue(t, serverOptions())
	s := start(t, ServerOptions{CertPEM: certPEM, KeyPEM: keyPEM})
	_, port, _ := strings.Cut(strings.TrimPrefix(s.URL, "https://"), ":")

	tests := []struct {
		name string
		opts func() ClientOptions
	}{
		{"名称不匹配", func() ClientOptions {
			return ClientOptions{URL: "https://other.example:" + port, Addr: s.URL[len("https://"):], Roots: h.roots()}
		}},
		{"证书过期", func() ClientOptions {
			return ClientOptions{URL: s.URL, Roots: h.roots(), Now: now.Add(48 * time.Hour)}
		}},
		{"未知 CA", func() ClientOptions {
			return ClientOptions{URL: s.URL, Roots: x509.NewCertPool()}
		}},
		{"用途不符", func() ClientOptions {
			o := serverOptions()
			o.EKUs = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			certPEM, keyPEM, _ := h.issue(t, o)
			other := start(t, ServerOptions{CertPEM: certPEM, KeyPEM: keyPEM})
			return ClientOptions{URL: other.URL, Roots: h.roots()}
		}},
		{"证书被吊销", func() ClientOptions {
			crlDER, err := pki.CreateCRL(h.interKey, []pki.RevokedEntry{{Serial: cert.SerialNumber, Time: now}}, 0, 30, now)
			if err != nil {
				t.Fatal(err)
			}
			crls, err := x509.ParseRevocationList(crlDER)
			if err != nil {
				t.Fatal(err)
			}
			return ClientOptions{URL: s.URL, Roots: h.roots(), CRLs: []*x509.RevocationList{crls}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := connect(t, s, tt.opts())
			if res.Verified || res.Reason == "" {
				t.Errorf("应验证失败并给出原因，实际 %+v", res)
			}
		})
	}
}

func TestConnectInsecure(t *testing.T) {
	h := newHierarchy(t)
	certPEM, keyPEM, _ := h.issue(t, serverOptions())
	s := start(t, ServerOptions{CertPEM: certPEM, KeyPEM: keyPEM})
	res := connect(t, s, ClientOptions{URL: s.URL, Roots: h.roots(), Now: now.Add(48 * time.Hour), Insecure: true})
	if res.Verified || res.Reason == "" || res.Status != "200 OK" {
		t.Errorf("--insecure 下应连接成功并说明原因，实际 %+v", res)
	}
}

func TestMutualTLS(t *testing.T) {
	h := newHierarchy(t)
	serverPEM, serverKey, _ := h.issue(t, serverOptions())
	clientPEM, clientKey, clientCert := h.issue(t, pki.Options{Subject: pki.Subject{CN: "client1"}, EKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	logs := &logBuffer{}
	log := func(line string) { logs.add(line) }
	s := start(t, ServerOptions{CertPEM: serverPEM, KeyPEM: serverKey, ClientCAs: [][]byte{pki.EncodeCertificatePEM(h.root), pki.EncodeCertificatePEM(h.inter)}, Log: log})

	if _, err := Connect(context.Background(), ClientOptions{URL: s.URL, Roots: h.roots()}); err == nil {
		t.Error("服务器要求客户端证书时，不带证书的连接应失败")
	}
	o := ClientOptions{URL: s.URL, Roots: h.roots(), CertPEM: clientPEM, KeyPEM: clientKey}
	res := connect(t, s, o)
	if !res.Verified || !strings.Contains(res.Body, "客户端证书：client1") {
		t.Errorf("带客户端证书应验证通过并在响应中显示客户端证书，实际 %+v", res)
	}
	// 握手日志在另一个 goroutine 中输出，等待片刻
	for range 50 {
		if strings.Contains(logs.text(), "客户端证书 client1") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(logs.text(), "握手成功") || !strings.Contains(logs.text(), "客户端证书 client1") || !strings.Contains(logs.text(), "握手失败") {
		t.Errorf("日志应记录握手成功、客户端证书和握手失败，实际：\n%s", logs.text())
	}

	der, _ := pki.MarshalPrivateKey(parseKey(t, clientKey))
	enc, err := dirstore.EncryptKey(der, []byte("key-pass"))
	if err != nil {
		t.Fatal(err)
	}
	o.KeyPEM = encodeEncryptedKey(enc)
	o.Passphrase = []byte("key-pass")
	if res := connect(t, s, o); !res.Verified || !strings.Contains(res.Body, clientCert.Subject.CommonName) {
		t.Errorf("受保护的私钥应能用口令解开并使用，实际 %+v", res)
	}
	o.Passphrase = []byte("wrong")
	if _, err := Connect(context.Background(), o); err == nil {
		t.Error("口令错误时应失败")
	}
}

func parseKey(t *testing.T, keyPEM []byte) (key crypto.Signer) {
	t.Helper()
	key, err := pki.ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestServerChecks(t *testing.T) {
	h := newHierarchy(t)
	certPEM, keyPEM, _ := h.issue(t, serverOptions())
	leafOnly := pki.EncodeCertificatePEM(firstCert(t, certPEM))
	if _, err := NewServer(ServerOptions{Addr: "127.0.0.1:0", CertPEM: leafOnly, KeyPEM: keyPEM}); err != nil {
		t.Errorf("只提供一张证书时应能启动（无法验证到根 CA），实际 %v", err)
	}
	otherKey, _ := pki.GenerateKey("ecdsa-p256")
	otherPEM, _ := pki.EncodePrivateKeyPEM(otherKey)
	if _, err := NewServer(ServerOptions{Addr: "127.0.0.1:0", CertPEM: certPEM, KeyPEM: otherPEM}); err == nil {
		t.Error("私钥和证书不匹配时应报错")
	}
	s, err := NewServer(ServerOptions{Addr: "127.0.0.1:0", CertPEM: leafOnly, KeyPEM: keyPEM, Now: now.Add(48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LocalCheck(); err == nil {
		t.Error("证书过期时本地检查应失败")
	}
}

func firstCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	certs, err := pki.ParseCertificates(certPEM)
	if err != nil || len(certs) == 0 {
		t.Fatal("解析证书失败")
	}
	return certs[0]
}

// encodeEncryptedKey 把加密后的私钥编码为 PEM。
func encodeEncryptedKey(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
}
