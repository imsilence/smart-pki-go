package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// runAll 与 run 相同，另外返回标准错误输出。
func runAll(t *testing.T, root string, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
		if v == "" {
			os.Unsetenv(k)
		}
	}
	var out, errOut bytes.Buffer
	cmd := newRootCmd("test")
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	code := runRoot(cmd, &errOut)
	if code != 0 {
		t.Logf("exit %d: %s", code, errOut.String())
	}
	return code, out.String(), errOut.String()
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// startServer 在后台启动测试服务并返回它的地址。
func startServer(t *testing.T, args ...string) (url string, log *lockedBuffer) {
	t.Helper()
	log = &lockedBuffer{}
	cmd := newRootCmd("test")
	cmd.SetOut(log)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(append([]string{"server", "--addr", "127.0.0.1:0", "--duration", "5s"}, args...))
	done := make(chan int, 1)
	go func() { done <- runRoot(cmd, io.Discard) }()
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("测试服务没有按时结束")
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if i := strings.Index(log.String(), "https://"); i >= 0 {
			url = log.String()[i:]
			if j := strings.IndexAny(url, " \n"); j >= 0 {
				url = url[:j]
			}
			return url, log
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("测试服务没有启动：%s", log.String())
	return "", log
}

func issueServerCert(t *testing.T, root, name, cn string) {
	t.Helper()
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--issuer", "dev-issuer", "--name", name,
		"--cn", cn, "--san", "ip:"+cn, "--eku", "server")
}

func TestServerAndClientWithRoot(t *testing.T) {
	root := setup(t)
	issueServerCert(t, root, "web", "127.0.0.1")
	url, log := startServer(t, "--root", root, "--cert", "web")
	if !strings.Contains(log.String(), "本地检查：通过") || !strings.Contains(log.String(), "服务地址："+url) {
		t.Errorf("启动时应打印地址和本地检查结果：%s", log.String())
	}

	code, out := run(t, root, nil, "client", "--url", url, "--root", root)
	if code != 0 || !strings.Contains(out, "验证通过") {
		t.Errorf("用根目录验证应通过，exit %d：%s", code, out)
	}
	for _, want := range []string{"TLS 1.3", "服务端返回的证书链：", "Dev Issuer CA", "服务器证书 SAN：ip:127.0.0.1", "本根目录签发", "剩余有效期"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出应包含 %q：%s", want, out)
		}
	}
	if strings.Count(out, "本根目录签发") != 2 {
		t.Errorf("证书链上的两张证书都应标为本根目录签发：%s", out)
	}
	_, out = run(t, root, nil, "client", "--url", url, "--root", root, "--json")
	if !strings.Contains(out, `"verified": true`) || !strings.Contains(out, `"status": "200 OK"`) {
		t.Errorf("--json 应输出验证结果：%s", out)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(log.String(), "握手成功") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(log.String(), "握手成功：TLS 1.3") {
		t.Errorf("每次握手应打印一行：%s", log.String())
	}

	// 连接失败（服务端拒绝、无法连接）退出码为 3。
	if code, _, errOut := runAll(t, root, nil, "client", "--url", "https://127.0.0.1:1", "--system"); code != 3 || !strings.Contains(errOut, "连接失败") {
		t.Errorf("无法连接应退出码 3，exit %d：%s", code, errOut)
	}
}

func TestServerAndClientFailures(t *testing.T) {
	root := setup(t)
	issueServerCert(t, root, "web", "127.0.0.2")
	url, log := startServer(t, "--root", root, "--cert", "web")
	if !strings.Contains(log.String(), "与证书的 SAN 不匹配") {
		t.Errorf("证书名称不匹配时应提示但不阻止启动：%s", log.String())
	}

	// 名称不匹配：验证失败退出码 1；--insecure 只报告，退出码 0。
	code, out := run(t, root, nil, "client", "--url", url, "--root", root)
	if code != 1 || !strings.Contains(out, "验证失败：名称 \"127.0.0.1\" 与证书的 SAN 不匹配") {
		t.Errorf("名称不匹配应验证失败，exit %d：%q", code, out)
	}
	if code, out := run(t, root, nil, "client", "--url", url, "--root", root, "--insecure"); code != 0 || !strings.Contains(out, "未验证") || !strings.Contains(out, "会失败：名称") {
		t.Errorf("--insecure 应输出未验证和失败原因，exit %d：%s", code, out)
	}

	// 信任来源必须且只能指定一个。
	for _, args := range [][]string{
		{"--url", url},
		{"--url", url, "--root", root, "--system"},
		{"--url", url, "--ca", filepath.Join(root, "ca.crt"), "--system"},
	} {
		if code, out, errOut := runAll(t, root, nil, append([]string{"client"}, args...)...); code != 2 || !strings.Contains(errOut, "信任来源必须且只能指定一个") {
			t.Errorf("%v 应按参数错误处理，exit %d：%s%s", args, code, out, errOut)
		}
	}
	// --system 和 --ca 不信任这个私有 CA。
	for _, args := range [][]string{{"--system"}, {"--ca", filepath.Join(root, "ca.crt"), "--ca", filepath.Join(root, "issuers", "dev-issuer", "ca.crt")}} {
		if code, _ := run(t, root, nil, append([]string{"client", "--url", url}, args...)...); code != 1 {
			t.Errorf("%v 不应信任私有 CA 签发的证书，exit %d", args, code)
		}
	}

	// 参数错误（退出码 2）。
	for _, args := range [][]string{
		{"client", "--root", root},
		{"client", "--url", url, "--root", root, "--cert", filepath.Join(root, "ca.crt")},
		{"client", "--url", "http://example.com", "--system"},
		{"server", "--root", root},
		{"server", "--root", root, "--cert", filepath.Join(root, "ca.crt")},
		{"server", "--root", root, "--cert", "no-such-cert"},
	} {
		if code, out, errOut := runAll(t, root, nil, args...); code != 2 {
			t.Errorf("%v 应按参数错误处理，exit %d：%s%s", args, code, out, errOut)
		}
	}
}

func TestServerAndClientFiles(t *testing.T) {
	root := setup(t)
	issueServerCert(t, root, "web", "127.0.0.1")
	mustRun(t, root, nil, "cert", "issue", "--root", root, "--issuer", "dev-issuer", "--name", "app", "--eku", "client")
	dir := t.TempDir()
	mustRun(t, root, nil, "export", "--root", root, "--cert", "web", "--out", dir)
	mustRun(t, root, nil, "export", "--root", root, "--cert", "app", "--out", filepath.Join(dir, "app"), "--encrypted-key", "--export-pass", "export-pass")
	crt, key := filepath.Join(dir, "web.fullchain.pem"), filepath.Join(dir, "web.key")
	appCrt := filepath.Join(dir, "app", "app.crt")
	appKey := filepath.Join(dir, "app", "app.key.enc")

	// --cert 和 --key 为文件；--ca 指定信任的 CA。
	url, _ := startServer(t, "--cert", crt, "--key", key)
	if code, out := run(t, root, nil, "client", "--url", url, "--ca", filepath.Join(root, "ca.crt")); code != 0 || !strings.Contains(out, "验证通过") {
		t.Errorf("用文件中的证书和 --ca 验证应通过，exit %d：%s", code, out)
	}

	// 双向认证：--client-ca 要求客户端证书；客户端私钥是加密文件，口令由 --passphrase-file 提供。
	url, log := startServer(t, "--cert", crt, "--key", key, "--client-ca", filepath.Join(dir, "web.chain.pem"))
	if code, _ := run(t, root, nil, "client", "--url", url, "--ca", filepath.Join(root, "ca.crt")); code != 3 {
		t.Errorf("服务端要求客户端证书而未提供时应连接失败，exit %d", code)
	}
	pass := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(pass, []byte("export-pass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out := run(t, root, nil, "client", "--url", url, "--ca", filepath.Join(root, "ca.crt"),
		"--cert", appCrt, "--key", appKey, "--passphrase-file", pass); code != 0 || !strings.Contains(out, "验证通过") {
		t.Errorf("提供客户端证书和口令后应验证通过，exit %d：%s", code, out)
	}
	loneKey := filepath.Join(t.TempDir(), "app.key.enc")
	if data, err := os.ReadFile(appKey); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(loneKey, data, 0600); err != nil {
		t.Fatal(err)
	}
	if code, _ := run(t, root, nil, "client", "--url", url, "--ca", filepath.Join(root, "ca.crt"), "--cert", appCrt, "--key", loneKey); code != 3 {
		t.Errorf("没有口令时不应通过验证，exit %d", code)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(log.String(), "客户端证书 app") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(log.String(), "客户端证书 app") {
		t.Errorf("握手日志应显示客户端证书：%s", log.String())
	}

	// --root + --cert 引用：私钥和证书链自动读取；双向认证的 CA 也可以写引用。
	url, _ = startServer(t, "--root", root, "--cert", "web", "--client-ca", "dev-issuer")
	if code, out := run(t, root, nil, "client", "--url", url, "--root", root, "--cert", "app"); code != 0 || !strings.Contains(out, "验证通过") {
		t.Errorf("客户端证书用引用时应验证通过，exit %d：%s", code, out)
	}
}

func TestServerAndClientRevoked(t *testing.T) {
	root := setup(t)
	issueServerCert(t, root, "web", "127.0.0.1")
	dir := t.TempDir()
	mustRun(t, root, nil, "export", "--root", root, "--cert", "web", "--out", dir)
	url, _ := startServer(t, "--cert", filepath.Join(dir, "web.crt"), "--key", filepath.Join(dir, "web.key"))

	mustRun(t, root, nil, "cert", "revoke", "--root", root, "--cert", "web")
	if code, out := run(t, root, nil, "client", "--url", url, "--root", root); code != 1 || !strings.Contains(out, "已吊销") {
		t.Errorf("--root 应检查吊销，exit %d：%s", code, out)
	}
	if code, _ := run(t, root, nil, "client", "--url", url, "--ca", filepath.Join(root, "ca.crt"), "--ca", filepath.Join(dir, "web.chain.pem")); code != 0 {
		t.Errorf("--ca 不检查吊销，已吊销的证书应仍能通过，exit %d", code)
	}
}
