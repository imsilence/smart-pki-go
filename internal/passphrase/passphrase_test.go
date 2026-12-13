package passphrase

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(path, EnvPrivateKey)
	if err != nil || string(got) != "secret" {
		t.Fatalf("Resolve() = %q, %v；期望 \"secret\"", got, err)
	}
}

func TestResolveFromEnv(t *testing.T) {
	t.Setenv(EnvPrivateKey, "from-env")
	got, err := Resolve("", EnvPrivateKey)
	if err != nil || string(got) != "from-env" {
		t.Fatalf("Resolve() = %q, %v；期望 \"from-env\"", got, err)
	}
}

func TestResolveFileWinsOverEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pass")
	os.WriteFile(path, []byte("from-file"), 0o600)
	t.Setenv(EnvPrivateKey, "from-env")
	got, err := Resolve(path, EnvPrivateKey)
	if err != nil || string(got) != "from-file" {
		t.Fatalf("Resolve() = %q, %v；期望 \"from-file\"", got, err)
	}
}

func TestResolveErrors(t *testing.T) {
	t.Setenv(EnvPrivateKey, "")
	// 测试进程的标准输入不是终端，没有提供口令时必须报错。
	if _, err := Resolve("", EnvPrivateKey); err == nil {
		t.Fatal("没有提供口令且不是终端时，期望报错")
	}

	empty := filepath.Join(t.TempDir(), "empty")
	os.WriteFile(empty, []byte("\n"), 0o600)
	if _, err := Resolve(empty, EnvPrivateKey); err == nil {
		t.Fatal("口令文件为空时期望报错")
	}

	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := Resolve(missing, EnvPrivateKey); err == nil {
		t.Fatal("口令文件不存在时期望报错")
	}
}
