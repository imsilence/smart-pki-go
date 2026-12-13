// Package passphrase 按统一的顺序获取私钥口令和导出口令。
package passphrase

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// 环境变量名
const (
	EnvPrivateKey = "SMART_PKI_PASSPHRASE"
	EnvExport     = "SMART_PKI_EXPORT_PASS"
)

// Resolve 返回口令，顺序为：文件 > 环境变量 > 终端输入。
// 既没有提供口令、也不是在终端下运行时返回错误。
func Resolve(file, env string) ([]byte, error) {
	if file != "" {
		return read(file)
	}
	if v := os.Getenv(env); v != "" {
		return []byte(v), nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, fmt.Errorf("需要提供口令：用 --passphrase-file 指定口令文件，或设置环境变量 %s", env)
	}
	fmt.Fprintf(os.Stderr, "请输入口令：\n")
	return Prompt(os.Stdin)
}

// Prompt 从终端读取一行口令，输入时不回显。
func Prompt(in *os.File) ([]byte, error) {
	line, err := term.ReadPassword(int(in.Fd()))
	if err != nil {
		return nil, fmt.Errorf("读取口令失败：%w", err)
	}
	if len(line) == 0 {
		return nil, errors.New("口令不能为空")
	}
	return line, nil
}

// PromptTwice 读取两遍口令并要求一致，不一致时重新输入。
func PromptTwice(in *os.File, out io.Writer) ([]byte, error) {
	for {
		fmt.Fprint(out, "请输入口令：")
		first, err := Prompt(in)
		if err != nil {
			return nil, err
		}
		fmt.Fprint(out, "请再输入一次：")
		second, err := Prompt(in)
		if err != nil {
			return nil, err
		}
		if string(first) == string(second) {
			return first, nil
		}
		fmt.Fprintln(out, "两次输入的口令不一致，请重新输入。")
	}
}

func read(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取口令文件失败：%w", err)
	}
	pass := strings.TrimRight(string(data), "\r\n")
	if pass == "" {
		return nil, fmt.Errorf("口令文件 %s 的内容为空", path)
	}
	return []byte(pass), nil
}
