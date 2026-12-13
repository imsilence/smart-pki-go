package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

// 退出码
const (
	exitOK       = 0
	exitVerified = 1
	exitUsage    = 2
	exitError    = 3
)

// usageError 表示命令行参数错误，退出码为 2。
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }

func usagef(format string, args ...any) error {
	return &usageError{err: fmt.Errorf(format, args...)}
}

// EnvRoot 是 --root 省略时使用的环境变量。
const EnvRoot = "SMART_PKI_ROOT"

// defaultRoot 返回 --root 的默认值：环境变量，否则是当前目录下的 pki。
func defaultRoot() string {
	if v := os.Getenv(EnvRoot); v != "" {
		return v
	}
	return filepath.Join(".", "pki")
}

// newRootCmd 创建根命令。version 用于 version 子命令。
func newRootCmd(version string) *cobra.Command {
	root := &cobra.Command{
		Use:   "smart-pki",
		Short: "离线的自签 PKI 工具：生成 CA、签发、续签、吊销和验证证书",
		Long: "smart-pki 是一个离线、单机运行的命令行工具，用于快速搭建一套自签 PKI：\n" +
			"生成根 CA 和中间 CA，签发与续签证书，吊销并生成 CRL，验证证书。\n" +
			"所有文件都保存在 --root 指定的根目录下。",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usagef("未知的命令 %q，执行 smart-pki --help 查看可用命令", args[0])
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return &usageError{err: err}
	})
	root.PersistentFlags().String("root", defaultRoot(), "根目录（也可用环境变量 "+EnvRoot+" 指定）")
	root.PersistentFlags().String("passphrase-file", "", "从文件读取私钥口令（也可用环境变量 SMART_PKI_PASSPHRASE）")

	root.AddCommand(newInitCmd(), newCACmd(), newCRLCmd(), newListCmd(), newCertCmd(), newExportCmd(), newServerCmd(), newClientCmd())
	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "输出版本号",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Fprintln(cmd.OutOrStdout(), version)
			return nil
		},
	})
	return root
}

// Execute 运行命令行，返回进程退出码。
func Execute(version string) int {
	return exitCode(os.Stderr, newRootCmd(version).Execute())
}

// exitCode 把命令返回的错误转换为退出码。
func exitCode(w io.Writer, err error) int {
	if err == nil {
		return exitOK
	}
	var usage *usageError
	if errors.As(err, &usage) {
		fmt.Fprintln(w, "参数错误：", usage.err)
		fmt.Fprintln(w, "执行 smart-pki <命令> --help 查看用法")
		return exitUsage
	}
	var found *foundError
	if errors.As(err, &found) {
		if found.msg != "" {
			fmt.Fprintln(w, found.msg)
		}
		return exitVerified
	}
	fmt.Fprintln(w, "错误：", err)
	return exitError
}

// foundError 表示 check 发现了临期项：命令正常结束，但退出码为 1。
type foundError struct{ msg string }

func (e *foundError) Error() string { return e.msg }

// runRoot 执行根命令并返回退出码，供测试使用。
func runRoot(root *cobra.Command, stderr io.Writer) int {
	return exitCode(stderr, root.Execute())
}
