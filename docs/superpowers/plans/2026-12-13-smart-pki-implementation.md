# smart-pki 实现计划

依据：`docs/superpowers/specs/2026-12-13-smart-pki-design.md`（已确认）。每个任务结束时运行该任务的验证命令，通过后用中文提交信息提交一次。

## 约定

- 源文件和测试文件不添加许可证声明；许可证只在 `LICENSE` 文件中给出。
- 代码保持清晰、简洁：函数职责单一，避免重复逻辑，不保留无用代码。
- 帮助、报错、提示用中文；命令名、参数名、JSON 字段名和取值用英文。
- 退出码：0 成功，1 验证失败或 `check` 发现临期，2 参数错误，3 其他错误。
- 证书逻辑（`internal/pki`）、导出（`internal/export`）、TLS 测试（`internal/tlstest`）都是纯函数，只接收字节；只有 `internal/store/dirstore` 接触目录布局和口令派生。

## 任务 1：工程骨架

文件：`go.mod`、`LICENSE`、`Makefile`、`.gitignore`（补充）、`cmd/smart-pki/main.go`、`internal/cli/root.go`。

- `go.mod`：模块 `github.com/imsilence/smart-pki-go`，`go 1.27.4`；依赖 cobra、golang.org/x/term、go-pkcs12、keystore-go/v4。
- `LICENSE`：Apache License 2.0 全文。
- `Makefile`：`fmt-check`、`lint`（`go vet`）、`test`、`build`、`cross`（linux/darwin/windows × amd64/arm64，输出到 `dist/`）。
- `main.go` 调用 `cli.Execute()`；根命令只有 `--root` 和 `version` 子命令。

验证：`make build` 成功；`./bin/smart-pki version` 输出版本；`make cross` 产出 6 个文件。

## 任务 2：口令获取 `internal/passphrase`

- `FromFlags(file, env, allowTerminal)`：顺序为 `--passphrase-file` > `SMART_PKI_PASSPHRASE` > 终端输入；终端不可用时报错。
- `PromptTwice()`：终端输入两遍，不一致时重试。
- `ExportPass(file)`：`--export-pass-file` > `SMART_PKI_EXPORT_PASS` > 终端输入。
- 用 `golang.org/x/term` 关闭回显。

验证：单元测试覆盖文件、环境变量、都没有时的报错。

## 任务 3：证书逻辑 `internal/pki`

- `keys.go`：按 `--key` 取值生成密钥；PKCS#8 编解码；私钥与公钥匹配检查；支持解析 PKCS#1、SEC1、PKCS#8（明文）私钥 PEM。
- `names.go`：名称校验（小写字母、数字、连字符，字母数字开头结尾，`root` 保留）；引用与目录位置的换算（`.`、`a/b`、`a/b/c`）。
- `subject.go`：主题字段与 SAN 的解析（`dns:`、`ip:`、`email:`、`uri:`）。
- `csr.go`：构造 CSR、解析并校验 CSR 签名。
- `cert.go`：构造根 CA、中间 CA、终端证书、以模板证书重新签发；有效期规则（默认年数、`--days`、`--backdate`、不超过签发者到期时间）；有效期不晚于当前时间时报错；序列号、SKI/AKI、KeyUsage、EKU、CDP。
- `chain.go`：根据签发链上各 CA 的版本计算 `chain`（用实际签发版本），附上交叉签名证书；计算 `ca-bundle`。
- `renew.go`：由现有证书生成续签参数（主题、SAN、KeyUsage、EKU）。
- `cross.go`：根 CA 换钥时生成交叉签名证书。
- `crl.go`：生成 CRL；校验 CRL 签名和有效期。
- `verify.go`：构建证书池并验证；检查角色、有效期、主机名、IP、EKU、密钥算法强度、吊销。
- `show.go`：证书、CSR 的结构化描述（供 `show` / `list` 使用）。

验证：`go test ./internal/pki/...`，覆盖设计文档第 9 节 `internal/pki` 的各项（链验证、续签、换钥、截断、`--backdate`、密钥类型组合、失败场景、CRL、交叉签名）。

## 任务 4：存储层 `internal/store` 和 `internal/store/dirstore`

- `store.go`：`CARecord`、`CertRecord`、`PendingRecord`、`CertInfo`、`RevokedInfo`、`CRLInfo`、`RootConfig` 和 `Store` 接口（按设计文档 6.3，签名可微调）。
- `dirstore/`：
  - `paths.go`：目录布局；扫描根目录并发现重名；忽略 `*.deleted`。
  - `keys.go`：PBES2 加密（PBKDF2-HMAC-SHA256 + AES-256-CBC）和解密（SHA1/SHA256/SHA512 PRF，AES-128/192/256）；口令文件读写；派生密钥按盐缓存。
  - `write.go`：临时文件 + 刷盘 + 改名；`.smart-pki.lock` 独占创建，陈旧锁提示。
  - 读取方法：`CA`、`CAs`、`Cert`、`Certs`、`Pending`、`PendingAll`、`CABundle`、`Config`。
  - 修改方法：`InitRoot`、`CreateIntermediate`、`CreatePending`、`IssueCert`、`RenewCA`、`WriteRootCross`、`RenewCert`、`RevokeCert`、`WriteCRL`、`MarkDeleted`。

验证：`go test ./internal/store/...`，覆盖设计文档第 9 节 `dirstore` 的各项，包括用 openssl 交叉验证 `key.enc`。

## 任务 5：导出 `internal/export`

- `pem.go`：复制证书目录文件。
- `p12.go`：现代算法和 `--legacy` 两种方式；信任库导出。
- `jks.go`：`PrivateKeyEntry` 和 `trustedCertEntry`。

验证：`go test ./internal/export/...`，读回校验；有 openssl 时用 `openssl pkcs12` 检查。

## 任务 6：TLS 测试 `internal/tlstest`

- `server.go`：用证书启动 HTTPS 服务，打印握手信息，支持 `--client-ca`、`--duration`。
- `client.go`：连接并验证，输出证书链和失败原因，支持 `--insecure`。

验证：`go test ./internal/tlstest/...`，覆盖设计文档第 9 节 `tlstest` 的各项。

## 任务 7：命令行 `internal/cli`

分四批提交：

1. `init`、`ca import`、`ca create`、`ca list`、`ca show`、`ca renew`、`list`、`cert show`、`cert list`。
2. `cert gen`、`cert issue`（三种模式）、`cert import`、`cert renew`、`cert verify`、`cert check`。
3. `cert revoke`、`cert delete`、`ca delete`、`crl gen`、`export`。
4. `server`、`client`。

每批用 cobra 的 `SetArgs` 做端到端测试，覆盖设计文档第 9 节 `internal/cli` 对应的各项。

验证：`go test ./internal/cli/...`。

## 任务 8：README 与收尾

- `README.md`：简介、安装、快速上手、命令说明、导入已有 CA、`--protect`、根 CA 换钥、常见问题。
- 运行 `make fmt-check lint test`，全部通过。

验证：按 README 的快速上手步骤实际执行一遍。
