# smart-pki

`smart-pki` 是一个离线、单机运行的命令行工具，用 Go 编写，用于快速搭建一套自签 PKI：生成根 CA 和中间 CA，签发与续签证书，吊销并生成 CRL，验证证书，以及用证书实际启动 HTTPS 服务或发起连接来确认证书可用。

- 单文件可执行程序，纯 Go，无 CGO，支持 Linux、macOS、Windows。
- 所有文件保存在 `--root` 指定的根目录下，按信任关系组织，没有数据库，目录可以整体拷贝。
- 证书、私钥、证书链都是标准 PEM 文件，可以直接交给 nginx、Node、Java 等程序。
- 私钥可以保存为带口令的加密私钥，口令不丢失的前提下不落明文。

设计说明见 [docs/superpowers/specs/2026-12-13-smart-pki-design.md](docs/superpowers/specs/2026-12-13-smart-pki-design.md)。

## 安装

需要 Go 1.24 或更高版本。

```sh
git clone https://github.com/imsilence/smart-pki-go
cd smart-pki-go
make build          # 生成 ./smart-pki
```

或者直接安装：

```sh
go install github.com/imsilence/smart-pki-go/cmd/smart-pki@latest
```

交叉编译（输出到 `dist/`）：

```sh
make cross          # linux / darwin / windows，amd64 和 arm64
```

其他开发用目标：`make fmt-check`（格式检查）、`make lint`（静态检查）、`make test`（运行测试）。

## 快速上手

下面的例子在当前目录的 `pki/` 下建立一套"根 CA → 中间 CA → 服务器证书"，默认有效期：根 CA 60 年，中间 CA 10 年，终端证书 5 年。

```sh
# 1. 初始化根目录并生成自签根 CA（私钥默认为 ECDSA P-256）
smart-pki ca init --cn "Example Root CA" --org Example

# 2. 由根 CA 签发一个中间 CA
smart-pki ca create --name dev-issuer --cn "Example Dev Issuer"

# 3. 由中间 CA 签发一张服务器证书，工具同时生成私钥
smart-pki cert issue --name server1 --issuer dev-issuer --san dns:www.example.com,dns:example.com,ip:10.0.0.1,ip:127.0.0.1

# 4. 验证证书
smart-pki cert verify --cert server1 --host www.example.com --purpose server

# 5. 用这张证书启动一个 HTTPS 服务，再连接它确认证书在真实连接中可用
smart-pki server --cert server1 --addr 127.0.0.1:8443 --duration 60s &
smart-pki client --url https://127.0.0.1:8443 --root pki
```

第 3 步之后，`pki/` 目录中与 `server1` 有关的文件：

```
pki/issuers/dev-issuer/certs/server1/
├── server1.crt            证书
├── server1.key            私钥（明文 PKCS#8）
├── server1.chain.pem      中间证书链，不含根 CA
└── server1.fullchain.pem  证书 + 中间证书链，可直接用于 nginx 的 ssl_certificate
```

nginx 中的用法：`ssl_certificate` 指向 `server1.fullchain.pem`，`ssl_certificate_key` 指向 `server1.key`；客户端安装 `pki/ca.crt`（根 CA 证书）。

根目录也可以用环境变量指定，避免每条命令都写 `--root`：

```sh
export SMART_PKI_ROOT=/etc/pki-example
smart-pki list
```

## 目录结构

根目录按信任关系组织成一棵树，每个中间 CA 一个目录，它签发的证书放在它自己的目录下。目录中的状态直接由文件表达，没有额外的数据文件。

```
pki/
├── ca.crt   ca.key   ca.key.enc   ca.pass     根 CA
├── ca-bundle.pem                               信任库：根 CA + 所有中间 CA 的所有版本
├── ca-cross.pem                                仅根 CA 换钥后出现（见"根 CA 换钥"）
├── config.json                                 根级配置，目前只有 crl_url
├── ca.crl   revoked/                           根 CA 的 CRL 和吊销记录（吊销过证书后才有）
├── archive/                                    根 CA 续签后，旧版本移到这里
├── certs/                                      由根 CA 直接签发的证书
├── csr/                                        只生成了私钥和 CSR、尚未签发的证书
└── issuers/
    └── dev-issuer/                             中间 CA，名称即目录名
        ├── ca.crt   ca.key   archive/  certs/  ...
        └── issuers/                            它签发的下级中间 CA
```

证书链相关文件：

| 文件 | 内容 |
|---|---|
| `<名称>.chain.pem` | 直接签发者及更高的中间 CA，不含终端证书和根 CA；签发者是根 CA 时不生成 |
| `<名称>.fullchain.pem` | 终端证书 + `chain.pem`，第一张是终端证书 |
| `ca-bundle.pem` | 根 CA 和所有中间 CA 的当前版本及归档版本，用作客户端信任库 |

## 引用证书和 CA

- **终端证书**：名称在根目录中全局唯一，多数命令直接写名称即可，如 `--cert server1`。完整写法是 `<CA 引用>/<名称>`，如 `--cert dev-issuer/server1`。
- **CA**：根 CA 写 `root` 或 `.`；中间 CA 写名称，如 `--ca dev-issuer`；多级时写路径，如 `--ca dev-issuer/dev-issuer-2`。
- `server`、`client`、`cert verify`、`cert show`、`export` 也可以直接接收证书文件的路径。

## 命令

所有命令都支持 `--help`。公共参数：`--root`（根目录，默认 `pki`）、`--passphrase-file`（私钥口令文件）。

| 命令 | 说明 |
|---|---|
| `ca init` | 初始化根目录并生成自签根 CA |
| `ca create` | 由一个已有 CA 签发中间 CA |
| `ca import` | 导入已有的根 CA 证书和私钥 |
| `ca show` | 打印 CA 证书内容 |
| `ca renew` | 续签 CA，可同时更换私钥 |
| `ca delete` | 删除一个中间 CA 及其全部内容 |
| `cert gen` | 只生成私钥和 CSR，不签发（私钥不出本机） |
| `cert issue` | 签发终端证书：生成私钥直接签发、签发一个 CSR，或以现有证书为模板 |
| `cert import` | 导入一张已有的终端证书 |
| `cert show` | 打印证书或 CSR 的内容 |
| `cert verify` | 验证证书：证书链、有效期、名称、用途、吊销状态 |
| `cert renew` | 续签终端证书 |
| `cert revoke` | 吊销终端证书并生成 CRL |
| `cert check` | 列出指定时间内到期（含已过期）的证书、中间 CA 和 CRL |
| `cert delete` | 删除一张终端证书（或待签发的 CSR）及其私钥 |
| `crl gen` | 重新生成 CRL |
| `list` | 列出根目录下的全部 CA、证书和待签发的 CSR |
| `export` | 把证书、私钥和证书链导出为 PEM，或打包为 PKCS#12 / JKS |
| `server` | 用一张证书启动临时的 HTTPS 服务 |
| `client` | 连接 TLS 服务并验证它返回的证书 |
| `version` | 输出版本号 |

退出码：`0` 成功；`1` 验证失败（`cert verify`、`client`）或 `cert check` 发现临期证书；`2` 命令行参数错误；`3` 其他错误（根目录未初始化、名称不存在、口令错误、IO 错误等，`client` 连接失败也是 `3`）。

### 常用操作

```sh
# 查看根目录中的全部条目
smart-pki list
smart-pki list --type cert --json

# 查看证书内容
smart-pki cert show --cert server1
smart-pki cert show --cert server1 --field enddate

# 只生成私钥和 CSR，把 CSR 交给签发方
smart-pki cert gen --name client1 --san dns:client1.example.com
# 在签发方签发这个 CSR（私钥始终留在申请方）
smart-pki cert issue --name client1 --issuer dev-issuer --csr client1.csr --eku client

# 客户端证书、RSA 私钥、指定有效期
smart-pki cert issue --name web2 --issuer dev-issuer --key rsa-4096 --days 365 --san dns:web2.example.com

# 续签：沿用原来的主题和 SAN，默认沿用原来的私钥
smart-pki cert renew --cert server1
smart-pki cert renew --cert server1 --new-key        # 换私钥，需要重新部署
smart-pki cert renew --cert server1 --san dns:new.example.com

# 续签中间 CA
smart-pki ca renew --ca dev-issuer

# 吊销并生成 CRL
smart-pki cert revoke --cert server1 --reason key-compromise
smart-pki crl gen

# 查看未来 30 天内到期的条目（默认 30d）
smart-pki cert check --within 60d

# 导出：复制 PEM 文件 / 打包为 PKCS#12 / 打包为 JKS
smart-pki export --cert server1 --out ./out
smart-pki export --cert server1 --format p12 --out ./out --export-pass '密码'
smart-pki export --truststore --format jks --out ./out --export-pass '密码'
```

续签时旧版本移到同级 `archive/<序列号>.crt`，`list --include-archived` 可以看到它们。终端证书续签后序列号改变，主题和 SAN 不变。

### 验证证书

`cert verify` 验证证书链、有效期、名称、用途和吊销状态，不需要根目录时可以直接验证文件：

```sh
smart-pki cert verify --cert server1 --host www.example.com --purpose server
smart-pki cert verify --cert ./server1.crt --chain ./server1.chain.pem,./ca.crt --host www.example.com
```

`--purpose server` 要求证书可用于 TLS 服务端，`--purpose client` 要求可用于 TLS 客户端；`--host`、`--ip` 要求 SAN 中包含对应的名称。

要确认证书在真实的 TLS 连接中的表现，用 `server` 和 `client`：

```sh
# 用证书启动一个 HTTPS 服务（--duration 到时自动退出，默认 127.0.0.1:8443）
smart-pki server --cert server1 --addr 0.0.0.0:8443 --duration 5m

# 连接并验证。信任来源必须且只能指定一个：--root（全局参数，用根目录中的 CA）、--ca（CA 证书文件）、--system（系统信任库）
smart-pki client --url https://127.0.0.1:8443 --root pki
smart-pki client --url https://www.example.com --system --json

# 双向认证：服务端要求客户端证书
smart-pki server --cert server1 --client-ca dev-issuer --duration 5m
smart-pki client --url https://127.0.0.1:8443 --root pki --cert client1

# 只想看服务端返回了什么证书链、校验失败的原因
smart-pki client --url https://127.0.0.1:8443 --root pki --insecure
```

证书过期、名称不匹配、签发 CA 不受信任、用途不符、已被吊销时，`client` 退出码为 `1` 并输出原因。`server` 和 `client` 也可以用根目录之外的文件：

```sh
smart-pki server --cert ./server1.crt --key ./server1.key --chain ./server1.chain.pem --duration 5m
smart-pki client --url https://127.0.0.1:8443 --ca ./ca.crt
```

### 私钥保护

默认情况下，每个私钥以两种形式保存在同一个目录中：

| 文件 | 内容 |
|---|---|
| `<名称>.key`（CA 为 `ca.key`） | 明文私钥（PKCS#8 PEM），可直接交给 nginx、Node 等程序 |
| `<名称>.key.enc` | 带口令的加密私钥（加密的 PKCS#8 PEM），`openssl`、nginx、Java 都能直接打开 |
| `<名称>.pass`（CA 为 `ca.pass`） | 加密私钥的口令，一行文本 |

私钥和口令文件的权限都是 `0600`。需要更高的安全级别时有两种做法：

1. **删除目录中的明文私钥和口令文件。** 工具会改用口令解密 `<名称>.key.enc`，口令按下面的顺序获取。
2. **生成私钥时加 `--protect`。** 只写入加密私钥，不写明文私钥和口令文件。口令必须由你提供，不能自动生成：

   ```sh
   smart-pki ca init --protect --cn "Example Root CA"           # 终端下输入两遍口令
   SMART_PKI_PASSPHRASE='口令' smart-pki ca create --name dev-issuer --protect
   smart-pki cert issue --name server1 --issuer dev-issuer --protect --passphrase-file /path/to/pass
   ```

口令的获取顺序：`--passphrase-file` > 环境变量 `SMART_PKI_PASSPHRASE` > 终端输入（只在终端下可用；既没有提供口令也不是终端时，命令报错）。用到私钥的命令（签发、续签、导出、`server` 等）需要口令，`show`、`list`、`check`、`verify` 不需要。

注意：

- 口令丢失后无法恢复私钥，只能更换私钥；根 CA 私钥丢失时只能重新 `ca init` 并重新签发所有证书。
- 续签时不换私钥则保持原有的保护状态；带 `--new-key` 时以当时是否加了 `--protect` 为准。
- nginx、Envoy 等服务器需要直接读取私钥文件，不能使用带口令的私钥；需要明文私钥时用 `export` 导出。
- 终端证书使用 `--protect` 后，私钥以明文形式存在的位置只有导出的文件。

### 导入已有的 CA 和证书

导入一个已有的根 CA，之后可以照常创建中间 CA、签发证书：

```sh
smart-pki ca import --cert root.crt --key root.key --crl-url https://pki.example.com/crl/{ca}
```

要求：证书带有 CA 标志，私钥与证书匹配，根目录中还没有根 CA。私钥是带口令的加密私钥时，按上面的顺序提供口令。

导入一张已有的终端证书（签发它的 CA 必须已在根目录中）：

```sh
smart-pki cert import --name web-old --issuer dev-issuer --cert web-old.crt --key web-old.key
```

不带 `--key` 时也可以导入，但这样的证书不能续签，也不能导出为密钥库。以一张现有证书为模板签发新证书：

```sh
smart-pki cert issue --name web-new --issuer dev-issuer --from-cert web-old.crt
smart-pki cert issue --name web-new --issuer dev-issuer --from-cert web-old.crt --new-key
```

新证书沿用模板的主题、SAN 和密钥用途，不带 `--new-key` 时沿用模板的公钥（根目录中不保存私钥；可以用 `--key-file` 同时保存与模板公钥对应的私钥）。

### 根 CA 换钥

根 CA 的私钥泄露或到期时，可以续签根 CA 并更换私钥：

```sh
smart-pki ca renew --ca . --new-key     # 根 CA 换钥续签
```

- 新根证书沿用原来的主题，`ca.crt` 被替换，旧证书和旧私钥移到 `archive/`。
- 工具用**旧私钥**给新根证书再做一次签名，结果写入根目录的 `ca-cross.pem`（交叉签名）。这样只安装了旧根证书的客户端，也能沿着"旧根 → 交叉签名 → 新根 → 中间 CA"验证证书。
- 存在 `ca-cross.pem` 时，每张证书的 `chain.pem` 末尾会附上这些交叉签名证书。服务器需要把 `chain.pem`（或 `fullchain.pem`）中的全部内容发给客户端，所以换钥后要重新导出并部署服务器上的证书链。
- 换钥后应尽快续签所有中间 CA，让它们由新私钥签发。只安装了新根证书的客户端无法验证由旧私钥签发的中间 CA。
- 根 CA 不换钥续签（`ca renew` 不带 `--new-key`）时，已签发的证书全部照常有效，不需要任何操作。

## 常见问题

**证书默认有效期是多久？可以改吗？**
根 CA 60 年、中间 CA 10 年、终端证书 5 年，用 `--days` 修改。苹果设备要求 TLS 服务器证书的有效期不超过 825 天，给苹果设备使用的服务器证书请用 `--days` 指定更短的有效期（工具在服务器证书有效期超过 825 天时会给出提示）。

**新签发的证书为什么生效时间比现在早一点？**
证书默认提前 24 小时生效（`--backdate 1d`），避免签发方和使用方的时钟略有偏差导致证书"尚未生效"。`--backdate 0` 表示从当前时间生效，到期时间不受这个参数影响。

**`cert gen` 和 `cert issue` 有什么区别？**
`cert gen` 只在本机生成私钥和 CSR，私钥不离开本机，适合由另一方负责签发的情况；签发方用 `cert issue --csr` 签发。`cert issue` 不带 `--csr` 时由工具生成私钥并直接签发，适合本机同时负责生成和签发的情况。

**如何确认一个名称是否可用？**
`smart-pki list`。名称在根目录中全局唯一，已删除的名称可以重新使用，已吊销但未删除的名称不能。

**JKS 文件用 Java 导入时提示"检测到专有格式"怎么办？**
这是 Java 9 以后的常规提示，不影响使用。JKS 的口令至少 6 个字符。

**工具支持哪些私钥算法？**
`ecdsa-p256`（默认）、`ecdsa-p384`、`ecdsa-p521`、`rsa-2048`、`rsa-4096`、`rsa-8192`、`ed25519`。Ed25519 不被一些老客户端信任，给外部使用的服务器证书建议用默认的 `ecdsa-p256` 或 `rsa-2048`。

## 许可证

Apache License 2.0，见 [LICENSE](LICENSE)。
