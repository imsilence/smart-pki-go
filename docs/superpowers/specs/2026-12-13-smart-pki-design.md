# smart-pki 设计文档

日期：2026-12-13
状态：已确认

## 1. 意图

`smart-pki` 是一个离线、单机运行的命令行工具，供开发、运维、测试人员快速搭建一套自签 PKI：生成根 CA、中间 CA，为本地环境、内网服务、测试用例签发证书，并在证书到期前续签、在部署前验证证书是否正确。

它面向的是"几分钟内拿到一套能用的证书"，而不是生产级 CA 服务。因此它不依赖网络，不依赖外部服务，分发为一个静态可执行文件。

## 2. 目标、非目标、反目标

### 目标

1. 操作时只需要给出一个**根目录**；工具产生的所有文件都按固定的目录结构放在这个根目录下。
2. 一条命令生成根 CA，一条命令生成中间 CA（支持多级）。
3. 既能签发工具外部生成的 CSR，也能由工具自己生成私钥并一步签发。
4. 续签：沿用原主题、SAN 和（默认）原私钥，重新签名得到新序列号和新有效期；可选择同时换钥。根 CA 也可以换钥，换钥后已信任旧根的设备不需要重新安装根证书。
5. 验证：构建证书链、检查有效期、检查域名/IP 是否匹配、检查密钥用途；除直接验证证书文件外，还可以用 `server` / `client` 命令通过真实的 TLS 连接验证。
6. 目录结构即存储，没有单独的数据文件或数据库。整个根目录可以拷贝、压缩、备份。
7. 签发、续签后自动产出可直接使用的 PEM 文件：证书、私钥、证书链。
8. 吊销终端证书（也称叶子证书，指证书链最末端、不再签发其他证书的证书）并生成 CRL；导出 PKCS#12 和 JKS，方便 Java、Windows 等环境使用。
9. 可以把已有的根 CA、中间 CA 和它们签发的证书接入根目录继续管理，不必重新搭建；也可以用新的 CA 对现有证书重新签发。
10. 存储层通过接口隔离，后续可以新增 SQLite 等数据库实现，而不改动证书逻辑和命令层。
11. 纯 Go 实现，无 CGO，交叉编译得到单文件可执行程序，支持 Linux、macOS、Windows。

### 非目标（第一版不做）

- OCSP、在线的吊销查询。
- 把 JKS / PKCS#12 作为存储格式（它们只用于导出）。
- 在线协议（ACME、SCEP、EST）和常驻服务。`server` 命令只是在本机临时启动一个用于测试的 HTTPS 服务。
- HSM / 智能卡 / 系统密钥环。
- 多用户并发写入的强一致保证（只做基础的写入安全，见 6.2）。
- 签发已经过期或尚未生效的证书。所有签发类命令在生成的证书到期时间不晚于当前时间时报错（`--days` 太小或为负数时会出现）。

### 反目标（即使技术上做通了也算失败）

- 私钥、加密私钥或口令文件以 0600 以外的权限落盘。按第 5 节的设计，明文私钥和口令文件本来就保存在目录中，目录本身的访问控制由使用者负责。
- 证书逻辑（X.509 构造、签名、验证）与存储布局耦合，导致将来增加数据库实现时必须重写。
- 任何操作需要联网。`client` 连接的地址由使用者指定，验证自己签发的证书时只需要本机回环地址。
- 续签过程中进程被中断，导致已有的证书或私钥丢失。

## 3. 使用者与典型场景

- **开发者**：本地起一个 HTTPS 服务，需要一张被本地信任的证书。`ca init` → `ca create` → `cert issue`，然后把 `ca.crt` 加入信任列表，把 `certs/<name>/` 下的文件交给服务。
- **运维**：为内网的一批服务签发证书，定期 `cert check` 找出临期证书，用 `cert renew` 续签，`export` 到部署位置。
- **测试人员**：在自动化测试里用脚本生成一套独立的 PKI，签发各种证书（正常、域名不匹配、用途不对），再用 `cert verify` 断言验证结果，或者用 `server` + `client` 走一遍真实的 TLS 握手。
- **排查问题**：服务报证书错误时，用 `cert show` 查看证书内容，用 `cert verify` 找出失败原因，用 `client --system` 连接线上地址看服务端实际返回的是哪张证书。

## 4. 目录结构与命令

### 4.1 目录结构

目录按信任关系组织成一棵树：每个中间 CA 一个目录，它签发的证书放在它自己的目录下。

```
pki/                                        ← 根目录：操作时只需要给这个路径
├── ca.crt   ca.key   ca.key.enc   ca.pass   ← 根 CA：证书、私钥（明文 / 带口令）和口令文件（见第 5 节）
├── ca-cross.pem                            ← 根 CA 换钥后才有：由旧私钥交叉签名的新根证书（见 4.2）
├── ca-bundle.pem                           ← 客户端信任库：根 CA + 所有中间 CA 的所有版本（见 4.2）
├── config.json                             ← 根级配置，目前只有 crl_url（见 4.7）
├── ca.crl                                  ← 根 CA 的 CRL（吊销根 CA 直接签发的证书后生成，见 4.7）
├── revoked/                                ← 已吊销证书的记录：<序列号>.json
├── archive/                                ← 根 CA 续签后，旧证书移到这里：<序列号>.crt
├── certs/                                  ← 由根 CA 直接签发的证书，结构同 issuers/<name>/certs/
├── issuers/
│   ├── dev-issuer/                         ← 中间 CA：名称即目录名
│   │   ├── ca.crt   ca.key   ca.key.enc   ca.pass   ← ca.crt 就是它所签发证书的"直接签发者"中间证书
│   │   ├── ca.crl   revoked/               ← 该 CA 的 CRL 和吊销记录（吊销过证书后才有，见 4.7）
│   │   ├── archive/                        ← 中间 CA 续签后，旧版本移到这里：<序列号>.crt
│   │   ├── certs/                          ← 由 dev-issuer 签发的证书
│   │   │   ├── server1/
│   │   │   │   ├── server1.crt   server1.key   server1.key.enc   server1.pass
│   │   │   │   ├── server1.chain.pem   server1.fullchain.pem   （见 4.2）
│   │   │   │   └── archive/                ← server1 续签后，旧版本移到这里：<序列号>.crt（换钥时还有 <序列号>.key）
│   │   │   └── server2/
│   │   └── issuers/                        ← dev-issuer 签发的下级中间 CA（可继续嵌套）
│   │       └── dev-issuer-2/
│   │           ├── ca.crt   ca.key   archive/
│   │           ├── certs/
│   │           └── issuers/
│   └── test-issuer/
│       ├── ca.crt   ca.key   archive/
│       └── certs/
└── csr/
    └── client1/client1.csr   client1.key   ← 只生成了私钥和 CSR、尚未签发
```

状态的表达方式（没有数据文件）：

| 状态 | 位置 |
|---|---|
| 当前有效的 CA / 证书 | 原位置的 `ca.crt` / `<name>.crt` |
| 已被续签替代的旧版本 | 同级 `archive/<序列号>.crt` |
| 已生成、尚未签发 | `csr/<name>/` 下的 `<name>.csr`、`<name>.key`、`<name>.key.enc`、`<name>.pass` |
| 主题、SAN、有效期、序列号、签发者 | 直接从证书文件读取，不另存记录 |

### 4.2 证书链相关文件

沿用 certbot 等工具的习惯命名。每个证书目录（`certs/<name>/`）下有：

| 文件 | 内容 | 用途 |
|---|---|---|
| `<name>.crt` | 终端证书本身 | |
| `<name>.key` | 私钥，不带口令（明文 PKCS#8） | 与 `fullchain` 一起交给服务器使用 |
| `<name>.key.enc`、`<name>.pass` | 带口令的私钥，以及它的口令 | 见第 5 节 |
| `<name>.chain.pem` | 中间证书链：从**直接签发者**开始逐级向上，直到根 CA 的下一级为止。不含终端证书，不含根 CA | 服务器需要随证书一起发送的中间证书 |
| `<name>.fullchain.pem` | `<name>.crt` + `<name>.chain.pem` | 直接配置给 nginx、Envoy 等使用的证书文件 |

`chain` / `fullchain` 依赖具体的证书，所以按证书生成。客户端使用的信任库则**每个根目录只有一个**：

| 文件 | 内容 | 用途 |
|---|---|---|
| `<根目录>/ca-bundle.pem` | 根 CA + 该根下所有中间 CA 的**所有版本**（当前的和 `archive/` 中的） | 客户端的信任库，用于验证服务器；包含历史版本是为了能验证尚未续签的旧证书 |

- **直接签发者（immediate 中间证书）**：就是 `<name>.chain.pem` 中的第一张证书，也就是签发者目录下的 `ca.crt`（例如 `issuers/dev-issuer/ca.crt`）。
- 证书目录和中间 CA 目录下不生成 `ca-bundle.pem`。证书目录因此不是完全自包含的：部署服务器用 `fullchain` 和私钥，客户端另行取用根目录下的 `ca-bundle.pem`。
- 签发者是根 CA（没有中间 CA）时：`chain` 为空，不生成；`fullchain` 与 `<name>.crt` 内容相同，仍然生成，这样配置文件可以统一使用 `fullchain`。
- `chain` / `fullchain` 在签发、续签时自动生成。签发链上的任一 CA 续签后，其下所有证书的这两个文件自动刷新。`export` 复制整个证书目录，内容相同。
- 根目录下的 `ca-bundle.pem` 在以下操作后重新生成：`ca init`、新建或续签中间 CA、续签根 CA。根 CA 换过钥时，`ca-bundle.pem` 还包含 `ca-cross.pem` 中的证书和 `archive/` 中的旧根证书。
- **根 CA 换钥与 `ca-cross.pem`**：设备的信任列表里保存的是根 CA 的名称和公钥，所以根 CA 换私钥后，公钥变了，只信任旧根的设备会验证失败。解决办法是**交叉签名**：用旧私钥给"带新公钥的根证书"再签一次。这张证书的主题、公钥与新的根证书完全相同，只是签名者是旧私钥。
  - `ca renew --ca . --new-key` 时生成新私钥，写出新的自签名根证书 `ca.crt`（给新设备安装），同时用旧私钥签出交叉签名证书，写入根目录下的 `ca-cross.pem`；旧的自签名根证书和旧私钥文件移入 `archive/`（与中间 CA 换钥续签相同）。
  - 根 CA 可以多次换钥。每次换钥生成一张新的交叉签名证书，**由当时的那把旧私钥签名**，并放在 `ca-cross.pem` 的最前面；文件中已有的交叉签名证书保留。因此 `ca-cross.pem` 中的第 n 张证书由第 n−1 把私钥签名，只信任任意一把旧私钥对应根证书的设备，都能沿这个顺序验证到新的根证书。
  - `chain` / `fullchain` 的规则相应补充一条：根目录下存在 `ca-cross.pem` 时，每个证书的 `chain` 在中间证书之后附上 `ca-cross.pem` 中的全部证书，顺序与文件中相同。这是"chain 不含根 CA"的唯一例外：交叉签名证书不是信任锚，服务器需要把它发给客户端。签发者是根 CA 的证书，`chain` 只包含这些交叉签名证书。
  - 验证时（`cert verify --root`、`client --root`），工具把当前根证书、`ca-cross.pem` 中的证书和 `archive/` 中的旧根证书都放进信任库，所以换钥前后签发的证书都能验证通过。
  - **换钥后应尽快续签所有中间 CA**。旧私钥签发的中间 CA 只能由旧根证书验证，因此只安装了新根证书的设备无法验证它们，直到它们被新私钥重新签发。续签它们不需要换钥（`ca renew` 不加 `--new-key` 即可）。`ca renew --ca . --new-key` 的输出中提示这一点。
  - 交叉签名证书的有效期不超过旧根证书的到期时间。旧根证书到期后，交叉签名证书随之失效，在此之前只信任旧根的设备必须安装新的根证书。
- 链文件使用**实际签发该证书的 CA 版本**：CA 用原私钥续签时，当前版本同样能验证通过，因此使用当前版本；CA 换过钥后，换钥之前签发的证书使用 `archive/` 中的旧版本。

### 4.3 命令

```
# 1. 初始化：在根目录下生成自签根 CA
smart-pki ca init          --root ./pki --cn "Dev Root CA" [--org ...] [--days 21915] [--key ecdsa-p256]

# 2. 中间 CA：由某个已有 CA 签发，可多级。--issuer 是 CA 的引用（见 4.4）
smart-pki ca import     --root ./pki --name prod-root   --cert root.crt   --key root.key             # 导入已有根 CA
smart-pki ca import     --root ./pki --name prod-issuer --cert issuer.crt --key issuer.key [--chain chain.pem]  # 导入已有中间 CA
smart-pki ca create     --root ./pki --issuer .            --name dev-issuer   --cn "Dev Issuer CA"
smart-pki ca create     --root ./pki --issuer dev-issuer   --name dev-issuer-2
smart-pki ca list       --root ./pki
smart-pki ca show       --root ./pki --ca dev-issuer
smart-pki ca renew      --root ./pki --ca dev-issuer [--days 3653] [--new-key]

# 3. 生成：只生成私钥 + CSR，不签发（放在 csr/<name>/）
smart-pki cert gen      --root ./pki --name client1 [--cn ...] [--san ...] [--key ecdsa-p256]

# 4a. 签发外部 CSR
smart-pki cert issue    --root ./pki --issuer dev-issuer --csr ./client1.csr --name client1

# 4b. 签发：一步到位，由工具生成私钥并签发
smart-pki cert issue    --root ./pki --issuer dev-issuer --name server1 --san dns:server1.local,ip:10.0.0.5,email:a@b.com [--days 1827] [--eku server]

# 4c. 签发：以一张现有证书为模板，由指定的 CA 重新签发（更换 CA 时使用）
smart-pki cert issue    --root ./pki --issuer new-issuer --name server1 --from-cert ./server1-old.crt [--key ./server1.key | --new-key] [--days 365]

# 5. 导入已有的证书（原样保留，之后可以续签、吊销）
smart-pki cert import  --root ./pki --issuer prod-issuer --name web1 --cert ./web1.crt [--key ./web1.key]

# 5. 续签
smart-pki cert renew    --root ./pki --cert dev-issuer/server1 [--days 365] [--new-key] [--san ...] [--backdate 1d]
#    --backdate 为所有签发类命令（ca init / ca create / ca renew / cert issue / cert renew）的通用参数，见第 7 节

# 6. 验证
smart-pki cert verify   --root ./pki --cert dev-issuer/server1 [--host server1.local] [--ip 10.0.0.5] [--purpose server]
smart-pki cert verify   --cert ./server1.crt --chain ./ca.crt,./dev-issuer.crt [--host ...]     # 不需要根目录

# 6b. 通过真实的 TLS 连接验证
smart-pki server         --root ./pki --cert dev-issuer/server1 [--addr 127.0.0.1:8443]       # 用证书启动一个测试用 HTTPS 服务
smart-pki server         --root ./pki --cert dev-issuer/server1 --client-ca dev-issuer         # 要求客户端证书（mTLS）
smart-pki client         --root ./pki --url https://server1.local:8443 --addr 127.0.0.1:8443     # 连接并验证
smart-pki client         --url https://server1.local:8443 --addr 127.0.0.1:8443 --root ./pki --cert ./client1.crt --key ./client1.key   # 双向认证
smart-pki client         --url https://server1.local:8443 --addr 127.0.0.1:8443 --root ./pki --cert dev-issuer/client1
smart-pki client         --url https://example.com --system                                    # 用系统信任库验证任意站点

# 7. 查看、列出、检查临期
smart-pki list           --root ./pki [--type root|ca|cert|pending] [--include-archived] [--include-deleted] [--json]
smart-pki cert show     --root ./pki --cert dev-issuer/server1
smart-pki cert show     --cert ./server1.crt [--json] [--field enddate]     # 解析任意证书文件，不需要根目录
smart-pki cert show     --csr ./client1.csr                                  # 解析 CSR
smart-pki cert list     --root ./pki [--issuer dev-issuer] [--include-archived]
smart-pki cert check    --root ./pki --within 30d

# 8. 导出到根目录之外
smart-pki export        --root ./pki --cert dev-issuer/server1 --out ./deploy
smart-pki export        --root ./pki --ca root --out ./deploy
smart-pki export        --root ./pki --cert dev-issuer/server1 --format p12 --out ./deploy
smart-pki export        --root ./pki --format jks --truststore --out ./deploy        # 见 4.8

# 9. 吊销与 CRL
smart-pki cert revoke   --root ./pki --cert dev-issuer/server1 [--reason key-compromise]
smart-pki cert delete   --root ./pki --cert dev-issuer/server1 [--yes]
smart-pki ca delete     --root ./pki --ca dev-issuer [--yes]                      # 根 CA 不能删除
smart-pki crl gen       --root ./pki [--ca dev-issuer] [--days 30]                  # 不指定 --ca 时为所有 CA 重新生成
```

- `--root`：根目录。省略时依次取：环境变量 `SMART_PKI_ROOT`；没有设置时为 `<当前工作目录>/pki`。目录不存在时，创建类命令（`ca init`、`ca import` 导入根 CA）创建它，其他命令报错并提示先执行 `ca init`。
- **语言**：帮助信息（`--help`）、报错、提示和确认提问用中文；命令名、参数名、`--json` 输出的字段名和取值（类型、用途、状态等）用英文，便于脚本处理。
- `--json`：让 `show` / `list` / `check` / `verify` / `client` 输出 JSON，便于脚本断言。
- 口令：默认不需要提供，工具自动使用私钥所在目录下的口令文件（见第 5 节）。只有在目录中没有口令文件时，才需要用 `--passphrase-file` 或环境变量提供，或在终端输入。`show` / `list` / `check` / `verify` 从不需要口令。导出 p12 / jks 使用单独的导出口令（见 4.8）。

### 4.4 引用规则

- **CA 引用**是相对于根目录的路径：`.` 表示根 CA，`dev-issuer` 表示 `issuers/dev-issuer`，`dev-issuer/dev-issuer-2` 表示嵌套的中间 CA。
- **证书引用**是"签发者引用 + 证书名称"：`dev-issuer/server1`、`dev-issuer/dev-issuer-2/server3`。
- **名称**用于目录名和文件名，只允许小写字母、数字、连字符，且以字母和数字开头和结尾。`--cn` 省略时等于名称。`root` 保留给根 CA，不能用作中间 CA 或证书的名称。
- **名称在同一个根目录下全局唯一**：所有中间 CA 的名称和所有证书的名称共用一个命名空间，不能重名——既不能有两个同名的中间 CA，也不能有两个同名的证书，中间 CA 和证书之间也不能同名。待签发的 CSR（`csr/<name>/`）也占用名称。检查在创建和导入时进行：`ca create`、`ca import`、`cert gen`、`cert issue`（三种模式）、`cert import` 遇到已占用的名称时报错，并指出该名称当前是中间 CA 还是证书、位于哪里。
- 根目录被手工修改后可能出现重名（例如把目录复制到根目录下）。工具读取根目录时如果发现重名，所有命令都会报错并列出冲突的名称，需要先手工处理。
- **短引用**：因为名称全局唯一，指定证书时可以只写名称，省略签发者。`--cert server1` 与 `--cert dev-issuer/server1` 等价。写全引用时，如果签发者与实际位置不符，报错并提示正确引用。
- **`--cert` 必须是终端证书**：`server`、`client`、`export --cert`、`cert verify`、`cert renew`、`cert revoke`、`cert show --root --cert` 中的 `--cert` 都只能指向终端证书。`--cert` 指向中间 CA 时报错（退出码 3），并提示改用 `--ca` / `ca show` 等对应的 CA 参数或命令；`--cert <文件>` 时，文件第一张证书带 CA 标志（BasicConstraints `CA=true`）同样报错。

### 4.5 命令语义

**ca init**：根目录不存在时创建；已存在 `ca.crt` 时报错，不覆盖。生成根 CA 密钥对和自签证书。`--cn` 必填；`--protect`（默认 `false`，见第 5 节）决定私钥是否只以带口令的形式保存；`--org`、`--ou`、`--country`、`--crl-url`（见 4.7）可选。同时写入 `config.json`。

**ca create**：生成中间 CA 密钥对，由 `--issuer` 指定的 CA 签发。支持 `--protect`（默认 `false`，见第 5 节）。名称已被任何中间 CA、证书或待签发 CSR 占用时报错（见 4.4）。

**cert gen**：在 `csr/<name>/` 下生成私钥和 CSR。名称已被任何中间 CA、证书或待签发 CSR 占用时报错（见 4.4）。

**cert issue（`--csr` 模式）**：解析 CSR，校验签名，用 `--issuer` 指定的 CA 签发。证书主题和 SAN 取自 CSR（没有 SAN 则不加）。`--name` 必填。如果 `csr/<name>/<name>.key` 存在且公钥与 CSR 一致，签发后把私钥一并移到 `certs/<name>/`，并删除 `csr/<name>/`；否则只保存证书，`certs/<name>/` 下没有私钥文件。

**cert issue（`--name` 模式）**：生成私钥并签发。`--san` 省略时默认为 `dns:<cn>`。可通过 `--key ecdsa-p256|ecdsa-p384|ecdsa-p521|rsa-2048|rsa-4096|rsa-8192|ed25519`、`--days`、`--eku server,client`、`--org`、`--protect`（默认 `false`，见第 5 节）等参数调整。未给出的主题字段（`--org` 等）不写入证书，不从签发者继承；主题至少包含 CN。

**cert issue（`--from-cert` 模式）**：以一张现有的证书为模板，用 `--issuer` 指定的根 CA 或中间 CA 重新签发，用于更换 CA 时不必逐个重新生成 CSR。`--name` 必填，遵守名称约束。

- **从模板证书中取用的内容**：主题（全部字段）、SAN、密钥用途（KeyUsage）和扩展密钥用途（EKU）。不取用的内容：有效期、序列号、签发者，以及基本约束、SKI、AKI、CRL 分发点等由工具生成的扩展。
- **私钥的来源**，三选一：
  - `--key <文件>`：给出与模板证书公钥对应的私钥，格式要求同 `ca import --key`；工具检查它与模板证书的公钥一致。
  - 都不给：沿用模板证书中的公钥签发。证书里包含公钥，签发不需要私钥；此时工具不持有私钥，证书目录下没有私钥文件，服务端继续使用它原有的私钥。
  - `--new-key`：生成一把新的私钥（`--key` 选择算法），需要把新私钥重新部署到使用这张证书的服务上。
- **有效期**：`--days` 省略时为终端证书的默认值（第 7 节），不沿用模板证书的有效期。
- **重新签发不影响旧证书**：旧证书在过期或被原签发者吊销之前一直有效。旧证书部署在哪些服务上，需要使用者自行掌握。

**cert import**：把一张已经存在的证书原样导入根目录，使工具能够管理它（`list`、`cert show`、`cert verify`、`cert renew`、`cert revoke`、`export`、`server` / `client`）。典型场景是导入 CA 之前由该 CA 签发的证书。证书本身不做任何修改。

- **参数**：`--issuer` 是签发这张证书的 CA 在根目录中的引用，该 CA 必须已经存在（由 `ca create` 创建或 `ca import` 导入）；`--name` 是证书在根目录中的名称（必填，遵守名称约束；旧证书没有工具内的名称）；`--cert` 是证书文件（PEM）；`--key` 可选，是它的私钥，格式要求同 `ca import --key`。
- **写入前的检查**：`--issuer` 指定的 CA 的公钥必须能验证证书上的签名，否则报错，并提示确认签发者是否正确；证书必须是终端（非 CA）证书；给出 `--key` 时，私钥必须与证书的公钥匹配。任何一项失败都不写入任何文件。
- **写入的内容**：证书原样写入签发者的 `certs/<name>/` 下（签发者是根 CA 时在根目录的 `certs/<name>/`），并按 4.2 生成 `chain` / `fullchain` 文件。给出 `--key` 时写入 `<name>.key`、`<name>.key.enc`、`<name>.pass`，口令按第 5 节的规则生成；没有给出时目录下没有私钥文件。
- **证书的状态**：已过期的证书也可以导入（导入时提示已过期），之后用 `cert renew` 续签。已被签发者吊销的证书不能导入（签发者的 CRL 中有它的序列号时报错）。
- **导入没有私钥的证书时**：`cert renew` 必须加 `--new-key`，并重新部署私钥；需要私钥的操作（`export` 中导出私钥、用这张证书启动 `server` 或连接 `client`）报错并说明原因。

**名称约束（三种 `cert issue` 模式都适用）**：名称已被占用时报错，并提示改用 `cert renew`（同名证书已存在且需要更新时），不会悄悄替换现有证书。签发者 `certs/` 下没有同名证书、而 `csr/<name>/` 有待签发私钥时，`--name` 模式复用那把私钥并直接签发。

**已过期的 CA 不能再签发**：签发者的当前证书已经过期时，`cert issue` 和 `cert renew` 以退出码 3 失败，并提示先续签该 CA（`ca renew`）。

**cert renew / ca renew**：找到被引用的当前证书（**允许它已经过期**——运维的流程正是"check 发现过期，然后 renew"），沿用其主题、SAN 和（默认）私钥，由同一个签发者重新签名，得到新序列号和新有效期。`--new-key` 生成新私钥。`--san`、`--days` 可覆盖原值。新证书的生效时间比当前时间提前 `--backdate`（默认 1 天，见第 7 节），因此刚续签时新旧两个版本同时有效。

续签采用"先写新文件，再把旧文件移入 `archive/`"的顺序：新证书和新私钥先以临时文件名写到同一目录，旧的 `<name>.crt`（换钥时还有 `<name>.key`）再移入 `archive/<旧序列号>.*`，最后把临时文件改成正式文件名。任何时刻被中断，已有的证书和私钥都不会丢失，重新执行命令即可（重新执行会再生成一个新版本，无害）。

**ca import**：把一个已经存在的 CA（根 CA 或中间 CA）接入根目录，之后它和用 `ca init` / `ca create` 创建的 CA 完全一样，可以用来签发、续签、吊销、生成 CRL。目录结构即存储，工具不区分 CA 是创建的还是导入的；这个命令做的是按正确的格式生成文件，并在写入前检查。

- **参数**：`--name` 是 CA 在根目录中的名称（必填，遵守 4.4 的名称唯一规则）；`--cert` 是 CA 证书（PEM）；`--key` 是它的私钥，可以是明文或加密的 PKCS#8 PEM，也可以是 openssl 传统格式（RSA PKCS#1、EC SEC1）；加密的私钥按第 5 节的口令获取顺序提供口令。`--chain` 可选，是中间 CA 到根 CA 的证书链（PEM，不含中间 CA 自己）。
- **判断根 CA 还是中间 CA**：只看证书本身。主题与签发者相同且自签名的是根 CA，否则是中间 CA。
- **导入根 CA**：`--root` 指向的目录必须不存在或为空目录；根目录下只能有一个根 CA，已经有根 CA 时报错。命令创建 4.1 的目录结构并写入 `ca.crt`、`ca.key`、`ca.key.enc`、`ca.pass`，其他文件与 `ca init` 的产物相同。
- **导入中间 CA**：根目录必须已经有根 CA。命令根据证书的签发者在根目录中查找签发它的 CA，并用该 CA 的公钥验证证书上的签名；找不到或验证失败时报错，并说明这个中间 CA 的上级不在根目录中，需要先导入它的上级。验证通过后，再检查上级 CA 的 `PathLength` 约束允许它作为下级。证书链优先使用 `--chain`；没有给出时用查找到的上级 CA 自己的链拼出。文件写入 `issuers/<名称>/`，与 `ca create` 的产物相同。
- **写入前的检查**：证书和私钥必须是同一把密钥；证书必须是 CA 证书（BasicConstraints `CA=true`）；证书不能已过期或尚未生效，否则报错。任何一项失败都不写入任何文件。
- **口令**：`ca.key.enc` 的口令按第 5 节的规则生成（命令行提供了就用它，否则自动生成并写入 `ca.pass`），与输入私钥原来的口令无关。
- **导入之后**：工具重新生成 `ca-bundle.pem` 和受影响证书的 `chain` / `fullchain` 文件（规则见 4.2）。
- **局限**：导入之前由这个 CA 签发的证书，工具不知道，因此不能通过本工具吊销它们，只能等它们过期。要让它们继续被信任，服务端需要使用包含这个 CA 及其上级的完整证书链。

**ca renew**：中间 CA 续签后保留历史版本，所以由旧版本签发的下级证书仍然能构建证书链，直到下级各自续签。续签某个 CA 后，工具重新生成根目录下的 `ca-bundle.pem`，以及它下面所有证书的 `chain` / `fullchain` 文件（规则见 4.2）。根 CA 同样可以续签：不加 `--new-key` 时用原私钥续签（只更新有效期）；加 `--new-key` 时换钥并生成交叉签名证书，使已信任旧根的设备不需要重新安装根证书（规则见 4.2 的"根 CA 换钥与 `ca-cross.pem`"）。命令输出中提示"下级证书需分别续签才会改由新版本签发"。

**list**：列出根目录下的全部证书和待签发的 CSR，每行一条，按类型分组（根 CA、中间 CA、终端证书、待签发），组内按名称排序。不需要口令。`ca list` 和 `cert list` 是它的子集，保留给脚本使用。示例输出：

```
类型            名称           引用                  通用名                 签发者           用途      有效期起始            到期时间            剩余  状态
root ca         (root)         .                     Example Root CA        (self)           ca        2026-12-13 09:00      2086-12-13 09:00  21915  有效
intermediate ca dev-issuer    dev-issuer            Dev Issuer CA          (root)           ca        2026-12-13 09:00      2036-12-13 09:00   3653  有效
cert            server1        dev-issuer/server1    server1.local          dev-issuer       server    2026-12-14 09:00      2031-12-14 09:00   1826  有效
cert            client1        dev-issuer/client1    alice                  dev-issuer       client    2026-12-14 09:00      2031-12-14 09:00   1825  已吊销
pending         web2           (待签发)              web2.local             -                -         -                     -                  -  -
```

- **类型**：按证书是否为 CA 划分，共四种。`root ca`：根 CA；`intermediate ca`：中间 CA；`cert`：终端证书，即非 CA 的证书（证书中没有 CA 标志，BasicConstraints `CA=false` 或没有该扩展）；`pending`：已生成 CSR、尚未签发（`cert gen` 的产物）。类型的判断只看证书内容本身，不依赖额外的记录。
- **列**（默认输出对四种类型使用同一组列，不适用的列显示 `-`）：
  - 类型、名称、引用、通用名（CN）。
  - 签发者：签发该证书的 CA 在根目录中的名称。根 CA 显示 `(self)`；由根 CA 直接签发的显示 `(root)`；签发者不在根目录中时显示证书里签发者的通用名。
  - 用途：来自证书的密钥用途扩展（EKU）。`ca` 表示 CA 证书；终端证书只含 ServerAuth 为 `server`，只含 ClientAuth 为 `client`，两者都有为 `server+client`，没有 EKU 扩展为 `-`，含其他用途（如代码签名、邮件保护）时列出对应名称。
  - 有效期起始、到期时间、剩余天数：都取自证书内容。
  - 状态：未生效 / 有效 / 已过期；已吊销的证书在状态中标出。
- `--json` 时每行是一个对象，包含上表全部列，另含 SAN、序列号、签发者的完整名称（DN）、密钥算法、是否持有私钥、吊销时间及原因等字段。
- `--type` 只列出某一种类型（`root`、`ca`、`cert`、`pending`）。`--include-archived` 时每个归档版本单独占一行，类型前加 `archived`，引用后缀 `@<序列号>`。默认只列出每个名称的当前版本。
- 已吊销的当前版本（已移入 `archive/`）在默认输出中仍然列出，状态为已吊销，这样一眼能看到哪些名称已失效。
- 已删除的条目（目录名以 `.deleted` 结尾，见 4.7 的 **ca delete / cert delete**）默认不列出；`--include-deleted` 时列出，状态为 `已删除`。

**ca show / cert show**：解析并打印证书内容，不需要口令。三种用法：`ca show --root --ca <引用>`、`cert show --root --cert <引用>`（支持 `--serial` 指定归档版本）、`cert show --cert <文件>`（任意 PEM 或 DER 证书文件，不需要根目录）；`cert show --csr <文件>` 解析 CSR。默认输出人类可读的文本，`--json` 输出 JSON，`--field <字段名>` 只输出一个字段的值（如 `--field enddate`、`--field serial`、`--field san`），方便脚本取值。输出字段：

- 主题和签发者（CN、O、OU、C 等各项）
- 序列号（十六进制）、版本
- 生效时间、到期时间、剩余天数，以及"未生效 / 有效 / 已过期"状态
- 签名算法
- 公钥算法和长度（RSA 2048 / 4096 / 8192，ECDSA P-256 / P-384 / P-521，Ed25519），以及公钥的指纹
- SAN（DNS、IP、邮箱、URI）
- BasicConstraints（是否 CA、路径长度）、KeyUsage、ExtendedKeyUsage
- SKI、AKI、CRL Distribution Points
- SHA-256 指纹（证书本身的指纹）

`cert show --cert <文件>` 遇到文件中有多张证书（如 `fullchain.pem`）时逐张输出。CSR 的输出字段为主题、公钥算法和公钥指纹、SAN、签名算法。

**cert verify**：两种用法。带 `--root` 时按引用从目录中读取证书，并自动使用目录中的 CA 构建链；带 `--cert` 和 `--chain` 时验证任意 PEM 文件，不需要根目录和口令。检查项：能构建到受信任根的完整链、当前时间在有效期内、签名算法和密钥用法符合 CA / 终端证书的角色、`--host` / `--ip` 匹配 SAN、`--purpose` 对应的 EKU 包含在证书中、链上没有被吊销的证书（见 4.7）。任何一项失败都以非零退出码结束，并打印失败原因。

构建链的方式：把根目录下**所有版本**的 CA 证书（当前的和 `archive/` 中的）都放入证书池，交给标准库按 AKI/SKI 自动寻找路径。这样某张证书由旧版本中间 CA 签发时，仍能通过旧版本一直连到根。

**server**：用一张证书在本机启动一个临时 HTTPS 服务，用来让浏览器、curl 或 `client` 做真实连接测试。证书必须显式指定，来源二选一：`--root` + `--cert <引用>`（私钥和证书链自动从目录中读取：`crt`、`key`、`chain`），或 `--cert <文件>` + `--key <文件>`（任意 PEM 文件）。`--cert` 指的是**终端证书**，也就是证书目录下的 `crt` 文件；给 `fullchain` 也可以，工具取第一张作为服务器证书，其余的作为中间证书链发给客户端。`--chain <文件>` 可以额外指定中间证书链（即 `chain` 文件，不含根 CA）；指定时以它为准。根 CA 不需要发给客户端。

- `--addr`：监听地址，默认 `127.0.0.1:8443`；端口写 `0` 时由系统分配，启动后打印实际端口。
- 服务对任何路径都返回 200，响应体是一段文本（服务器证书的主题、序列号、到期时间、SHA-256 指纹），因此用浏览器打开就能看到服务端用的是哪张证书。
- 启动时打印监听地址、证书主题、SAN、到期时间和本地检查结果（证书过期、名称不在 SAN 中等问题只提示，不阻止启动——启动一张有问题的证书正是为了观察客户端的反应）。
- 每完成一次 TLS 握手打印一行：客户端地址、协商出的 TLS 版本和密码套件、是否提供了客户端证书及其主题。
- `--client-ca <CA 证书文件或引用,可多个>`：要求并校验客户端证书（双向认证）。客户端证书必须由其中某一个 CA 签发且在有效期内。不指定时不要求。
- 服务一直运行到按 Ctrl-C；`--duration <时长>` 可以让它在指定时间后自动退出。正常结束时退出码为 0。

**client**：连接一个 TLS 服务并验证它返回的证书，相当于一次带完整校验的"curl"。

- `--url <https://...>`（必需）：要连接的地址。主机名用于 SNI 和名称匹配。
- `--addr <host:port>`：实际连接的地址。省略时使用 `--url` 中的地址。这样可以连接 `127.0.0.1:8443`，同时按 `--url` 中的主机名验证证书。
- 信任来源必须显式指定，三选一：`--root <根目录>` 使用根目录中的 `ca-bundle.pem`（所有 CA 的所有版本）并检查吊销；`--ca <文件,文件...>` 使用给定的 CA 证书文件；`--system` 使用操作系统的信任库。一个都不指定，或同时指定多个，都按命令行参数错误处理（退出码 2）。
- 客户端证书（服务端要求双向认证时使用）：`--cert <证书文件>` + `--key <私钥文件>`：`--cert` 指的是客户端自己的那张证书（`crt` 文件），不是 `chain` 或 `fullchain`；文件中有多张证书时取第一张，中间证书（如果有）一并发送。两个必须同时给出，只给其中一个按参数错误处理。私钥可以是明文的，也可以是带口令的加密私钥，口令按第 5 节的顺序获取（私钥同目录的口令文件、`--passphrase-file`、环境变量、终端输入）。如果证书在根目录中，也可以写 `--root` + `--cert <引用>`，私钥自动从目录读取。不指定时不发送客户端证书。
- 验证内容与 `cert verify --root` 相同：证书链能连到受信任的根、在有效期内、`--url` 的主机名与 SAN 匹配、EKU 包含 `ServerAuth`、（使用 `--root` 时）链上没有被吊销的证书。另外要求签名算法和密钥长度不低于签发证书时的标准（SHA-256 及以上，RSA 至少 2048 位）。
- 输出：验证结果和失败原因；服务端返回的整条证书链（每张证书的主题、签发者、到期时间、SHA-256 指纹）；叶证书的 SAN 和剩余有效天数；协商出的 TLS 版本和密码套件；使用 `--root` 时还标出链上哪些证书是该根目录签发的（按序列号匹配）。
- `--insecure`：不校验证书，只连接并输出服务端返回的证书链，同时给出"如果校验会失败的原因"。用于查看有问题的服务端实际返回了什么。此时只要连接成功退出码就是 0，输出中明确标注"未验证"。
- `--timeout <时长>`：连接和握手超时，默认 10 秒。
- 退出码：0 验证通过；1 验证失败（未知 CA、过期、名称不匹配、用途不符、已吊销等）；3 连接失败（无法连接、超时、握手被服务端拒绝，例如没有提供要求的客户端证书）。

**cert check**：列出将在 `--within` 时间内到期（含已过期）的证书和中间 CA，以及 `NextUpdate` 将在同一时间内到期的 CRL。没有临期项时退出码为 0，有则退出码为 1，方便脚本判断。

**export**：把证书、私钥、证书链复制到根目录之外的目录，可选导出为 PKCS#12 或 JKS，见 4.8。目标目录中同名文件会被覆盖。

### 4.6 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 验证失败（`verify`、`client`）/ `check` 发现临期证书 |
| 2 | 命令行参数错误 |
| 3 | 其他错误（根目录未初始化、名称不存在、口令错误、IO 错误等）；`client` 连接失败 |

### 4.7 吊销与 CRL

**吊销的对象**：`cert revoke` 只吊销终端证书（包括根 CA 直接签发的证书）。中间 CA 没有单独的吊销命令；唯一的例外是 `ca delete` 删除一个尚未吊销的中间 CA 时，由它的上级 CA 将它吊销（见下文 **ca delete / cert delete**）。需要让一个仍在使用的中间 CA 失效时，用 `ca renew --new-key` 换钥并重新签发其下级。吊销的是**某一个版本**（一个序列号），不是证书名称。

**cert revoke**：`--cert` 指定证书引用，默认吊销当前版本；加 `--serial <十六进制序列号>` 可以吊销 `archive/` 中的某个旧版本。`--reason` 取值 `unspecified`（默认）、`key-compromise`、`ca-compromise`、`affiliation-changed`、`superseded`、`cessation-of-operation`、`certificate-hold`。执行后：

1. 在**实际签发该版本的 CA** 目录下写入 `revoked/<序列号>.json`（吊销时间、原因）。CA 已换过钥时，按 AKI 找到签发它的那个版本；记录仍写在同一个 CA 目录下（`revoked/` 以 CA 为单位，不区分版本）。
2. 吊销的是当前版本时，把 `certs/<name>/` 下的 `crt`、`key`、`key.enc`、`pass`、`chain`、`fullchain` 移入该目录的 `archive/`，与续签相同。此后这个名称可以重新 `cert issue`。
3. 用该 CA 的私钥重新生成它的 `ca.crl`。

**CRL 文件**：每个 CA 目录下的 `ca.crl`，PEM 编码（nginx 的 `ssl_crl` 也使用 PEM）。内容由标准库 `x509.CreateRevocationList` 生成：

- 签发者 = 该 CA 的主题，AKI = 该 CA 的 SKI，用该 CA 的私钥签名。
- `ThisUpdate` = 当前时间减去 `--backdate`；`NextUpdate` = 当前时间加上 `--crl-days`（默认 30 天）。
- CRL 编号 = 随机的 128 位正整数。
- 已吊销条目 = 该 CA 的 `revoked/` 下全部记录，每条带原因代码。

**crl gen**：重新生成 CRL（`--ca` 指定 CA，省略时为所有 CA），用于 `NextUpdate` 到期前的例行更新；未设置 `--crl-url` 的根目录也可以使用。`cert revoke` 会自动重新生成签发 CA 的 CRL，不需要再执行 `crl gen`。

**CA 续签时的处理**：`ca renew` 先把旧的 `ca.crl` 移入 `archive/<旧序列号>.crl`，再由新版本证书重新生成 `ca.crl`（吊销记录不变）。这样由旧版本签发的证书仍然可以用旧版本的 CRL 检查吊销状态。

**CRL 分发地址**：`ca init --crl-url <地址模板>` 设置后，记录在根目录的 `config.json` 中，该根下之后签发的所有中间 CA 和终端证书都带上 CRL Distribution Points 扩展。模板中的 `{ca}` 替换为 CA 的引用路径（根 CA 为 `root`），例如 `http://pki.example.com/crl/{ca}.crl`，对 `dev-issuer` 签发的证书即 `http://pki.example.com/crl/dev-issuer.crl`。不设置时不带该扩展，只能用 `cert verify --root` 做本地吊销检查。`config.json` 可以手工编辑，修改后只影响之后签发的证书。

**发布**：`export --ca <引用>` 会一并复制该 CA 的 `ca.crl`（如果存在），用于放到 HTTP 服务上。工具本身不联网。

**验证时的吊销检查**：

- `cert verify --root`：链上的每个证书（终端证书和中间 CA）都按其签发版本对应的 CRL 检查——当前版本用 `ca.crl`，归档版本用 `archive/<序列号>.crl`。CRL 不存在时跳过该级；存在但签名无效或 `NextUpdate` 已过期时验证失败，并提示执行 `crl gen`；序列号在 CRL 中时验证失败，输出原因。
- `cert verify --cert ... --crl <文件>`：文件模式下可以给出一个或多个 PEM 格式的 CRL（逗号分隔），按签发者主题和 AKI 匹配后检查；给出的 CRL 签名无效或已过期同样导致失败。不给出 `--crl` 时不做吊销检查。

**ca delete / cert delete**：删除一个中间 CA（`ca delete --ca`）或一张终端证书（`cert delete --cert`），包括尚未签发的 CSR。删除是**逻辑删除**，目录不移动内容，只改名：

1. **根 CA 不能删除**：`ca delete --ca .` 报错。确实不需要时手工删除整个根目录。
2. **未吊销的先吊销，再删除**：当前版本尚未吊销时，先按 `cert revoke` 的流程吊销它（写入签发它的 CA 的 `revoked/` 记录，用该 CA 的私钥重新签发 CRL），因此需要**签发者 CA 的口令**。已吊销的（当前版本已吊销，或对中间 CA 而言上级 CA 的吊销记录里已有它）直接进入下一步，不需要口令。尚未签发的 CSR 没有证书可吊销，直接删除。
3. **改名**：把该条目的目录改名为 `<名称>.<时间>.deleted`，位置不变（中间 CA 在 `issuers/` 下，证书在 `certs/` 或 `issuers/<name>/certs/` 下）。`<时间>` 是删除时刻，格式 `YYYYMMDD-HHMMSS`，例如 `issuers/dev-issuer.20261213-091500.deleted`。目录里的证书、私钥、吊销记录、归档版本全部原样保留。
4. **确认**：默认删除前打印将要删除的条目（名称、类型、通用名、是否需要先吊销）并要求输入 `y` 确认；`--yes` 跳过确认。

- **删除中间 CA 的前提**：它的下级必须已经处理完——由它签发且仍然有效的证书或中间 CA 要先吊销或删除，否则报错并列出这些下级。已吊销、已删除的下级不阻止删除。根 CA 直接签发的证书属于根 CA 的下级，但根 CA 不可删除，所以不受此限。
- **吊销中间 CA 的方式**：由它的上级 CA（根 CA 或另一个中间 CA）在 CRL 中加入它的序列号，记录写在上级 CA 的 `revoked/` 下，与吊销终端证书完全相同。`cert verify` 检查链时本来就会按每一级的 CRL 检查，因此被删除的中间 CA 签出的证书会因"签发者已被吊销"而验证失败。
- **删除之后**：所有命令（除 `list --include-deleted` 外）忽略 `*.deleted` 目录，就像该条目不存在。名称随之释放，可以用同一名称重新创建中间 CA 或签发证书，新条目使用原来的目录名 `<名称>`，与已删除的目录互不影响。已吊销证书的序列号会保留在签发者 CA 的 CRL 中直到证书到期，这是期望的行为。
- **查看已删除的条目**：`list --include-deleted` 时它们单独占一行，状态为 `已删除`，名称显示为带 `.deleted` 后缀的目录名。
- **恢复**：工具不提供恢复命令。需要时手工把目录名改回 `<名称>`，前提是该名称当前没有被占用。

### 4.8 导出格式

`export` 的 `--format` 取值 `pem`（默认）、`p12`、`jks`：

| 格式 | 参数 | 输出文件 | 内容 |
|---|---|---|---|
| `pem` | 无 | 证书目录的副本 | `crt`、`key`、`chain`、`fullchain`；加 `--encrypted-key` 时还包括 `key.enc` 和 `pass` |
| `p12` | `--export-pass`（必需，见下） | `<out>/<名称>.p12` | 一个密钥条目：私钥 + 证书 + 证书链上的中间 CA（与 `fullchain` 相同，不含根 CA） |
| `jks` | `--export-pass`（必需） | `<out>/<名称>.jks` | 同上，JKS 的 `PrivateKeyEntry`，别名 = 名称 |

- `--export-pass` / `--export-pass-file` / 环境变量 `SMART_PKI_EXPORT_PASS` 是导出文件自己的口令，与私钥目录中的口令文件无关；没有提供且不在终端中时报错。文件权限 0600。
- `--ca <引用>` 同样支持 p12 / jks，导出该 CA 的私钥和证书。
- `--truststore`：只用于 p12 / jks，导出一个信任库而不是密钥库：`<out>/truststore.p12` 或 `<out>/truststore.jks`，内容是根目录下 `ca-bundle.pem` 中的全部 CA 证书（所有版本），每张证书是一个 `trustedCertEntry`，别名 = CA 名称加序列号前 8 位十六进制。供 Java 等客户端验证服务器证书使用。
- 工具没有保存私钥的证书（`cert issue --csr` 且未提供匹配私钥）不能导出为密钥库，会报错。
- PKCS#12 的加密默认使用现代算法（PBES2，AES-256-CBC + PBKDF2），较新版本的 OpenSSL、Java、Windows 和 macOS 都支持；需要兼容老系统时加 `--legacy`，改用 RC2-40 + 3DES。JKS 的加密方式由格式本身固定，无法选择；Java 9 以后导入 JKS 时会提示"专有格式"，这是 Java 的常规提示，不影响使用。
- JKS 要求口令至少 6 个字符，这是 JKS 格式对私钥条目的要求。

## 5. 口令与私钥保护

- **每个私钥都以两种形式保存**（CA、终端证书、`cert gen` 生成的私钥都一样）：`<name>.key` 是不带口令的明文 PKCS#8 PEM，可直接交给 nginx、Node 等程序；`<name>.key.enc` 是带口令的加密私钥，用于需要口令保护私钥的场合。CA 的对应文件是 `ca.key` 和 `ca.key.enc`。
- **口令保存在私钥所在的目录**：`<name>.pass`（CA 为 `ca.pass`），一行文本，权限 0600。私钥、加密私钥和口令都在同一个目录里，整个根目录拷贝到别处后不需要重新输入口令。
- 所有私钥和口令文件的权限都是 0600。需要更高的安全级别时，可以删除目录中的明文私钥 `<name>.key`，工具会改用口令文件解密 `<name>.key.enc`；连口令文件也删除时，工具在需要私钥时按下一条的顺序获取口令。README 中说明这一点。
- **口令的生成**：生成新私钥时（`ca init`、`ca create`、`cert issue --name`、`cert gen`、带 `--new-key` 的续签），如果命令行提供了口令就用它，否则自动生成随机口令（24 字节，URL-safe base64）并写入该私钥目录下的口令文件。续签且不换钥时，沿用原来的私钥、加密私钥和口令文件（或原有的保护状态）。
- **`--protect`：只保存带口令的加密私钥**。`--protect` 默认为 `false`，即上面描述的行为。以下命令可以加 `--protect`：`ca init`、`ca create`、`cert gen`、`cert issue`（生成私钥时），以及续签时带 `--new-key` 的情况。
  - 加了 `--protect` 时，只写入 `<name>.key.enc`，**不写入**明文私钥 `<name>.key`，也**不写入**口令文件 `<name>.pass`。目录中没有任何明文形式的私钥或口令，能读到目录的人拿不到私钥。
  - 口令不能自动生成，必须由使用者提供：终端下输入两遍（两次不一致时重新输入），或者用 `--passphrase-file`、环境变量 `SMART_PKI_PASSPHRASE` 提供；既没有提供口令、也不是在终端下运行时，命令报错。
  - 是否受保护随证书一起记录。之后凡是用到这把私钥的命令，都要求提供口令，获取顺序见下一条；用不到私钥的命令（`show`、`list`、`check`、`verify` 等）照常不需要口令。
  - 续签时不换钥，则保持原有的保护状态不变；加 `--new-key` 时以当时的 `--protect` 为准。例如未加保护的证书用 `--new-key --protect` 续签后，新私钥就是受保护的。
  - `list` 和 `show` 的输出中标明私钥是否受保护（JSON 字段 `protected`）。
  - 口令丢失后无法恢复私钥，只能换新的私钥；根 CA 的私钥丢失时只能重新 `ca init` 并重新签发所有证书。
  - 终端证书也可以使用 `--protect`，但要注意 nginx、Envoy 等服务器需要直接读取私钥文件，不能使用带口令的私钥；需要明文私钥时用 `export` 导出。
- **口令的获取顺序**（目录中没有口令文件、需要解密私钥时）：`--passphrase-file <文件>` > 环境变量 `SMART_PKI_PASSPHRASE` > 终端交互输入（仅在是终端时可用；既没有提供口令也不是终端时报错）。生成新私钥时，命令行或环境变量提供的口令优先于同目录已有的口令文件。
- 加密私钥文件采用标准格式：**加密的 PKCS#8**（PEM 块 `-----BEGIN ENCRYPTED PRIVATE KEY-----`，即 `openssl genpkey` / `openssl pkcs8 -topk8` 的默认输出），不使用任何自定义格式。这样 openssl、nginx、Java 等工具都能直接打开 `<name>.key.enc`，口令就是同目录下的口令文件。
- 写入时固定使用 OpenSSL 的默认参数：PBES2，PBKDF2-HMAC-SHA256 派生密钥（迭代次数不低于 OWASP 对 PBKDF2-HMAC-SHA256 的建议值），AES-256-CBC 加密。读取时支持 OpenSSL 常见输出：PBKDF2 的 PRF 为 HMAC-SHA1 / SHA256 / SHA512，加密算法为 AES-128 / 192 / 256-CBC。口令是否正确在解密时即可判断，不需要额外的校验文件。
- 实现方式：在 `internal/store/dirstore` 中用标准库的 `encoding/asn1`、`crypto/pbkdf2`、`crypto/aes` 实现（约百余行），不为此引入新依赖。`export` 时解密，明文私钥只出现在导出文件或 p12 / jks 包中。
- 派生密钥在一个进程内按盐缓存，避免同一命令中重复计算。

## 6. 存储设计

### 6.1 原则

- 根目录就是全部状态，没有其他文件。
- 命令层和证书逻辑只通过 `Store` 接口访问目录，不直接拼接路径、不直接读写文件。
- 证书和私钥文件在每个修改操作中"要么完整生效，要么保持原状"；修改操作被中断时，已有的证书和私钥不会丢失。`chain` / `fullchain` 和根目录下的 `ca-bundle.pem` 是由证书推导出来的文件，中断后可能暂时与证书不一致，由下一次修改操作或 `export` 重新生成，不需要日志或恢复机制。

### 6.2 写入安全

- 新文件一律"写临时文件 → 刷盘 → 改名为正式文件名"，不直接覆盖已有文件。
- 修改操作期间在根目录下创建锁文件 `.smart-pki.lock`（独占创建），防止两个进程同时修改。进程异常退出留下陈旧锁时给出明确提示，处理策略由实现者决定。
- 这不是为多用户并发设计的；文档中说明"同一根目录同一时间只由一个进程修改"。

### 6.3 存储接口

接口按"业务动作"划分，而不是按文件操作划分，这样将来的数据库实现可以直接照着实现：

```go
// internal/store/store.go
package store

type CARecord struct {
    Ref          string        // 引用，如 "."、"dev-issuer"
    Name, CN     string
    Current      CertInfo      // 证书 DER、主题、序列号、有效期
    Versions     []CertInfo    // 历史版本（archive/ 中的）
    PrivateKey   []byte        // PKCS#8 DER，已解密
    Revoked      []RevokedInfo // revoked/ 下的全部记录
    CRLs         []CRLInfo     // 当前版本和各归档版本对应的 CRL（ca.crl 与 archive/<序列号>.crl）
}
type RevokedInfo struct { /* Serial, RevokedAt, Reason */ }
type CRLInfo struct { /* DER, 签发者序列号, ThisUpdate, NextUpdate */ }
type CertRecord struct {
    Ref, Name, CN string        // 引用，如 "dev-issuer/server1"
    Issuer       string         // 签发者的 CA 引用
    Current      CertInfo
    Versions     []CertInfo
    PrivateKey   []byte         // 工具持有私钥时非空，已解密；读取明文私钥或用口令文件解密都由存储实现完成
}
type CertInfo struct { /* DER, Subject, SANs, Serial, NotBefore, NotAfter, Protected（私钥是否只以带口令形式保存） */ }

type Store interface {
    // 读取（不需要口令；PrivateKey 仅在已提供口令时填充）
    CA(ref string) (*CARecord, error)
    CAs() ([]CARecord, error)                  // 整棵树中的所有 CA
    CABundle() ([]byte, error)                 // 根目录下的 ca-bundle.pem（client --root 使用）
    Cert(ref string) (*CertRecord, error)
    Certs() ([]CertRecord, error)              // 所有签发者下的所有证书
    Pending(name string) (*PendingRecord, error) // csr/<name>/
    PendingAll() ([]PendingRecord, error)

    // 修改（证书和私钥文件要么完整生效，要么保持原状；链文件见 6.1）
    InitRoot(ca CARecord) error                                    // ca init
    CreateIntermediate(issuerRef string, ca CARecord, chainPEM []byte) error   // ca create
    CreatePending(name string, keyDER []byte, passphrase []byte, csrPEM []byte) error // cert gen；存储实现写出 key / key.enc / pass
    IssueCert(issuerRef string, cert CertRecord, chainPEM []byte) error  // cert issue、cert import（含从 pending 移入私钥的情况；cert import 时证书原样写入）
    RenewCA(ref string, version CertInfo, newKeyDER, newPassphrase []byte) error         // ca renew；newKeyDER 为空表示沿用原私钥
    WriteRootCross(crossPEM []byte) error                                         // 根 CA 换钥续签：把交叉签名证书写到 ca-cross.pem 最前面（保留已有的）
    RenewCert(ref string, version CertInfo, newKeyDER, newPassphrase, chainPEM []byte) error // cert renew
    RevokeCert(certRef string, serial *big.Int, info RevokedInfo) error   // cert revoke；serial 为 nil 表示当前版本，此时按续签的方式把当前文件移入 archive/
    WriteCRL(caRef string, crlDER []byte) error                             // crl gen / revoke 后写入 ca.crl
    MarkDeleted(ref string, timestamp string) error                        // ca delete / cert delete：目录改名为 <名称>.<时间>.deleted
    Config() (RootConfig, error)                                            // 读取 config.json（crl_url）

    Close() error
}
```

- `IssueCert` 和 `RenewCert` 负责写出 `<name>.crt`、`<name>.key` 和两个链文件，并处理 `archive/`；`CreateIntermediate` 负责写出 `ca.crt`、`ca.key` 并刷新根目录下的 `ca-bundle.pem`；`RenewCA` 负责刷新根目录下的 `ca-bundle.pem`，以及其下所有证书的两个链文件（内容均由上层计算后传入）。
- 私钥的读取（明文文件、或口令文件 + 加密文件）、口令文件的生成和私钥加解密完全由存储实现负责，上层只在生成新私钥时传入使用者指定的口令（未指定时为 nil，由存储实现生成随机口令）。
- `RenewCA` 先把旧的 `ca.crl` 移入 `archive/<旧序列号>.crl`；新的 `ca.crl` 由上层计算后用 `WriteCRL` 写入。
- 第一版实现：`internal/store/dirstore`（目录）。将来新增 `sqlitestore` 等实现，把 `CARecord` / `CertRecord` / `PendingRecord` 映射为表，命令层不需要改动。
- 接口方法的具体签名由实现者调整，但必须保持两条约束：上层不接触文件布局和口令派生；证书和私钥文件在每个修改操作中要么完整生效，要么保持原状。
- 第一版实现中，链文件的文件名与 4.2 一致（`<name>.chain.pem`，不是 `<name>-chain.pem`）。

## 7. 证书规格

| 项目 | 根 CA | 中间 CA | 终端证书 |
|---|---|---|---|
| BasicConstraints | `CA:TRUE`，critical | `CA:TRUE`，critical | `CA:FALSE`，critical |
| KeyUsage | `CertSign` + `CRLSign`，critical | `CertSign` + `CRLSign`，critical | `DigitalSignature`（RSA 另加 `KeyEncipherment`），critical |
| ExtendedKeyUsage | 无 | 无 | 由 `--eku` 决定，默认 `ServerAuth`；可加 `ClientAuth` |
| 默认有效期 | 60 年 | 10 年 | 5 年 |
| 签名者 | 自签 | 上级 CA | 任一中间 CA 或根 CA |
| SAN | 无 | 无 | 来自 `--san` 或 CSR |
| CRL Distribution Points | 无 | 根目录设置了 `crl-url` 时带上 | 同左（见 4.7） |

- 序列号：`crypto/rand` 生成的正整数，至少 128 位。
- SKI：由公钥计算得到；AKI：签发者的 SKI。
- 签名算法：ECDSA 密钥用 ECDSA-with-SHA256，RSA 用 SHA256-with-RSA，Ed25519 用 Ed25519。签发者和被签发者密钥类型可以不同。
- 密钥类型：`--key` 取值 `ecdsa-p256`（默认）、`ecdsa-p384`、`ecdsa-p521`、`rsa-2048`、`rsa-4096`、`rsa-8192`、`ed25519`。RSA 使用标准的 PKCS#1 v1.5 签名（`SHA256-with-RSA`）；ECDSA 默认使用 NIST P-256 曲线，签名哈希统一为 SHA-256；Ed25519 使用 `crypto/ed25519`。私钥文件（`key` 和 `key.enc`）统一使用 PKCS#8 编码，因此三种算法的文件格式相同。CSR 中 RSA 公钥的签名同样是 `SHA256-with-RSA`。`--new-key` 续签时可以用 `--key` 换成另一种算法。导出 p12 / jks 时三种算法都可以封装，但 Java 等外部程序对 Ed25519 的支持取决于其版本。
- 有效期上限：下级证书的 `not_after` 不得超过其签发者的 `not_after`；超过时截断到签发者的到期时间，并给出提示。
- 生效时间（`--backdate`）：所有新签发的证书（根 CA、中间 CA、终端证书，包括首次签发和续签）的 `not_before` 为"当前时间减去 `--backdate`"，默认 `1d`（24 小时）。取值支持 `500ms`、`10s`、`1h`、`1d` 这类时长写法，`--backdate 0` 表示从当前时间生效。这样在时钟略有偏差的机器上，刚签发或刚续签的证书不会因为"尚未生效"而验证失败。
- 默认有效期按年计算：`--days` 省略时，到期时间为生效时间加上默认年数（根 CA 60 年、中间 CA 10 年、终端证书 5 年，见上表），这样不受闰年影响；给出 `--days` 时按天数计算。
- **注意**：macOS 和 iOS 对 TLS 服务器证书要求有效期不超过 825 天，超过即拒绝连接。终端证书默认 5 年，所以用于 HTTPS 服务并需要在苹果设备上访问的证书，签发时应加 `--days 398`（或不超过 825 的其他值）。`cert issue` 在签发 `--eku server` 且有效期超过 825 天的证书时打印一条提醒，但不阻止。
- 到期时间：`not_after` 为"当前时间加上 `--days`"，从当前时间起算，不受 `--backdate` 影响；所以实际有效时长等于 `--days` 加上 `--backdate`。
- `--san` 格式：`dns:<name>`、`ip:<addr>`、`email:<addr>`、`uri:<uri>`，逗号分隔。`dns` 可省略前缀。
- `--purpose` 取值：`server`、`client`、`any`，默认 `server`。
- 私钥文件格式：未加密时为 PKCS#8 PEM；加密时见第 5 节。

## 8. 代码结构

- 实现过程中每完成一个模块就提交一次 git，提交信息用中文。
- **交付物**：
  - 设计文档（本文档，`docs/superpowers/specs/`）。
  - 源代码和测试。
  - `README.md`：简介、安装、快速上手、命令说明、手工导入已有 CA 的方法、私钥保护（`--protect`）的说明、根 CA 换钥的说明、常见问题。
  - 构建脚本（`Makefile`）：格式检查、静态检查、运行测试、本地构建。
  - 多平台编译：在 `Makefile` 中提供交叉编译目标，产出 Linux、macOS、Windows 的 amd64 和 arm64 可执行文件（纯 Go，无 CGO）。
  - 开源许可证：Apache License 2.0（`LICENSE` 文件）。

模块路径 `github.com/imsilence/smart-pki-go`，可执行文件名 `smart-pki`，`go.mod` 中声明 `go 1.27.4`。

```
cmd/smart-pki/main.go          入口
internal/cli/                  cobra 命令定义、参数解析、输出格式化
internal/pki/                  证书逻辑：生成密钥、构造 CSR、构造证书、签名、续签、验证（纯函数，不接触存储）
internal/store/                Store 接口与记录类型
internal/store/dirstore/       目录实现：目录布局、归档、原子写入、锁、私钥加解密
internal/passphrase/           口令获取（文件 / 环境变量 / 终端）
internal/export/               PKCS#12、JKS 封装（只依赖证书、私钥和链的字节，不接触存储）
internal/tlstest/              server / client：启动测试用 HTTPS 服务、发起 TLS 连接并验证（只接收证书、私钥、信任池等字节，不接触存储）
```

依赖：`github.com/spf13/cobra`；`golang.org/x/term`（仅用于终端输入口令时关闭回显）；`software.sslmate.com/src/go-pkcs12`（PKCS#12 编码）；`github.com/pavlo-v-chernykh/keystore-go/v4`（JKS 编码）。四个都是纯 Go，无 CGO，跨平台。`go.mod` 的 Go 版本不低于 1.24（标准库 `crypto/pbkdf2` 从该版本开始提供）。

## 9. 测试

- `internal/pki`：生成根 CA → 中间 CA → 终端证书，用 `x509.Certificate.Verify` 验证链能通过；续签后的证书主题、SAN 不变、序列号改变；`--new-key` 后公钥改变；有效期截断规则；默认 `--backdate` 为 24 小时、`--backdate 0` 时从当前时间生效、到期时间不受 `--backdate` 影响；各种密钥类型组合的签发与验证；过期、域名不匹配、用途不符时验证失败。
- `internal/store/dirstore`：每个修改操作执行后目录布局符合 4.1；链文件内容正确：`chain` 不含终端证书和根、`fullchain` 等于终端证书加 `chain`，且第一张是直接签发者；签发者为根 CA 时不生成 `chain`；根目录下的 `ca-bundle.pem` 包含根 CA 和所有中间 CA 的当前版本及归档版本；归档文件的文件名正确；续签中途模拟失败（注入错误）后旧文件仍在原位置或已在 `archive/` 中，没有丢失；错误口令在读取私钥时报错；工具写出的 `key.enc` 能用 `openssl pkey -passin file:pass` 读回，与 `key` 是同一把私钥；用 openssl 生成的加密私钥（`-v2 aes-256-cbc` 和 `-v2prf hmacWithSHA512` 两种参数）替换 `key.enc` 并把口令写入 `pass` 后，工具仍能读取；`.smart-pki.lock` 存在时给出提示；换钥续签中间 CA 后，旧终端证书的 `chain` 使用归档中的旧版本。
- `internal/cli`：用 cobra 的 `SetArgs` 对每条命令做端到端测试，覆盖第 4 节的典型流程：`ca init` → `ca create` → `cert gen` + `cert issue --csr` → `cert issue` → `export` → 用标准库验证导出的文件；续签后旧版本在 `archive/` 中；续签中间 CA 后由旧版本签发的终端证书仍能验证通过；根 CA 用原私钥续签后所有证书仍能验证通过；根 CA 换钥续签后生成 `ca-cross.pem`，换钥前后签发的中间 CA 和终端证书都能验证通过，只把旧根证书（`archive/` 中的）作为信任锚时也能验证通过新私钥签发的证书，`chain` 文件末尾附有交叉签名证书；根 CA 换钥两次后 `ca-cross.pem` 有两张证书，只信任最初根证书的锚仍能验证通过；已过期的证书可以续签；带 `--protect` 的 `ca init`、`ca create`、`cert issue` 的目录中没有明文私钥和口令文件，不提供口令时需要私钥的命令报错，提供口令（文件、环境变量）后成功，`show` / `list` / `verify` 不需要口令；不带 `--protect` 时目录中有明文私钥和口令文件；`cert check` 在临期时退出码为 1。
- `internal/pki`（吊销）：生成的 CRL 能用对应 CA 的证书验签，包含正确的吊销序列号和原因；`crl_url` 设置后签发的证书带有 CDP 扩展，未设置时没有；验证时序列号在 CRL 中则失败，CRL 过期或签名无效则失败，CRL 缺失则通过；CA 换钥续签后，旧版本签发的已吊销证书用归档的 CRL 检查，结果仍为已吊销。
- `internal/export`：导出的 p12 能用 `go-pkcs12` 的解码函数读回，环境中已安装 openssl 时再用 `openssl pkcs12 -info` 验证；导出的 JKS 能用 `keystore-go` 读回，条目数、别名、私钥与证书链正确；`--truststore` 导出的条目数等于 `ca-bundle.pem` 中的证书数；`--legacy` 导出的 p12 同样可以读回。
- `internal/tlstest`：在回环地址上用随机端口启动 `server`，再用 `client` 连接：证书正确时验证通过；证书已过期、主机名与 SAN 不匹配、签发 CA 不在信任来源中、EKU 不含 `ServerAuth` 时验证失败并给出对应原因；服务端要求客户端证书时，不带证书连接失败（连接错误），带正确的证书通过，服务端打印出客户端证书的主题；`client --cert` 和 `--key` 只给其中一个时按参数错误退出；客户端使用带口令的加密私钥时能正常连接；已吊销的证书用 `--root` 验证失败；`--insecure` 连接过期的证书时成功，并输出"未验证"和失败原因；`--url` 主机名与 `--addr` 不同时按 `--url` 的主机名验证。
- `internal/cli`：`server` 不给证书、`client` 不给信任来源或给出多个时，按参数错误退出（退出码 2），不会发起连接。
- `internal/cli`：用 `server --addr 127.0.0.1:0 --duration` 启动后从输出中得到实际端口，再用 `client --root` 连接，端到端跑通；`client` 的 `--json` 输出可以被反序列化。
- `internal/cli`（`list`）：`list` 输出的条目数等于根目录下的根 CA、中间 CA、证书和待签发 CSR 的总数；类型的划分与证书的 CA 标志一致（非 CA 的证书都归为 `cert`）；签发者、用途、有效期起始、到期时间各列与证书内容一致（`server1` 一行签发者为 `dev-issuer`、用途为 `server`）；`--type` 过滤正确；`--include-archived` 时归档版本单独占一行；已吊销的证书状态显示为已吊销；`--json` 可以被反序列化。
- `internal/cli`：名称全局唯一：在不同签发者下用同一名称签发证书报错；创建与已有证书同名的中间 CA（或反之）报错；手工在目录中造出重名后，`cert list` 报错并列出冲突名称；`--cert server1` 短引用与全引用等价；`--cert` 指向中间 CA 时，`server`、`client`、`export`、`cert verify` 报错，退出码为 3。
- `internal/cli`：`ca import` 导入根 CA 后可以创建中间 CA 并签发证书；导入中间 CA 后可以签发证书，`cert verify` 通过；证书与私钥不匹配、证书不是 CA 证书、上级 CA 不在根目录中、名称已占用、根目录已有根 CA 时报错且不留下任何文件；加密的输入私钥可以用口令解开并导入。
- `internal/cli`：`cert import` 导入后 `list` 中出现该证书，`cert verify` 通过，带私钥导入时可以 `cert renew`；签发者不匹配、证书是 CA 证书、私钥不匹配、名称已占用时报错且不留下任何文件；`cert issue --from-cert` 得到的证书主题、SAN、密钥用途与模板一致，签发者是指定的 CA，`cert verify` 通过；不给 `--key` 时沿用模板的公钥且目录下没有私钥文件；`--new-key` 时公钥与模板不同。
- `internal/cli`：`cert delete` 对未吊销的证书先吊销再删除，目录改名为 `<名称>.<时间>.deleted`，之后 `list` 中不再出现，同一名称可以重新签发；对已吊销的证书直接删除且不要求口令；`ca delete --ca .` 报错；删除仍有有效下级的中间 CA 报错并列出下级；被删除的中间 CA 签出的证书 `cert verify` 失败；`list --include-deleted` 列出已删除的条目。
- `internal/cli`：`cert revoke` 后 `cert verify` 以退出码 1 失败并输出原因；`crl gen` 刷新 `ca.crl` 的 `NextUpdate`；吊销当前版本后同名可以重新签发；导出 p12 / jks 后文件权限为 0600。
- `internal/cli`（解析）：`cert show --cert` 对 PEM 文件、DER 文件、多证书文件和 CSR 都能输出上述字段；`--json` 可以被反序列化；`--field enddate` 只输出一个值；全部密钥类型（三种 ECDSA 曲线、三种 RSA 长度、Ed25519）的证书都能正确显示公钥算法和长度。

## 10. 实现者可以自行决定的事项

- PBKDF2 的迭代次数（不低于 OWASP 对 PBKDF2-HMAC-SHA256 的建议值）。
- 陈旧锁文件的处理策略。
- cobra 参数的短选项、别名、帮助文案措辞。
- 错误信息和普通输出（非 JSON）的具体格式。
- 测试的组织方式与粒度。
- PKCS#12 的具体加密参数（迭代次数、盐长度），以及现代模式下各算法的组合。

## 11. 待确认事项

- （无）此前的问题已全部确认：不提供签发已过期证书的能力（已列入非目标）；终端证书默认有效期 5 年对苹果设备的影响见第 7 节的注意事项。

## 12. 后续可能的演进（不在第一版范围内）

- 新增 SQLite 实现 `Store` 接口，并提供把现有根目录导入数据库的命令。
- OCSP 响应生成。
- 单独的中间 CA 吊销命令（不删除，只通过上级 CA 的 CRL 吊销；目前只在 `ca delete` 中使用）。
