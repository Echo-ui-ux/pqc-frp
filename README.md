# PQC-FRP

基于官方 [FRP](https://github.com/fatedier/frp) v0.72.0（commit `bafec21abce5f91ae4a05b4bd19c55543c263128`）改造的后量子加密 FRP。

PQC-FRP 在 frpc 与 frps 之间同时提供 **TLS 1.3 混合后量子密钥交换** 和 **ML-DSA-65 双向身份认证**，并拒绝或禁用无法执行同一策略的旁路入口。它面向希望提前抵御“先保存密文、以后再量子解密”风险的自建 FRP 场景。

---

## 1. 项目介绍

### 1.1 是什么

PQC-FRP 是 frp v0.72.0 的完整源码分支，不是补丁包，也不是重新实现的代理协议。基于 TCP 的功能（TCP 代理、TCPMux 等）保留，但客户端到服务端的连接被强制要求：

1. **传输层**：TLS 1.3，密钥交换只允许 `X25519MLKEM768`（X25519 与 ML-KEM-768 的混合组，FIPS 203）。
2. **身份层**：在 TLS 通道内执行 ML-DSA-65（FIPS 204）双向身份握手，双方公钥必须预先固定。

### 1.2 解决什么问题

传统 TLS 的密钥交换（如纯 X25519）和证书签名（如 RSA/ECDSA）都不是后量子安全的。攻击者可以先记录加密流量，等量子计算机成熟后再解密，即 “harvest now, decrypt later”。

PQC-FRP 的应对方式：

- 用 `X25519MLKEM768` 保护连接机密性，即使 X25519 被量子攻破，ML-KEM-768 仍提供保护。
- 用 ML-DSA-65 对双方身份做后量子签名认证，防止身份被量子伪造。
- 身份签名绑定当前 TLS 通道和双方随机数，无法跨连接重放。
- 服务端只信任配置中固定的客户端公钥，客户端也只信任固定的服务端公钥。

### 1.3 安全边界

**受保护的范围：**

- frpc → frps 的 TCP 连接，包括控制连接、工作连接和访客连接。TCPMux 开启时这些流共享同一条物理连接的握手；关闭时每条物理连接各自握手。
- 每条底层 TCP 连接在进入 FRP 消息解析或 yamux 之前完成 ML-DSA 身份握手。

**不受保护或不能声称完全后量子安全的部分：**

- 公网访问者 → frps 代理端口这一段连接。
- frpc → 本地应用这一段连接。
- X.509 证书仍使用传统算法（示例脚本使用 RSA 3072）。ML-DSA 只保护身份层，证书链本身不是后量子安全的。
- TLS 协议实现（Go 标准库）自身的漏洞不在本项目覆盖范围内。
- 未实现基于 ML-DSA 的 X.509 证书，因为 Go 标准库尚不支持。
- 本项目尚未经过独立密码学审计，不应直接用于生产环境。

### 1.4 已知限制

- frpc 只支持 `tcp` 传输；`kcp`、`quic`、`websocket`、`wss` 会被配置校验拒绝。
- frps 不允许启用 `kcpBindPort`、`quicBindPort`、`sshTunnelGateway.bindPort`。
- 必须是 TLS + 双向证书校验；frps 必须处于强制 TLS 模式（配置 `trustedCaFile` 后会自动把 `transport.tls.force` 置为 true，也可显式配置）。
- 两端都必须是 PQC-FRP 二进制，原版 frp 无法与它建立连接。
- 每个客户端应使用独立的 ML-DSA 密钥，密钥文件必须妥善保管。
- 仅验证了 Linux/Windows/macOS/FreeBSD 的编译打包；运行验证以 Linux 为主。

---

## 2. 怎么使用（两台 Linux 服务器）

以下流程以：

- **A 服务器**：公网 frps
- **B 服务器**：内网 frpc
- 代理目标：B 的 `127.0.0.1:8080` 映射到 A 的 `127.0.0.1:18080`

### 2.1 获取二进制

在 A、B 上分别下载对应架构的构建产物。先确认架构：

```bash
uname -m   # x86_64 对应 amd64，aarch64 对应 arm64
```

**方式一（推荐）：从 GitHub Releases 下载，免登录公开直链。**

以 v0.72.0-pqc.1 版本、amd64 架构为例（arm64 把 `amd64` 换成 `arm64`）：

```bash
wget https://github.com/Echo-ui-ux/pqc-frp/releases/download/v0.72.0-pqc.1/pqc-frp-v0.72.0-pqc.1-linux-amd64.zip
unzip pqc-frp-v0.72.0-pqc.1-linux-amd64.zip -d ./pqc-frp-bin
cd ./pqc-frp-bin
sha256sum -c SHA256SUMS
chmod +x frps frpc pqc-keygen
./frps -v   # 应输出 0.72.0-pqc.1
./frpc -v
```

所有版本和平台见 [Releases 页面](https://github.com/Echo-ui-ux/pqc-frp/releases)。整包校验和文件为 `pqc-frp-<版本>-checksums.txt`（对 zip 文件本身）。

**方式二：从 GitHub Actions 下载（需要已登录 `gh`，适合取未发版的最新构建）：**

```bash
gh run list -R Echo-ui-ux/pqc-frp --workflow pq-build.yml --limit 5
# 取最新一次成功的 RUN_ID
gh run download RUN_ID -R Echo-ui-ux/pqc-frp -n pqc-frp-linux-amd64 -D ./pqc-frp-bin
cd ./pqc-frp-bin
sha256sum -c SHA256SUMS
chmod +x frps frpc pqc-keygen
./frps -v
```

每个产物包含 `frpc`、`frps`、`pqc-keygen`、示例配置、README、LICENSE 和 `SHA256SUMS`。

也可以从源码自行编译（要求 Go 1.27 或更高）：

```bash
git clone https://github.com/Echo-ui-ux/pqc-frp.git
cd pqc-frp
CGO_ENABLED=0 go build -tags frpc,noweb -o bin/frpc ./cmd/frpc
CGO_ENABLED=0 go build -tags frps,noweb -o bin/frps ./cmd/frps
CGO_ENABLED=0 go build -o bin/pqc-keygen ./cmd/pqc-keygen
```

### 2.2 生成证书与 ML-DSA 密钥

在可信的离线管理机上克隆源码，使用仓库内脚本：

```bash
git clone https://github.com/Echo-ui-ux/pqc-frp.git
cd pqc-frp

# 域名或 IP 必须与客户端 transport.tls.serverName 完全一致
python3 pq-frp/create-certs.py --server-name frps.example.com --output certs
```

生成 ML-DSA 身份密钥：

```bash
./bin/pqc-keygen -dir certs -name server
./bin/pqc-keygen -dir certs -name client
```

> 如果使用下载的构建产物而不是源码编译，请把 `./bin/pqc-keygen` 换成产物目录下的 `./pqc-keygen`；证书脚本需要管理机具备 `python3` 和 `openssl`。

会得到：

- 服务端：`certs/server.pqkey`、`certs/server.pub`
- 客户端：`certs/client.pqkey`、`certs/client.pub`
- 公钥指纹形如 `sha256:...`，用于线下核对

注意：

- `create-certs.py` 和 `pqc-keygen` 都拒绝覆盖已存在的目录/文件。
- `ca.key` 只留在签发机器上，必须离线保管。
- 每个真实客户端都应生成自己独立的 ML-DSA 密钥。

### 2.3 分发文件

先在 A、B 上创建目录：

```bash
sudo mkdir -p /opt/pqc-frp
```

然后分发：

```bash
# A 服务器
scp certs/server.crt certs/server.key certs/ca.crt certs/server.pqkey certs/client.pub root@A:/opt/pqc-frp/
scp frps root@A:/opt/pqc-frp/

# B 服务器
scp certs/client.crt certs/client.key certs/ca.crt certs/client.pqkey certs/server.pub root@B:/opt/pqc-frp/
scp frpc root@B:/opt/pqc-frp/
```

最终文件布局：

| 文件 | A（frps） | B（frpc） |
|---|---|---|
| 自己的 ML-DSA 私钥 | `server.pqkey` | `client.pqkey` |
| 对端 ML-DSA 公钥 | `client.pub` | `server.pub` |
| TLS 证书 | `server.crt` / `server.key` | `client.crt` / `client.key` |
| CA 公钥 | `ca.crt` | `ca.crt` |

### 2.4 服务端配置

`/opt/pqc-frp/frps.toml`：

```toml
bindAddr = "0.0.0.0"
bindPort = 7000
proxyBindAddr = "127.0.0.1"

# 旁路入口必须关闭，否则 frps 拒绝启动
kcpBindPort = 0
quicBindPort = 0

transport.tcpMux = true
transport.tls.force = true
transport.tls.certFile = "server.crt"
transport.tls.keyFile = "server.key"
transport.tls.trustedCaFile = "ca.crt"

# 自己的 ML-DSA 私钥 + 允许接入的客户端公钥
transport.pq.keyFile = "server.pqkey"
transport.pq.trustedPeerKeys = ["client.pub"]

auth.token = "替换为两端相同的随机值"

# 表必须放在文件末尾，否则后面的顶层键会被解析到该表下面
[sshTunnelGateway]
bindPort = 0
```

生成共享 token：

```bash
openssl rand -hex 32
```

将结果同时填入 A 和 B 的 `auth.token`。

如果接入多个客户端，把每个客户端各自的公钥文件都加入列表，例如 `transport.pq.trustedPeerKeys = ["client1.pub", "client2.pub"]`；不要共用同一个客户端私钥。

### 2.5 客户端配置

`/opt/pqc-frp/frpc.toml`：

```toml
serverAddr = "frps.example.com"
serverPort = 7000

transport.protocol = "tcp"
transport.tcpMux = true
transport.tls.enable = true
transport.tls.disableCustomTLSFirstByte = true
transport.tls.serverName = "frps.example.com"
transport.tls.certFile = "client.crt"
transport.tls.keyFile = "client.key"
transport.tls.trustedCaFile = "ca.crt"

# 自己的 ML-DSA 私钥 + 允许信任的服务端公钥
transport.pq.keyFile = "client.pqkey"
transport.pq.trustedPeerKeys = ["server.pub"]

auth.token = "与服务端相同的随机值"

[[proxies]]
name = "example"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8080
remotePort = 18080
```

关键点：

- `transport.tls.serverName` 必须与证书 SAN 一致。`serverAddr` 可用 IP，但 `serverName` 要填证书中的域名。
- `trustedPeerKeys` 填**对方**的公钥文件，不要填自己的。
- 配置中的相对路径按进程工作目录解析，systemd 必须设置 `WorkingDirectory=/opt/pqc-frp`。

多个代理：在配置文件里写多个 `[[proxies]]` 块即可。每个代理的 `name` 必须唯一，`remotePort` 在同一 frps 上不能与其他 TCP 代理冲突。例如同时暴露 SSH 和一个 Web 服务：

```toml
[[proxies]]
name = "ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6022

[[proxies]]
name = "web"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8080
remotePort = 18080
```

代理端口默认只绑定在 frps 的 `proxyBindAddr`（示例为 `127.0.0.1`），要公网访问需自行调整并放行防火墙。

### 2.6 systemd 启动与开机自启

两台机器都创建运行用户并设置权限：

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin frp
sudo chown -R frp:frp /opt/pqc-frp
sudo chmod 600 /opt/pqc-frp/*.key /opt/pqc-frp/*.pqkey /opt/pqc-frp/*.toml
```

写好配置后、启动服务前，先用内置的 `verify` 子命令校验两端配置（配置文件权限已收紧为 600，需以 `frp` 用户执行）：

```bash
# A（frps），期望输出：frps: the configuration file ... syntax is ok
sudo -u frp /opt/pqc-frp/frps verify -c /opt/pqc-frp/frps.toml

# B（frpc），期望输出：frpc: the configuration file ... syntax is ok
sudo -u frp /opt/pqc-frp/frpc verify -c /opt/pqc-frp/frpc.toml
```

`verify` 会执行与启动时完全相同的配置加载和 PQC 校验规则（缺失 `transport.pq.*`、未强制 TLS、误开 KCP/QUIC 等都会在这里报出来），通过后再继续下面的 systemd 步骤。

A 创建 `/etc/systemd/system/pqc-frp-server.service`：

```ini
[Unit]
Description=PQC-FRP server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=frp
Group=frp
WorkingDirectory=/opt/pqc-frp
ExecStart=/opt/pqc-frp/frps -c /opt/pqc-frp/frps.toml
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
```

B 创建 `/etc/systemd/system/pqc-frp-client.service`：

```ini
[Unit]
Description=PQC-FRP client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=frp
Group=frp
WorkingDirectory=/opt/pqc-frp
ExecStart=/opt/pqc-frp/frpc -c /opt/pqc-frp/frpc.toml
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
```

启用：

```bash
sudo systemctl daemon-reload
# A
sudo systemctl enable --now pqc-frp-server
# B
sudo systemctl enable --now pqc-frp-client
```

`ProtectSystem=strict` 会使文件系统只读。默认日志输出到 stdout，由 journald 收集，不受影响；如果你在配置中把日志写入文件，需要额外添加 `ReadWritePaths=`。

### 2.7 防火墙

只放行控制端口 7000：

```bash
# firewalld
sudo firewall-cmd --permanent --add-port=7000/tcp && sudo firewall-cmd --reload

# 或 ufw
sudo ufw allow 7000/tcp
```

`proxyBindAddr = "127.0.0.1"` 表示代理端口默认只在本机可用。需要公网访问时再显式修改并评估风险。

### 2.8 验证

服务状态：

```bash
sudo systemctl status pqc-frp-server --no-pager
sudo systemctl status pqc-frp-client --no-pager
sudo journalctl -u pqc-frp-server -n 100 --no-pager
sudo journalctl -u pqc-frp-client -n 100 --no-pager
```

**握手与登录成功**。代码没有单独打印“握手成功”一行，成功表现为：

- B 的 frpc 日志出现：
  - `login to server success, get run id [...]`
  - `[example] start proxy success`
- A 的 frps 日志出现：
  - `client login info: ip [...]`
  - `new proxy [example] type [tcp] success`
- 两端都没有身份握手失败日志。

握手失败时的日志取决于被拒绝的一侧：

- frps 拒绝客户端：`PQC-FRP rejected client connection: identity handshake failed: client ML-DSA identity sha256:... is not trusted`
- frpc 拒绝服务端：`PQC-FRP identity handshake failed: server ML-DSA identity sha256:... is not trusted`
- 服务端拒绝后，客户端也可能只看到 `PQC-FRP identity handshake failed: ... EOF` 或连接被重置。

通常是对端公钥没有加入 `trustedPeerKeys`，或两端公钥文件放反。

**代理连通性**。在 B 上启动临时后端：

```bash
mkdir -p /tmp/pqc-demo && cd /tmp/pqc-demo
python3 -m http.server 8080 --bind 127.0.0.1
```

在 A 上验证：

```bash
curl -v http://127.0.0.1:18080/
ss -lntp | grep 18080
```

返回 HTTP 200 表示控制连接、ML-DSA 身份握手、工作连接和 TCP 代理链路均正常。

**确认非 TLS 被拒绝**：

```bash
sudo journalctl -u pqc-frp-server | grep "PQC-FRP rejected a non-TLS client connection"
```

出现该日志说明明文连接已被拒绝，属于预期行为。

### 2.9 常见报错

| 报错 | 原因 |
|---|---|
| `PQC-FRP requires transport.pq.keyFile` | 未配置 ML-DSA 私钥 |
| `PQC-FRP requires transport.pq.trustedPeerKeys` | 未配置对端公钥 |
| `PQC-FRP requires transport.tls.force to be true` | frps 未强制 TLS |
| `PQC-FRP requires client certificate verification...` | frps 未配置 `trustedCaFile` |
| `PQC-FRP disables kcpBindPort` / `quicBindPort` / `sshTunnelGateway.bindPort` | 配置校验阶段发现仍启用了对应入口；运行时对应错误为 `PQC-FRP disables KCP, QUIC and SSH tunnel gateway listeners` |
| `PQC-FRP requires transport.protocol to be "tcp", got ...` | frpc 使用了 kcp/quic/websocket/wss |
| `... is not trusted` | 对端公钥未加入 `trustedPeerKeys` |
| `x509: certificate signed by unknown authority` | 两端 CA 不一致或未配置 `trustedCaFile` |
| `x509: certificate is valid for ..., not ...` | `serverName` 与证书 SAN 不一致 |

### 2.10 关键坑清单

1. 两端都必须是 PQC-FRP 二进制，原版 frp 无法连接。
2. `trustedPeerKeys` 是对方的公钥，不是自己的。
3. `serverName` 必须与证书 SAN 一致；IP 证书和域名证书不能混用。
4. 相对路径受 `WorkingDirectory` 影响，systemd 中必须设置正确。
5. 私钥和配置文件权限 600，属主必须是运行用户 `frp`。
6. 两端 token 必须一致。
7. frps 不要启用 KCP、QUIC、SSH 网关；frpc 不要使用非 TCP 协议。
8. 每个客户端使用独立 ML-DSA 密钥，不要共用。
9. `create-certs.py` 和 `pqc-keygen` 不覆盖已有文件，重试时换新目录或新名称。
10. `ProtectSystem=strict` 下如果配置了文件日志，需要 `ReadWritePaths=`。
11. 防火墙只需放行 7000/tcp，除非你主动暴露代理端口。
12. 示例 systemd 清空了 capability，不适合监听低于 1024 的端口；改用高位端口或按需配置 capability。
13. X.509 证书仍是传统算法，不能宣称整个栈完全后量子安全。
14. 两端 `transport.tcpMux` 必须一致，否则连接无法正常工作；示例均为 true。

---

## 3. 相对原版 frp v0.72.0 的改动

### 3.1 TLS 策略

新增 `pkg/transport/pq_strict.go`：

- 客户端只允许 `transport.protocol = "tcp"` 且 `transport.tls.enable = true`。
- 服务端要求 `transport.tls.force = true`，并要求 `ClientAuth = RequireAndVerifyClientCert` 且配置了 `ClientCAs`。
- 两端统一设置：
  - `MinVersion = MaxVersion = TLS 1.3`
  - `CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}`
  - `SessionTicketsDisabled = true`
- 客户端拒绝 `InsecureSkipVerify` 和缺少客户端证书的配置。

### 3.2 ML-DSA 身份层

新增 `pkg/transport/pq_identity.go`，在 TLS 握手完成后、任何 FRP 消息之前执行：

| 项目 | 实现 |
|---|---|
| 算法 | ML-DSA-65（FIPS 204） |
| 协议标识 | `PQFRPID1` |
| 帧类型 | `1` 客户端 Hello、`2` 服务端 Hello、`3` 客户端证明 |
| 客户端 Hello | `nonceC(32) + publicKeyC(1952)` |
| 服务端 Hello | `nonceS(32) + publicKeyS(1952) + signatureS(3309)` |
| 客户端证明 | `signatureC(3309)` |
| 通道绑定 | TLS exporter，label `pqc-frp identity channel binding v1`，长度 32 |
| 签名上下文 | `pqc-frp identity v1` |
| Transcript | SHA-512(`pqc-frp identity transcript v1` + 通道绑定 + 双方 nonce + 双方公钥) |
| 服务端签名 | 对 transcript 签名 |
| 客户端签名 | 对 SHA-512(transcript + signatureS) 签名，绑定服务端签名 |
| 身份 ID | 公钥 SHA-256 指纹，格式 `sha256:<hex>` |
| 超时 | 15 秒 |
| 信任模型 | 对端公钥必须精确命中 `transport.pq.trustedPeerKeys` 中的公钥 |

身份层还会在 `pqTLSBinding` 中再次确认连接为 TLS 1.3、组为 X25519MLKEM768，并用 exporter 派生通道绑定；不满足则直接拒绝。

握手接入点：

- 客户端：`client/connector.go` 的 `realConnect()`，每条底层 TCP 连接在返回给 FRP 之前执行。
- 服务端：`server/service.go` 的 `HandleListener()`，在 TLS 检查之后、yamux/FRP 消息解析之前执行。

因此 TCPMux 开启时握手发生在物理连接上；TCPMux 关闭时控制连接、工作连接、访客连接都会各自握手。

### 3.3 配置校验与入口收敛

新增配置：

```toml
transport.pq.keyFile = "..."
transport.pq.trustedPeerKeys = ["..."]
```

校验规则：

- frpc：生效配置必须为 `protocol = "tcp"` 且 TLS 已启用（两项都有默认值），并配置 `pq.keyFile` 和至少一个 `trustedPeerKeys`。
- frps：TLS 必须处于强制模式（配置 `tls.trustedCaFile` 时 `Complete()` 会自动把 `tls.force` 置为 true，也可显式配置），并配置 `tls.certFile`、`tls.keyFile`、`tls.trustedCaFile`、`pq.keyFile` 和至少一个 `trustedPeerKeys`。
- frps 的 `kcpBindPort`、`quicBindPort`、`sshTunnelGateway.bindPort` 必须为 0。
- 运行时再次校验，避免只依赖配置层。

### 3.4 新增工具与目录

- `cmd/pqc-keygen/main.go`：生成 ML-DSA-65 身份密钥。
  - `-dir`：输出目录，默认 `.`
  - `-name`：文件名前缀，默认 `identity`
  - 输出 `<name>.pqkey`（0600）和 `<name>.pub`
  - 不覆盖已有文件，并打印公钥指纹
- `pq-frp/`：
  - `README.md`：设计、配置与安全边界
  - `frps.example.toml`、`frpc.example.toml`：完整示例
  - `create-certs.py`：本地 CA 与双向 TLS 证书
  - `smoke.py`：真实 frps/frpc 端到端测试

### 3.5 构建与测试

- `go.mod` 升级到 Go 1.27，以使用标准库 `crypto/mldsa` 和 `X25519MLKEM768`。
- 版本号改为 `0.72.0-pqc.1`。
- 新增 `.github/workflows/pq-build.yml`，推送 `main` 或手动触发时执行：
  - `gofmt` 检查
  - `go vet ./pkg/transport`
  - `go test ./pkg/transport`
  - 编译 `client`、`server` 测试包
  - 编译 `frpc`、`frps`、`pqc-keygen`
  - 运行 `pq-frp/smoke.py`
  - 交叉编译 Linux/Windows/macOS/FreeBSD 的 amd64/arm64，共 8 个产物
  - 上传 Artifact，内含二进制、示例配置、文档、LICENSE 和 `SHA256SUMS`
  - push `v*` 标签时额外执行 `release` job：将 8 个平台产物打包为 zip 连同整包校验和发布到 GitHub Releases，提供免登录公开直链
- 新增单元测试：
  - `pq_strict_test.go`：策略校验、真实 TLS 混合握手、拒绝纯 X25519、拒绝 TLS 1.2
  - `pq_identity_test.go`：ML-DSA 双向握手、未固定公钥拒绝、非 TLS 拒绝、错误密钥文件拒绝
  - `pq_replay_test.go`：跨连接重放拒绝（旧服务端 Hello 重放到新客户端、旧客户端 Hello 与证明重放到新服务端均失败），以及 rogue server 场景——客户端拒绝伪造身份且只向未固定服务端暴露一条客户端 Hello 帧，任何应用数据（含 FRP 登录消息与 auth.token）都不可能到达它
- `pq-frp/smoke.py` 覆盖：
  - TCPMux 开/关两种模式的真实代理数据往返
  - 多客户端信任：服务端固定多个客户端公钥，两个 frpc 同时接入并各自完成代理往返
  - 断线重连：重启 frps 后 frpc 自动重连并恢复代理
  - 未固定客户端身份被拒绝，并断言服务端日志明确记录 `PQC-FRP rejected client connection` 与 `is not trusted`
  - 示例配置校验：`tomllib` 解析 `frps.example.toml` / `frpc.example.toml` 的顶层结构，并用真实二进制以替换占位符后的示例配置互相连通

### 3.6 修改文件一览

- `client/connector.go`
- `server/service.go`
- `pkg/transport/pq_strict.go`
- `pkg/transport/pq_identity.go`
- `pkg/transport/pq_strict_test.go`
- `pkg/transport/pq_identity_test.go`
- `pkg/transport/pq_replay_test.go`
- `pkg/config/v1/common.go`
- `pkg/config/v1/client.go`
- `pkg/config/v1/server.go`
- `pkg/config/v1/validation/client.go`
- `pkg/config/v1/validation/server.go`
- `cmd/pqc-keygen/main.go`
- `pq-frp/`
- `.github/workflows/pq-build.yml`
- `go.mod`
- `pkg/util/version/version.go`
- `.gitignore`（忽略 `__pycache__/`、`*.pyc`）
- `README.md`

---

## 许可

本项目基于 FRP，保留上游 Apache-2.0 许可证与版权声明，详见 [LICENSE](LICENSE)。

再次强调：本项目尚未经过独立密码学审计，部署到生产环境前必须完成代码审计、协议审查、互操作测试和渗透测试。
