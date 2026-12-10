# PQC-FRP（后量子加密 FRP）

PQC-FRP 基于官方 FRP v0.72.0（commit `bafec21abce5f91ae4a05b4bd19c55543c263128`）改造，为 frpc/frps 的控制连接、工作连接和访客连接提供强制性的后量子密码保护。

本仓库是改造后的完整源码工程，不是补丁包。保留上游 Apache-2.0 许可与版权声明。

## 1. 安全设计

每条 frpc→frps 连接依次建立两层保护：

1. **传输层（TLS 1.3 混合密钥交换）**
   - 仅允许 TLS 1.3，禁止 TLS 1.2 及以下。
   - `CurvePreferences` 只保留 `X25519MLKEM768`（IANA 0x11ec）。该组把 X25519 与 ML-KEM-768（FIPS 203）组合，握手机密性不依赖纯经典密钥交换。
   - 禁用 TLS 会话票据，避免恢复路径绕过策略。
   - 强制双向 X.509 证书校验（`transport.tls.force = true` 与 `trustedCaFile`）。
2. **身份层（ML-DSA-65 双向认证）**
   - 在 TLS 通道内执行 `PQFRPID1` 协议：双方各发送 ML-DSA-65（FIPS 204）公钥、32 字节随机 nonce 和对握 transcripts 的签名。
   - 签名同时绑定 TLS exporter 通道绑定值，因此签名无法被跨连接重放，也无法脱离当前 TLS 通道使用。
   - 对端公钥必须命中本地 `transport.pq.trustedPeerKeys` 固定列表，否则立即拒绝。身份 ID 为公钥的 SHA-256 指纹。
   - 服务端在进入 yamux / FRP 消息解析之前完成校验；客户端在返回连接给 FRP 之前完成校验。

所有 frpc 发起的 TCP 连接（控制连接、工作连接、访客连接，TCPMux 开启或关闭）都会执行 ML-DSA 身份握手。

## 2. 被移除或禁止的入口

为了保证“所有可达客户端入口都受保护”，PQC-FRP 直接拒绝以下配置：

- frpc 非 `tcp` 传输：`kcp`、`quic`、`websocket`、`wss` 一律在启动/连接前报错。
- frps 的 `kcpBindPort`、`quicBindPort`、`sshTunnelGateway.bindPort` 必须为 0，否则 frps 启动失败。
- 明文 TLS（frpc 未启用 TLS、frps 未强制 TLS）无法启动。
- 未配置 CA 的 frps 无法校验客户端证书，启动失败。
- 未配置 ML-DSA 私钥或信任公钥列表，两端都无法启动。

## 3. 构建

要求 Go 1.27 或更高版本（使用标准库 `crypto/mldsa` 与 `crypto/tls` 的混合 PQ 组）。

```sh
go build -tags frpc,noweb -o bin/frpc ./cmd/frpc
go build -tags frps,noweb -o bin/frps ./cmd/frps
go build -o bin/pqc-keygen ./cmd/pqc-keygen
```

## 4. 生成身份密钥

```sh
./bin/pqc-keygen -dir . -name server
./bin/pqc-keygen -dir . -name client
```

分别得到 `server.pqkey` / `server.pub` 与 `client.pqkey` / `client.pub`。工具不会覆盖已存在的文件，私钥权限为 0600。

- 私钥只留在本机，绝不提交到 Git。
- 每个客户端使用独立密钥。
- 服务端把 `client.pub` 加入 `transport.pq.trustedPeerKeys`；客户端把 `server.pub` 加入同一字段。
- 公钥指纹（`sha256:...`）用于线下核对，防止配错文件。

## 5. 证书

ML-DSA 身份层不替代 X.509 mTLS，两者同时生效。证书仍使用传统算法（示例脚本使用 RSA 3072），用于 TLS 证书链校验。可继续使用既有 CA 体系，或使用仓库中的演示脚本：

```sh
python3 pq-frp/create-certs.py --server-name frps.example.com --output certs
```

服务端只需要 `server.crt`、`server.key`、`ca.crt`；客户端只需要 `client.crt`、`client.key`、`ca.crt`。`ca.key` 必须离线保管。

## 6. 配置示例

服务端 `frps.toml`：

```toml
bindAddr = "0.0.0.0"
bindPort = 7000
proxyBindAddr = "127.0.0.1"

transport.tcpMux = true
transport.tls.force = true
transport.tls.certFile = "server.crt"
transport.tls.keyFile = "server.key"
transport.tls.trustedCaFile = "ca.crt"

transport.pq.keyFile = "server.pqkey"
transport.pq.trustedPeerKeys = ["client.pub"]

auth.token = "REPLACE_WITH_RANDOM_SECRET"
```

客户端 `frpc.toml`：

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

transport.pq.keyFile = "client.pqkey"
transport.pq.trustedPeerKeys = ["server.pub"]

auth.token = "REPLACE_WITH_RANDOM_SECRET"

[[proxies]]
name = "example"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8080
remotePort = 18080
```

完整示例见 `frps.example.toml` 与 `frpc.example.toml`。

## 7. 启动

```sh
chmod 600 server.key server.pqkey frps.toml
./frps -c frps.toml
```

```sh
chmod 600 client.key client.pqkey frpc.toml
./frpc -c frpc.toml
```

## 8. 自动化验证

仓库通过 GitHub Actions（`.github/workflows/pq-build.yml`）在每次推送到 `main` 时执行：

- `gofmt` 检查、`go vet ./pkg/transport`；
- `go test ./pkg/transport`：包含真实 TLS 1.3 混合握手、拒绝纯 X25519、拒绝 TLS 1.2、ML-DSA 双向认证成功与拒绝未固定公钥、跨连接重放拒绝（服务端 Hello 重放与客户端 Hello/证明重放均失败）、rogue server 拒绝且客户端不泄漏任何后续数据；
- 编译 frpc/frps 与 pqc-keygen；
- `python3 pq-frp/smoke.py`：使用真实 frps/frpc 进程、mTLS 证书、ML-DSA 身份，验证 TCPMux 开/关两种模式下的双向代理数据、多客户端信任、frps 重启后 frpc 自动重连、未固定客户端身份被拒绝（断言服务端日志），以及示例配置的解析与启动校验；
- 交叉编译 Linux/Windows/macOS/FreeBSD 的 amd64/arm64 产物并上传 Artifact；
- push `v*` 标签时将全部产物发布到 GitHub Releases（公开直链）。

## 9. 安全边界（必须阅读）

- ML-DSA 只解决身份认证的量子威胁；X.509 证书仍使用传统签名算法，但 TLS 1.3 的握手认证依赖证书链，因此**证书体系本身不是后量子安全的**。证书私钥泄露仍可导致该层被攻破，但攻击者仍需 ML-DSA 私钥才能通过身份层。
- TLS 的机密性由 X25519MLKEM768 提供；如果未来 Go 标准库或 TLS 实现出现降级漏洞，本改造不能弥补实现层缺陷。
- 未实现基于 ML-DSA 的 X.509 证书（Go 标准库尚不支持）。这是明确的后续工作。
- 公网访问者→frps 代理端口、frpc→本地应用这两段链路不在保护范围内。
- 本项目尚未经过独立密码学审计，不应直接用于生产环境。部署前必须完成代码审计、协议审查、互操作与渗透测试。

## 10. 许可

上游 FRP 采用 Apache-2.0。本改造保留原许可与版权声明，详见仓库根目录 `LICENSE`。
