# PQC-FRP

后量子加密 FRP（Post-Quantum Cryptography FRP），基于官方 [FRP](https://github.com/fatedier/frp) v0.72.0（commit `bafec21abce5f91ae4a05b4bd19c55543c263128`）改造。

- TLS 1.3 + `X25519MLKEM768`（ML-KEM-768 与 X25519 混合密钥交换，FIPS 203）
- ML-DSA-65（FIPS 204）双向身份认证，签名绑定 TLS 通道，公钥固定信任
- 禁止 KCP、QUIC、WebSocket、明文 TLS、SSH 隧道网关等旁路入口
- 强制双向 X.509 证书校验，并禁用 TLS 会话票据

详细设计、配置、构建和安全边界见 [pq-frp/README.md](pq-frp/README.md)。

## 快速开始

```sh
go build -tags frpc,noweb -o bin/frpc ./cmd/frpc
go build -tags frps,noweb -o bin/frps ./cmd/frps
go build -o bin/pqc-keygen ./cmd/pqc-keygen

./bin/pqc-keygen -dir . -name server
./bin/pqc-keygen -dir . -name client
python3 pq-frp/create-certs.py --server-name frps.example.com --output certs
```

参考 `pq-frp/frps.example.toml` 与 `pq-frp/frpc.example.toml` 完成配置。

## 验证

推送到 `main` 后，GitHub Actions 工作流 `PQC-FRP build` 会执行格式化检查、`go vet`、单元测试、真实 frpc/frps 端到端代理测试，并交叉编译 Linux/Windows/macOS/FreeBSD 的 amd64/arm64 产物。

## 许可

基于 FRP，保留 Apache-2.0 许可证与原始版权声明。本项目尚未经过独立安全审计，不应直接用于生产环境。
