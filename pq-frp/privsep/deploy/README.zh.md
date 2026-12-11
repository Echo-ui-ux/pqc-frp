# 在一次性 Linux 主机上运行四角色 systemd 原型

这是一套可渲染、可安装的隔离验收配置，不是公网生产部署脚本。只支持一个节点角色（客户端或服务端）每台 Linux 主机，并且只支持 IPv4 和一个显式 TCP 代理端口。请使用两台隔离测试主机；例子中的 127.0.0.1 不会从别的机器连接，两机测试需改成各自的私网 IPv4。不要在已有 FRP 生产节点上直接跑。

## 1. 准备配置和测试证书

需要有 systemd ≥249 的 Linux、cgroup v2、支持 systemd cgroup BPF 的内核、`bpftool`、`setpriv`、Python 3.9+、已编译的 `pqc-privsep` 及对应端的 `frpc` 或 `frps`。没有加载生效的 cgroup 网络过滤时，验收脚本会报错并停止服务，从而避免把仅解析成功的配置当成有效防火墙。

复制 `client.example.json` 或 `server.example.json`，设置：

- 服务端 `wire_address` 是监听地址，`wire_peer_cidrs` 允许受信测试客户端源地址；客户端 `wire_address` 指向服务端此地址。
- 服务端 `proxy_bind`、`proxy_port` 是业务监听地址和唯一测试端口，`application_peer_cidrs` 是允许访问该代理的测试应用来源。客户端 `backend_address` / `backend_port` 指向测试后端。
- 两端的 `wire_port`、`proxy_port`、`tcp_mux` 对齐。服务端的 `wire_port` 和 `proxy_port` 不得相同。客户端 `server_name` 对应服务端 TLS 证书 SAN。
- `uid_base` 默认为 61160，会占四个角色 UID 和七个 GID（前四个对应角色，后三个对应 IPC 链路）。冲突时换一组未使用的数字。安装器不会改已有账号或文件。

用同一测试 CA 配好 mTLS 证书，客户端和服务端分别有不同的 TLS 私钥、ML-DSA 私钥。双方共享**测试用** FRP token。给每个节点的凭据目录（建议权限 0700）放以下文件，不要把该目录放进 Git：

| 文件 | 内容 | 部署后读取者 |
|---|---|---|
| `tls.crt` / `tls.key` | 本端 TLS 证书和私钥 | TLS |
| `ca.crt` | 测试 CA 证书 | TLS |
| `identity.pub` | 本端 ML-DSA 公钥 | TLS |
| `peer.pub` | 对端 ML-DSA 公钥 | TLS、Signer |
| `identity.pqkey` | 本端 ML-DSA 私钥 | Signer |
| `auth.token` | 两端相同的 FRP token（文本文件） | Forward |

两个公钥的角色不能颠倒。Signer 和 TLS 读取相同的可信对端公钥；Signer 的配置不含 TLS 私钥。证书和公钥是公开材料，不要误把私钥放到 `public/`。

## 2. 渲染、检查、安装、显式启动

从仓库根目录执行，`./pqc-stage` 要不存在。渲染完全离线，不会复制或生成真实密钥。

```sh
python3 pq-frp/privsep/deploy/render.py ./node.json ./pqc-stage
# 先看阶段目录中的 JSON/TOML 和四个 .service 文件。
sudo python3 pq-frp/privsep/deploy/install.py ./pqc-stage ./bin ./node-credentials
# 上一步只安装、校验并刷新 unit 定义，不启动，也不设为开机自启。
sudo /usr/local/libexec/pqc-frp/start-checked.sh
```

目标名为 `pqc-frp.target`。四个服务用独立非 root UID，每条 Unix 链路有独立组。监听端的 systemd `RuntimeDirectory` 在停止时清理相应的 socket；服务本身还检查 `SO_PEERCRED`。TLS/Signer 的地址族只允许 AF_UNIX，Wire/Forward 额外允许 AF_INET，并设置了各自的 IP 和 bind 策略。所有角色没有有效 Linux capability；敏感配置按角色隔离。联动策略是“有角色退出就停止整套”，不自动恢复，方便故障验收。排除故障后由操作人用同一条 `start-checked.sh` 重新启动。

`start-checked.sh` 启动后会检查各 PID 的四个 UID、能力和 seccomp，核验 Wire/Forward 的 cgroup BPF 策略挂载，并按实际 UID/GID 运行以下拒绝探针：非所有者打不开其他角色的密钥/FRP token、非链路成员连不上 Unix socket。测试不读取或打印任何私钥内容。任一验收失败即停止目标。也可以在运行时执行：

```sh
sudo /usr/local/libexec/pqc-frp/accept.py
sudo systemctl status pqc-frp.target
sudo journalctl -u 'pqc-frp-*' --no-pager -n 80
sudo systemctl stop pqc-frp.target
```

安装器不会覆盖已有文件，也不会自动清理已存在的账号。安装中途失败时，先检查输出和已经安装的路径；不要把其他服务文件删除来让安装器继续。此配置暂不提供卸载/迁移程序。

## 3. 邻接权限测试通过，不等于业务验收通过

在两台隔离机器上，分别用 `tcp_mux` 开、关跑一遍：

1. 在业务后端起一个只返回测试内容的本地服务，通过服务端业务端口验证双向传输；同时确认只有 Wire 绑定隧道网络端口。
2. 用不受信的 ML-DSA 测试公钥重建客户端测试配置，确认无法进入 FRP 登录，也没有业务明文转发。再恢复正确的测试配置；不要把真实密钥当测试件。
3. 保持一条传输中的测试连接，仅在一次性主机上执行 `sudo systemctl kill --kill-whom=main --signal=KILL pqc-frp-tls.service`，确认在途转发断开、无明文旁路，并确认目标停止。恢复时重新启动并观察新的认证连接。
4. 对工作连接独立 TCP 的情况，确认控制会话与新工作连接的认证身份一致。部署脚本不声称已经执行这项测试。

`python3 pq-frp/privsep/deploy/test_render.py` 仅检查渲染约束，不代替上述验收。云端执行器的 /run/systemd 只读，也阻止 AF_UNIX，不是能够验证实际服务隔离的目标环境。

依据：[systemd.exec 沙箱选项](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) · [systemd cgroup IP 和 bind 资源控制](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)。
