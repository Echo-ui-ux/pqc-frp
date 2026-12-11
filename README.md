# PQC-FRP：四角色原生沙箱开发版

基于官方 [FRP](https://github.com/fatedier/frp) v0.72.0（commit `bafec21abce5f91ae4a05b4bd19c55543c263128`）改造的后量子加密 FRP。

本项目在 frpc 与 frps 之间启用 **TLS 1.3 混合后量子密钥交换** 和 **ML-DSA-65 双向身份认证**。这是一份源码，覆盖 Linux、macOS 和 Windows；跨机协议相同，各系统用自己的本机 IPC 与部署方式。

---

在四角色隔离模式下，Wire、TLS、ML-DSA 签名和 FRP 转发以四个不同的非管理员账户运行。本机 IPC 不会暴露成 TCP 端口；跨机仍是 TCP + TLS 1.3 + ML-DSA-65。本项目没有把 TLS 加密、解密拆成两个独立进程。

| 平台 | 本机 IPC 与身份校验 | 部署入口 |
|---|---|---|
| Linux | Unix socket + `SO_PEERCRED` UID；TLS/Signer 另有限制网络 socket 的 seccomp，systemd 部署加上权限与 cgroup 规则 | [Linux 部署和验收](#linux-部署与使用) |
| macOS | Unix socket + `LOCAL_PEERCRED` UID；按不同本地用户和文件／socket 权限划分，**不等同 Linux seccomp** | [macOS 启动说明](pq-frp/privsep/darwin/README.zh.md) |
| Windows | 本机 named pipe + NTFS/管道 ACL + 账户 SID 校验；**没有 Linux seccomp 或 systemd** | [Windows 配置和启动说明](pq-frp/privsep/windows/README.zh.md) |

三平台都要分别验证各角色的文件及 IPC 权限。请区分“编译通过”和“在目标系统上跑通隔离”：见[验证记录](pq-frp/privsep/VALIDATION.zh.md)。

### 本次更新（2026-12-11）

- 新增 `pq-frp/privsep/native_start.py`：三端共用一个启动入口。Linux 首选 Landlock + seccomp，macOS 首选实验 Seatbelt，Windows 尚未接入四角色 AppContainer，目前直接提示后端不可用。无 Docker 依赖。
- 仅在**启动前明确确认沙箱不可用**时，才用单独指定的普通 PQC-FRP 二进制与 TOML。普通模式仍校验双向 TLS 和 ML-DSA 对端公钥，但四角色隔离关闭。权限、配置、证书、认证和运行故障都不会触发回退；`--require-sandbox` 禁止降级。
- Linux 渲染器默认生成内置沙箱配置。四角色模式的连接时序和跨机协议未改；本次没有实施 ML-DSA 公钥缓存、修改验签或改发包。
- **测试结论：这是开发快照，不是生产版。** 启动模式测试 7 项通过；Linux 云端实测 `ENOSYS` 时选普通模式，严格模式则拒绝启动。普通模式此轮联调时，新入口与直接启动既有二进制均遇到 TLS 握手 EOF，未通过端到端测试。Landlock 及 macOS/Windows 原生测试尚未完成。

**重连组件测试**：使用真实 Signer、临时密钥和现有重试逻辑。64 个客户端同时请求时，限流 32 次，出签 p95 约 2.19 秒；实验首轮抖动把限流降到 21 次，却把 p95 拉长到 2.83 秒，未采用。16 次/秒限额和生产退避均未改。详见[原始结果和复跑命令](pq-frp/privsep/VALIDATION.zh.md#同时重连signer-组件基线2026-12-11)。组件数据不等同实际业务恢复时间。

### 不用 Docker 的原生沙箱

| 平台 | 本版新增 | 交付状态 |
|---|---|---|
| Linux | 四个角色可启用进程内 Landlock + seccomp。分别限制可读文件、IPC 路径与 TCP 端口；TLS/Signer 禁止创建 IP socket。原 systemd 白名单继续限制 IP 地址。 | 默认 render.py 渲染内置沙箱。seccomp 已实测；云端不提供 Landlock 系统调用，完整验收待原生机。 |
| macOS | 四个原生 Seatbelt 策略，通过系统 sandbox-exec 启动现有 Go 角色，不加容器、VM 或常驻代理。 | 实验实现。系统接口已弃用，不是签名版 App Sandbox/XPC。只做了离线测试，未在 Mac 跑通。 |
| Windows | AppContainer + Job Object 匿名管道探针，带显式句柄白名单和零网络 capability 检查。 | **探针尚未接入四角色**，仅在 x64/ARM64 交叉编译。原来的 Named Pipe/ACL 不算 AppContainer。 |

[原生部署、限制与验收步骤](pq-frp/privsep/NATIVE-SANDBOX.zh.md)。外部 TCP/TLS/ML-DSA 握手和发包方式均未改变。Linux/macOS 角色内仍用 Unix socket；Windows 原实现仍用 named pipe，只有新探针是匿名管道。

**启动默认优先沙箱**：用 [三端统一启动入口](pq-frp/privsep/NATIVE-SANDBOX.zh.md#三端统一启动优先沙箱确认不支持才走普通-pqc-frp)。只有启动前确认后端不可用，才会用单独指定的普通配置回退到单进程 PQC-FRP；认证和加密不降级。加 --require-sandbox 可禁止回退。Windows 后端尚未接入，因此当前会走普通模式。手动直接启动二进制仍按给定配置运行。

### 本版连接有什么变化

| 部位 | 现在怎么工作 |
|---|---|
| 外网连接 | Wire 是唯一负责拨号或监听**隧道 TCP 端口**的进程，只搬 TLS 记录；不读取 TLS 或 ML-DSA 私钥。服务端的业务代理端口由 FRP 转发角色另行监听。 |
| 握手与签名 | 保留外部 `PQFRPID1`：先做 TLS 1.3 双向证书校验，只允许 `X25519MLKEM768`，再在同一 TLS 通道内做 ML-DSA-65 双向认证。TLS 进程通过本机 IPC 向签名进程请求证明；签名进程按角色检查固定公钥与握手证据，有限流及脱敏审计。 |
| 登录与工作连接 | 服务端 TLS **验证完客户端证明**，才连接本机 frps 的明文 IPC，并写入本地版本头和已验证的公钥指纹。frps 先核对本机对端 UID／SID，再读取指纹；指纹绑定控制会话，其他身份不能接管当前 RunID 或加入其工作连接。FRP 原有 token 校验仍保留。 |
| 超时、退出与负载 | 握手中和已建立的连接分别设并发上限；默认每角色 32 条握手中、128 条已建立转发，握手 15 秒、无数据空闲 600 秒、半关闭排空 30 秒，可按部署调整。角色退出或超限会断开连接，不回退成明文。部署样例发生角色故障时停止整套服务，不自动重启。 |

### 当前连接时序

下图以一条底层隧道连接为单位。跨机箭头上的握手内容均由两边 Wire 转发，只有 TLS 端点参与密码校验；两个签名进程只和本机 TLS 说话。TLS 1.3 握手完成前不发送 ML-DSA 层数据。

```mermaid
sequenceDiagram
    participant C as frpc 转发
    participant CT as 客户端 TLS
    participant CS as 客户端签名
    participant W as 两端 Wire
    participant ST as 服务端 TLS
    participant SS as 服务端签名
    participant S as frps 转发

    C->>CT: 连接本机明文 IPC，双方核对 UID 或 SID
    CT->>W: 将 TLS 字节送入本机密文 IPC
    W->>ST: Wire 建立跨机 TCP，服务端 Wire 接入本机密文 IPC
    CT->>ST: 发起 TLS 1.3 握手，只允许 X25519MLKEM768
    ST-->>CT: 完成双向证书校验和混合密钥交换
    CT->>ST: TLS 内发送 PQFRPID1 客户端 Hello
    ST->>SS: 检查客户端公钥是否可信，申请服务端握手签名
    SS-->>ST: 返回服务端证明
    ST-->>CT: TLS 内返回服务端 Hello 与证明
    CT->>CS: 提交握手证据与服务端签名
    CS-->>CT: 验证服务端证明后，返回客户端证明
    CT->>ST: TLS 内发送客户端证明
    par 客户端本地状态
        CT-->>C: 本地就绪字节，只表示客户端验证通过且已发送证明
    and 服务端认证闸门
        ST->>ST: 验证客户端持钥证明
        alt 认证通过
            ST->>S: 连接本机明文 IPC，核对 UID 或 SID 并交付指纹头
        else 拒绝
            ST--xCT: 关闭连接，不打开 frps 的明文通路
        end
    end
    opt 服务端认证通过后
        C->>S: FRP Login（沿已加密隧道转发）
        S-->>C: 校验 FRP token，绑定指纹，返回 LoginResp
        C->>S: 提交同一身份的工作连接或复用流
        S-->>C: 允许双向转发业务数据
    end
```

- **TCPMux 开启**：控制流和工作流共享底层已认证的隧道，继承同一个已验证的指纹。
- **TCPMux 关闭**：每条新的 TCP 工作连接独立完成 TLS 和 ML-DSA 握手；frps 检查它的指纹是否与对应控制会话一致，再接受工作连接。
- **信任边界**：签名者能核对部分协议证据，但仍依赖 TLS 进程提供的 exporter；这不保证已被攻破的 TLS 进程绝不能滥用签名。隔离 TLS 角色内的加密与解密也仍由同一个进程处理。

### 从原项目教程迁移：哪些步骤不能照搬

原教程指 [Echo-ui-ux/pqc-frp 的部署说明](https://github.com/Echo-ui-ux/pqc-frp/blob/c3a2241a00ac8c55a9f683c14c58f73eb886c964/README.md#2-怎么使用两台-linux-服务器)。**证书、身份密钥与端口映射的概念沿用；配置入口、密钥归属和启动命令变了。** 本包只有这一套隔离原型，部署请按下文，不要照原教程单独启动 frpc 或 frps。

| 原教程 | 本包用法 |
|---|---|
| 下载发布包，只运行 `frpc -c frpc.toml`、`frps -c frps.toml` | 从本包构建对应端的 frp 程序及 `pqc-privsep`；用 `node.json` 渲染四个角色，由 `pqc-frp.target` 管理。原发布包没有这里的隔离工具和本机身份头。 |
| 手填 frp TOML 的 `transport.tls.*`、`transport.pq.*`，由 frp 进程直接读密钥 | 让渲染器生成各角色配置；TLS 私钥只给 TLS，ML-DSA 私钥只给 Signer，FRP token 只给 Forward。**不要把原 TOML 的密钥字段抄到新 Forward 配置**。 |
| `frps.bindPort` 是 frps 接收隧道的公网端口 | 外侧隧道端口现在由 Wire 监听（`wire_address:wire_port`）；Forward 接收认证后的本机 IPC 流。原来给用户访问的业务代理仍是另一端口（`proxy_bind:proxy_port`），不要用 HTTP 请求测隧道端口。 |
| 手动用测试服务验证转发 | 先核对四个真实 UID 和 cgroup，再用合成 TCP 流验证传输、断流和重连。测试服务端只使用明确的私网／回环地址和 IPv4 白名单。 |

**跨机器怎么传：** 仍然是 TCP → TLS 1.3（双向证书校验、强制 `X25519MLKEM768`）→ TLS 内 `PQFRPID1`（ML-DSA-65）。不是两次 TLS，也没有改到 QUIC/UDP。本包的 Wire 从标准 TLS 字节开始，不额外发送 FRP 自定义首字节。**变化发生在每台机器内部：** 密文和明文各走独立本机通道（Unix socket 或 named pipe），认证指纹通过受限的本机身份头交给 frps。保留跨机握手格式不等于已验证与原版混跑；验收时两端用同一源码构建，四个角色成套更换。

### Linux 部署与使用

先在两台**隔离测试 Linux** 主机上验收，不要直接暴露到公网。要求 systemd ≥249、cgroup v2、内核支持 systemd cgroup BPF、有 `bpftool`、`setpriv` 和 Python 3.9+。生成测试证书还需要 OpenSSL；源码构建需 Go 1.27+。每台只跑一个节点角色（客户端或服务端），本部署方案只支持 IPv4 和一个显式 TCP 业务代理端口。

**1. 准备同一版二进制。** 从本源码包构建，不要混用此前发出的二进制。资源有限时在云端构建，把对应二进制复制到目标机的 `bin/`：

```sh
mkdir -p bin
go build -p 4 -trimpath -tags frpc,noweb -o bin/frpc ./cmd/frpc
go build -p 4 -trimpath -tags frps,noweb -o bin/frps ./cmd/frps
go build -p 4 -trimpath -o bin/pqc-privsep ./cmd/pqc-privsep
go build -p 4 -trimpath -o bin/pqc-keygen ./cmd/pqc-keygen
```

**2. 给两台机器各准备一个 `node.json`。** 服务端用 [server.example.json](pq-frp/privsep/deploy/server.example.json)，客户端用 [client.example.json](pq-frp/privsep/deploy/client.example.json)。下面是假设服务端私网地址是 `10.10.0.10`、客户端是 `10.10.0.20` 的填法；两机不要照抄模板里的监听回环地址。

| 字段 | 服务端 | 客户端 |
|---|---|---|
| `wire_address` / `wire_port` | `10.10.0.10` / `17000`，Wire 监听 | 同一地址 / 端口，Wire 拨号 |
| `proxy_port` / `tcp_mux` | `18080` / `true` | 两项与服务端一致 |
| 业务侧 | `proxy_bind=10.10.0.10`，`application_peer_cidrs` 只填测试访问机器的地址 | `backend_address=127.0.0.1`，`backend_port=19080`（测试服务实际监听地址） |
| 准入与证书 | `wire_peer_cidrs=["10.10.0.20/32"]`（按服务端实际看到的客户端源地址设置） | `server_name=10.10.0.10`，须与服务端证书 SAN 一致 |

**3. 在可信的管理机生成测试凭据。** 若客户端使用上表的 `server_name`：

```sh
umask 077
python3 pq-frp/create-certs.py --server-name 10.10.0.10 --output ./test-certs
./bin/pqc-keygen -dir ./test-certs -name server
./bin/pqc-keygen -dir ./test-certs -name client
openssl rand -hex 32 > ./test-certs/auth.token
```

把以下文件分发到两台机器各自的 `node-credentials/`（建议目录权限 0700）。CA 私钥 `ca.key` 留在管理机，不分发，不提交 Git。

| 目标文件 | 服务端取自 | 客户端取自 |
|---|---|---|
| `tls.crt` / `tls.key` | `server.crt` / `server.key` | `client.crt` / `client.key` |
| `identity.pqkey` / `identity.pub` | `server.pqkey` / `server.pub` | `client.pqkey` / `client.pub` |
| `peer.pub` | `client.pub` | `server.pub` |
| `ca.crt` / `auth.token` | 两端共用同一份测试材料 | 同左 |

**4. 在每台隔离主机渲染、安装和启动。** 从同一版源码的根目录执行；先服务端，后客户端：

```sh
python3 pq-frp/privsep/deploy/render.py ./node.json ./pqc-stage
# 先审核 pqc-stage/ 生成的 JSON、TOML 和 systemd 单元
sudo python3 pq-frp/privsep/deploy/install.py ./pqc-stage ./bin ./node-credentials
# 安装不会启动或设为开机自启
sudo /usr/local/libexec/pqc-frp/start-checked.sh
```

**5. 验收后再停止服务。** 以下是实际命令，假设两端 `tcp_mux=true`。客户端先启动合成测试后端，保留这个终端：

```sh
# 客户端终端一：在客户端回环地址启测试后端
python3 pq-frp/privsep/acceptance/probe.py --port 19080

# 客户端终端二：校验客户端角色权限，输出 JSON
sudo python3 pq-frp/privsep/acceptance/run.py client-check --mux on > client-on.json

# 服务端：验证双向传输、TLS 退出后的断流、重启和自动重连
sudo python3 pq-frp/privsep/acceptance/run.py server-e2e --mux on --disposable > server-on.json
```

验收脚本要求 Python 3.11+。在上表地址示例中，服务端 `application_peer_cidrs` 要额外允许它自己的测试源地址 `10.10.0.10/32`，因为脚本从服务端访问自己的业务端口。合成后端使用二进制测试协议，**不要用 curl 测它**；只有把客户端后端换成自建 HTTP 测试服务时，才从获准的地址用 `curl --noproxy '*' http://10.10.0.10:18080/` 验证业务应用。

两个 JSON 的 `status` 都是 `pass` 才算该模式通过。要验收 `tcp_mux=false`，在两台干净测试机上用关闭复用的配置重新安装，并把命令换成 `--mux off`。服务端脚本会主动终止测试 TLS 进程，不能在生产机运行。完整步骤和输出说明见[两机验收手册](pq-frp/privsep/acceptance/README.zh.md)。

**6. 查状态、日志与停止。** 测完在两端执行停止命令，客户端再关闭测试后端：

```sh
sudo systemctl status pqc-frp.target
sudo journalctl -u 'pqc-frp-*' --no-pager -n 80
sudo systemctl stop pqc-frp.target
```

**验证状态：** 四个程序已通过 Linux、macOS、Windows 的 amd64 和 arm64 构建。Linux 的身份、签名、连接生命周期及配置测试已过；macOS / Windows 的 IPC 测试程序已交叉编译，尚未原生执行。云端禁止创建 Unix socket，未完成真实双机、不同账户的隔离转发和断流重连。见[验证记录](pq-frp/privsep/VALIDATION.zh.md)。

### 保护范围与许可

保护的是 frpc 与 frps 之间的隧道。访问者到 frps 业务端口、frpc 到后端应用这两段需要各自保护。TLS 的 X.509 证书仍使用传统签名；ML-DSA 是额外的通道绑定身份校验，不把传统证书变成后量子证书。

本项目基于 FRP v0.72.0 及 [Echo-ui-ux/pqc-frp](https://github.com/Echo-ui-ux/pqc-frp)，继承 Apache-2.0 许可和版权声明，见 [LICENSE](LICENSE)。原项目说明见 [pq-frp/README.md](pq-frp/README.md)。
