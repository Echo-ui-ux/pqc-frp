# P0 / P1 验证记录（2026-12-11）

以下是上一版跨平台基线；本版的边界见 [原生沙箱记录](NATIVE-SANDBOX.zh.md)。

基线 Echo-ui-ux/pqc-frp c3a2241a00ac8c55a9f683c14c58f73eb886c964，加此前 Unix socket 隔离原型。本版只改源码，没有推 GitHub 或改动远端 test。

## 沙箱优先开发快照（2026-12-11）

- 统一启动器的 7 个模式测试通过，涵盖能力判定、禁止回退、启动失败不降级和普通模式安全配置校验。Linux 云端环境回退通知和严格模式拒绝已实测；云端 Landlock 返回 ENOSYS，因此不是 Landlock 通过。
- 普通转发此轮在云端从新启动器和原直接启动均遇到 TLS 握手 EOF。不能用以下上一版普通转发的历史结果顶替本次端到端验收。
- macOS Seatbelt 只有离线策略测试；Windows 的 AppContainer 只到独立探针，未接业务。ML-DSA 优化仍为建议，本包未实施。

## 同时重连：Signer 组件基线（2026-12-11）

用真实 Signer 处理器、临时 ML-DSA-65 密钥和当前客户端的内层退避参数做 3 轮内存测试。不发网络请求，不等同于 FRP 登录或代理恢复时间。

| 同批客户端 | 首次随机等待 | 出签 p95（3 轮范围） | 每轮触发限流 | 12 秒未完成 |
|---|---|---|---|---|
| 16 | 无 | 2.4–6.0 ms | 0 | 0 |
| 32 | 无 | 4.0–5.4 ms | 0 | 0 |
| 64 | 无 | 2.18–2.19 秒 | 32 | 0 |
| 64 | 0–750 ms（实验对照） | 2.82–2.84 秒 | 21 | 0 |

初次同时发送时复现了 32 个令牌用完，已有的重试抖动发生在失败后。实验的首轮抖动虽然降低了限流次数，却拉长了出签 p95；未改生产退避和 16 次/秒限额。已经建立的 FRP 隧道断流、代理恢复、黑/红/签名三条 IPC 都不在此测试覆盖内。需要在隔离测试机以同批、同配置的客户端测从网络恢复到首笔成功业务数据的 p95 和未恢复数再决定。

复跑：`PQC_RECONNECT_COMPONENT=1 go test -tags noweb -v -run '^TestReconnectionSignerComponent$' -count=3 ./cmd/pqc-privsep`。

## 三平台构建与边界

| 目标 | 四个程序构建 | 本地 IPC 验证情况 |
|---|---|---|
| Linux amd64、arm64 | Go 1.27.0 编译通过 | amd64 目标回环/单元测试；云端禁止 AF_UNIX，未跑真实四角色系统沙箱；arm64 仅交叉编译 |
| macOS amd64、arm64 | 四个程序和 IPC 测试均交叉编译通过 | 未在原生 macOS 运行；配置要求独立 Unix 用户及 socket 权限，TLS/Signer 没有 Linux 的 IP socket 禁令 |
| Windows amd64、arm64 | 四个程序和 IPC 测试均交叉编译通过 | 未在原生 Windows 运行；测试独立账户、named pipe 客户端 SID/服务端所有者、ACL、不动数据时的半关闭和退出时限仍须目标系统验证 |

保留 Linux 的旧 `InputUID` 等配置；新 `InputPeer` / `OutputPeer` / `SignerPeer` 及 `PQC_PRIVSEP_TLS_PEER` 可用 UID（Linux/macOS）或 SID（Windows）。两个别名冲突时拒绝启动；跨机 PQFRPID1 握手未改变。Windows 本地 Pipe 校验是平台专用的，不与 Unix socket 混用。此版本不是三平台内置沙箱。

## 已验证
- Linux amd64 / Go 1.27.0：frpc、frps、pqc-privsep、pqc-keygen 全部编译通过。
- race 测试：cmd/pqc-privsep、pkg/privsep、pkg/transport 全部通过；server 的 TestPeerIdentitySession 通过。包含本地指纹头的帧界、控制会话身份不匹配、缺失/错误指纹工作连接、签名角色/证据和限流、握手截止时间、双向 TCP 半关闭、约 512 KiB 回包、空闲/排空超时、取消。
- 未开启进程隔离时，原版 frpc/frps 回环通过：mux 开关下双向转发、多客户端、frps 重启重连、拒绝未受信 ML-DSA、公用示例启动。
- 离线部署渲染 4 项 Python 测试通过；生成的 frpc/frps TOML 已用本版命令 verify 验证；独立系统账户配置做过 systemd-sysusers dry-run。
- seccomp 测试证实安装前可创建 IPv4/IPv6 socket，安装后返回 EPERM。云端基线已阻止 AF_UNIX，故只证明禁建 IP socket 这一点。
- 上一版对未修改上游的广泛 validation/client/server 测试发现 111 个相同的既有失败名称，通常是旧用例缺少 PQ 配置；本轮不把全套视为通过。

## 仍未验证
- 云端创建 AF_UNIX socket 时返回 EPERM，隔离整链路 smoke 在 signer 监听前停止。此环境也不能运行 systemd 系统管理器。不同 UID 的真实文件权限、防串线、带隔离的双向转发和断流重连必须在有 systemd、cgroup v2、BPF 及 Unix socket 的隔离 Linux 主机实测。
- 已附隔离 smoke 和真实主机的权限验收脚本；本次没有在生产或公网运行。签名服务仍信任 TLS 提供的 exporter，不能宣称它能抵抗被攻破 TLS 进程的所有签名滥用。
- 远程协议仍为原 PQFRPID1。新本地 IPC 与上一版互不兼容；所有隔离角色及 frps 要成套替换。仍是一个 TLS 进程负责两个方向，不是完整 Sanctum。
