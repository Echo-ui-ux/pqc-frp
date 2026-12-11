# 不用 Docker 的原生沙箱开发版

不增加 Docker、VM 或常驻代理。各平台进度不同，不能视为三端原生验收通过。Wire、TLS、Signer、Forward 的作用和对外 TCP/TLS 1.3/ML-DSA-65 协议未变，见[连接时序图](../../README.md#当前连接时序)。

## 三端统一启动：优先沙箱，确认不支持才走普通 PQC-FRP

使用 Python 3.11+。普通配置须另存一份，基于 [frpc](../frpc.example.toml) / [frps](../frps.example.toml) 示例，按测试环境填自己的证书、CA、ML-DSA 私钥及对端公钥。不能拿四角色配置里的 forward TOML 当回退配置：它故意不含私钥。Linux/macOS 使用 frpc/frps，Windows 用 frpc.exe/frps.exe。以下以客户端为例，服务端替换 client 和 frpc：

~~~text
python pq-frp/privsep/native_start.py client --frp-bin /absolute/path/frpc --frp-config /absolute/path/ordinary-frpc.toml
~~~

- Linux 若支持 Landlock ABI 9+，走已安装的 Linux 沙箱 target；该模式的 unit 仍需按本页 Linux 指南安装。若在启动前确认 ABI 不足、LSM 不可用或不支持内置后端，且给了普通配置，则走普通 PQC-FRP。
- macOS 有 sandbox-exec 时启动实验 Seatbelt 进程组；沿用下方 UID/账号和目录配置（mac-root 默认 /opt/pqc-frp，可用 --mac-root 改）。系统工具确实缺失时才回退。角色启动失败、配置缺失、权限不足或运行中退出不会回退。
- Windows 当前尚无四角色 AppContainer 后端，统一入口会明确提示不可用，并仅在给了普通配置时启动它。不是说 Windows 沙箱已接通。
- 普通模式仍要求 TLS 1.3 / 双向证书、混合密钥交换和 ML-DSA pin；会先校验配置和调用 verify。区别是一个进程持有角色原本分别保管的凭据，**没有进程隔离**。监听地址和端口按普通配置独立设置。不要同时手动启动两套节点或复用生产密钥进行测试。
- 明确传 --require-sandbox 可禁止任何降级。无效策略、服务启动失败、证书或认证失败、握手失败、运行中途退出，一律不触发模式切换。启动前能力探测无法区分不受支持和拒绝访问时，直接报错。

## Linux：进程内 Landlock + seccomp

- 使用 Go 1.27、CGO_ENABLED=0 编译。要求 Linux amd64/arm64，启用 Landlock LSM 且 **ABI ≥ 9**。这是限制 pathname Unix socket 所需，不是按发行版名字判断。保留 systemd、cgroup v2、BPF 和四个非 root 独立账号。
- 按[部署指南](deploy/README.zh.md)准备证书、密钥、UID、地址白名单。把配置渲染一节改为：

~~~sh
python3 pq-frp/privsep/deploy/render.py --builtin-sandbox ./client-settings.json ./client-stage
python3 pq-frp/privsep/deploy/render.py --builtin-sandbox ./server-settings.json ./server-stage
~~~

每台机器只安装自己的 stage。安装器不会启动服务，也不会覆盖旧目录；在全新隔离测试主机按原指南执行检查和启动。unit 指定本角色的 PQC_PRIVSEP_SANDBOX_POLICY；显式策略为空、读不到、角色不匹配或内核不能执行时，直接停止。Linux 渲染器默认生成这套内置政策。明确传 --legacy-privsep 才生成旧 systemd 四角色模式。直接运行 unit 不会自动降级；自动模式请用下文的统一启动入口。

Landlock 分别限制配置和密钥文件、IPC 目录及 TCP 端口；它不限制 TCP IP 地址，**必须保留**原 BPF 地址白名单。TLS 和 Signer 由 seccomp 拒绝创建 IP socket。Landlock 不追溯关闭原已打开的句柄，配置文件和运行目录由管理员维护，部署不要向角色传递额外的句柄。UID、目录权限和对端 UID 校验仍保留。

验收：非 root 下运行 PQC_REQUIRE_LANDLOCK=1 CGO_ENABLED=0 go test -count=1 -v ./pkg/rolesandbox。严格模式下，即使缺少 ABI 或权限也会报 FAIL。测试拒绝越权文件读取、写入、IPC 连接和 TCP 拨号，同时确认许可业务通路没被误拦。随后跑[两个节点的四角色验收](acceptance/README.zh.md)，包括双向应用数据、错 pin、TLS 退出断流和重连。在验收脚本的 client-check 和 server-e2e 两边都加 --require-builtin-sandbox；脚本会检查实际进程的策略参数并记录策略和二进制哈希。本次验证了 seccomp 与错误配置拒绝；云端不可用 Landlock 系统调用、AF_UNIX 和 systemd，未跑完整隔离链路。参考：[Linux Landlock 文档](https://docs.kernel.org/userspace-api/landlock.html)。

## macOS：Seatbelt 实验启动器

先完成[macOS 独立账号和 IPC 配置](darwin/README.zh.md)。要求 Python 3.11+ 和系统 /usr/bin/sandbox-exec。将 seatbelt.py 安装到管理员控制的路径，例如 /opt/pqc-frp/lib/seatbelt.py。配置、敏感文件和二进制应由 root 所有，祖先路径和这些文件不能被组或其他用户写，不能走符号链接。IPC 根目录由 root 所有；具体黑线、红线、签名线的子目录按角色授权，按基线部署。

下面四条分别在独立终端前台运行，从 / 启动，按就绪顺序执行。把 python3 换为可信 Python 的绝对路径：

~~~sh
sudo -H -u pqc-sign python3 /opt/pqc-frp/lib/seatbelt.py signer /opt/pqc-frp/bin/pqc-privsep /opt/pqc-frp/etc/sign/config.json /opt/pqc-frp/run
sudo -H -u pqc-wire python3 /opt/pqc-frp/lib/seatbelt.py wire-client /opt/pqc-frp/bin/pqc-privsep /opt/pqc-frp/etc/wire/config.json /opt/pqc-frp/run
sudo -H -u pqc-tls python3 /opt/pqc-frp/lib/seatbelt.py tls-client /opt/pqc-frp/bin/pqc-privsep /opt/pqc-frp/etc/tls/config.json /opt/pqc-frp/run
sudo -H -u pqc-forward python3 /opt/pqc-frp/lib/seatbelt.py forward-client /opt/pqc-frp/bin/frpc /opt/pqc-frp/etc/forward/frp.toml /opt/pqc-frp/run --tls-uid "$(id -u pqc-tls)"
~~~

服务端依次启动 Signer → Forward → TLS → Wire，角色替换成 *-server，Forward 用 frps。Wire/Forward 的配置只能指定具体 IPv4 地址和单端口；测试范围为单个 TCP 代理。策略默认拒绝，只开放配置所需文件、负责的 socket 和 Wire/Forward 对应的 IP 规则；系统库读取与文件元数据是例外。工具缺失或策略加载失败时停止，不转普通进程。

离线策略测试：python3 -m unittest discover -s pq-frp/privsep/darwin。目标 Mac 还需验证完整链路、同 UID 本应可读的合成文件、未经授权的本机 IPC 和 IP 端口确实受限、角色退出后无回退。系统 sandbox-exec 已弃用，此启动器不是签名的 App Sandbox/XPC，不能以离线渲染结果作为生产验收。

## Windows：AppContainer 探针，尚未接入业务

[现有 Windows 部署](windows/README.zh.md)还是不同账户 + SID + ACL，**不是 AppContainer**。不能靠改 Named Pipe 前缀就让多个独立 AppContainer 获得受控通信。新增独立探针走匿名管道作为后续验证，不接触业务或生产密钥。

只在一次性 Windows 测试机/VM 的标准用户下运行：

~~~powershell
go build -o pqc-appcontainer-probe.exe ./cmd/pqc-appcontainer-probe
.\pqc-appcontainer-probe.exe --sid
.\pqc-appcontainer-probe.exe --probe
~~~

探针会在当前测试用户创建并保留 pqc-frp-standalone-ipc-probe profile。它临时用本机回环地址进行合成测试，受限子进程没有网络 capability，不设 loopback exemption。若无法装载探针，只给打印出的 AppContainer SID 测试目录必要的遍历权限和探针程序的只读/执行权限，不给广泛用户、不动任何业务密钥。PASS 只证明该设备上的 AppContainer token、回环拒绝和匿名句柄继承，不证明 FRP 四角色隔离。此探针仅通过 x64/ARM64 交叉编译，未在 Windows 原生执行。下一步是接通黑线、红线、签名线并验收并发、半关闭和退出行为。

参考：[Microsoft AppContainer 启动](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) · [匿名管道句柄继承](https://learn.microsoft.com/en-us/windows/win32/ipc/pipe-handle-inheritance)。

