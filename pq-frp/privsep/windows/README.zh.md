# Windows：四角色隔离原型测试指南

以下是 Named Pipe 基线，未接入 AppContainer；另见 [AppContainer 匿名管道探针](../NATIVE-SANDBOX.zh.md)。

先在隔离测试机验证，不用于公网生产。要求 **Windows 10/11 或对应的 Windows Server、Go 1.27+（只在构建时需要）、Python 3.11+（渲染和验收）**。本地进程通过 Windows named pipe 连接；跨机隧道仍是 TCP → TLS 1.3 → ML-DSA。此版提供不同标准账户间的 Pipe ACL 和对端 SID 校验，**没有 Linux 的 seccomp、systemd 或 cgroup BPF**。不是 Windows Service 安装器，以下使用独立账户下的前台进程。尚未在原生 Windows 上完成整链路验收。

## 1. 准备同一版二进制和测试凭据

用本包构建同一版本的 `frpc.exe`、`frps.exe`、`pqc-privsep.exe`、`pqc-keygen.exe`，放到只允许管理员修改、四个角色只读和执行的 `C:\pqc-frp\bin`。构建命令见[主 README](../../../README.md)。在源码根目录的 PowerShell 中可直接构建：

```powershell
New-Item -ItemType Directory -Force bin | Out-Null
$env:CGO_ENABLED = "0"
go build -p 4 -trimpath -tags "frpc,noweb" -o bin/frpc.exe ./cmd/frpc
go build -p 4 -trimpath -tags "frps,noweb" -o bin/frps.exe ./cmd/frps
go build -p 4 -trimpath -o bin/pqc-privsep.exe ./cmd/pqc-privsep
go build -p 4 -trimpath -o bin/pqc-keygen.exe ./cmd/pqc-keygen
```

按主 README 生成测试 CA、两端分别使用的 TLS 证书／私钥和 ML-DSA 密钥；CA 私钥留离线。

每台机用 Windows 管理界面创建四个不同、非管理员的本地用户，例如 `PqcWire`、`PqcTls`、`PqcSign`、`PqcForward`。用管理员 PowerShell 读取 SID：

```powershell
'PqcWire','PqcTls','PqcSign','PqcForward' | ForEach-Object {
  Get-LocalUser -Name $_ | Select-Object Name, SID
}
```

复制 [server.example.json](server.example.json) 或 [client.example.json](client.example.json) 为本节点的 `node.json`。示例 SID 都是占位符，用上面的真实本机 SID 替换；不要用所有用户共用的组 SID 或系统账户。服务端 `wire_address` 填监听的测试 IPv4，客户端填同一地址和端口；`server_name` 匹配证书 SAN，`proxy_port` 和 `tcp_mux` 双端一致。每台只运行这组测试实例，Pipe 名称为 `\\.\pipe\pqc-frp-<instance>-<red|black|sign>`。不要改成远程管道名或放行公网 SMB。

## 2. 渲染配置并限制 ACL

在源码根目录运行。输出为管理员暂存目录，不含密码或私钥：

```powershell
py -3 pq-frp\privsep\windows\render.py .\node.json .\pqc-stage
```

按下表布置 `C:\pqc-frp\etc`。管理员保留控制权；用 NTFS 高级安全设置或 `icacls` 对角色目录关闭继承，删除继承自 Users/Everyone 的访问。只给该角色读取权限；根目录允许各角色遍历，别给普通用户写配置或二进制的权限。实际验证各账户能打开本角色情况下所需的文件、却打不开其他角色的私钥；不要只看 ACL 字符串。

| 目录 | 放入的文件 | 非管理员读取者 |
|---|---|---|
| `wire` | `wire.json` | PqcWire |
| `tls` | `tls.json`、本端 `identity.crt`、TLS 私钥 `identity.key` | PqcTls |
| `sign` | `sign.json`、本端 ML-DSA 私钥 `identity.pqkey` | PqcSign |
| `forward` | `forward.toml`、`forward-env.json`、两台共用的测试 `auth.token` | PqcForward |
| `public` | `ca.crt`、本端 `identity.pub`、对端 `peer.pub`（全部是公开材料） | PqcTls 和 PqcSign |

本机 Pipe 访问仍须命中代码里的精确账户 SID 校验。它不替代主机防火墙，也不禁止 TLS/Signer 自己建立 TCP/UDP；如需要这一层，应另做 Windows 网络隔离验收。

## 3. 分账号启动

每个角色开一扇以其账户登录的 PowerShell 窗口；可用 Windows 的「以其他用户身份运行」或 `runas /user:.\PqcSign powershell` 等，密码只在本机提示中输入。先确认每扇窗口的 `whoami /user` 与配置一致。

在对应用户窗口调用：

```powershell
# PqcSign 窗口
& C:\pqc-frp\bin\pqc-privsep.exe C:\pqc-frp\etc\sign\sign.json
# PqcTls 窗口
& C:\pqc-frp\bin\pqc-privsep.exe C:\pqc-frp\etc\tls\tls.json
# PqcWire 窗口
& C:\pqc-frp\bin\pqc-privsep.exe C:\pqc-frp\etc\wire\wire.json
# PqcForward 窗口（只启动对应的一端）
$cfg = Get-Content -Raw C:\pqc-frp\etc\forward\forward-env.json | ConvertFrom-Json
$env:PQC_PRIVSEP_RED = $cfg.PQC_PRIVSEP_RED
$env:PQC_PRIVSEP_TLS_PEER = $cfg.PQC_PRIVSEP_TLS_PEER
Remove-Item Env:PQC_PRIVSEP_TLS_UID -ErrorAction SilentlyContinue
& C:\pqc-frp\bin\frps.exe -c C:\pqc-frp\etc\forward\forward.toml
# 客户端把最后一行的 frps.exe 换为 frpc.exe
```

服务端先启动 Signer 和 Forward，再启动 TLS，最后 Wire。客户端先启动 Signer 和 Wire，再启动 TLS，最后 Forward。只向测试客户端开放隧道端口，只向测试应用开放业务端口。停止时在各窗口 Ctrl+C，不关闭主机其他服务。

先由受信任客户端跑双向测试，再在一次性主机停 TLS，检查在途流断开、没有明文旁路，启动后查重连；另确认无关账户不能连 Pipe。Linux 的 systemd 自动断流验收不能直接照搬；可使用通用测试端 `pq-frp/privsep/acceptance/probe.py` 和只读业务口探针 `pq-frp/privsep/acceptance/check_transfer.py`。


**原生验证：** 在普通非提权角色账号中运行 `go test ./pkg/privsep ./cmd/pqc-privsep`，再跑上面的四账号验收。交叉编译已覆盖 Windows amd64/arm64；不同账户 IPC、权限及下游不读数据时的半关闭/停机时限仍需 Windows 实测。
