# macOS 四角色权限分离验收

以下是 UID/权限分离基线；可选的 Seatbelt 实验启动器见 [原生沙箱](../NATIVE-SANDBOX.zh.md)。

支持 Darwin ARM64（Apple Silicon）及 AMD64（Intel）。每台测试机运行一个客户端或服务端节点。本地链路使用 Unix stream socket，由 macOS 内核提供的 `LOCAL_PEERCRED` 验证两端 UID。不同账号、文件权限、套接字目录与 UID 校验是此配置的信任边界。**macOS 版没有 Linux seccomp、systemd/cgroup 网络限制或等效的系统调用沙箱**；TLS 和 Signer 在程序设计上不发起 TCP，但系统不会阻止被攻破的进程创建 TCP 连接。仅用于隔离测试网络；需要操作系统强制阻断各角色网络时，使用经验证的 [Linux 部署](../deploy/README.zh.md)，例如 Mac 上的 Linux VM。

## 1. 编译、准备账号与目录

原生 Mac 上使用 Go 1.27；与 Linux 版同一源码、同一证书和 TLS/ML-DSA 网络协议，不需要 cgo。在仓库根目录执行：

```sh
mkdir -p bin
CGO_ENABLED=0 go build -tags frpc,noweb -o bin/frpc ./cmd/frpc
CGO_ENABLED=0 go build -tags frps,noweb -o bin/frps ./cmd/frps
CGO_ENABLED=0 go build -o bin/pqc-privsep ./cmd/pqc-privsep
CGO_ENABLED=0 go build -o bin/pqc-keygen ./cmd/pqc-keygen
go test ./pkg/privsep ./cmd/pqc-privsep
```

请管理员在一次性 Mac/VM 上创建以下四个**不同非 root、无交互登录、不是管理员**的本地服务账号及四个各自独占的同名私有组。不复用日常账号、`staff`、`wheel` 或其他服务账号。只把表中两个角色加到对应链路组。可由 MDM/目录管理工具配置；用 `id 用户名` 查看最终 UID/GID（不要假定 UID 连续）。重开服务会话后组变更才生效。不要把测试用 `PQC_PRIVSEP_TEST_SAME_UID` 设进服务环境。

- 角色账号及其私有组：`pqc-wire`、`pqc-tls`、`pqc-sign`、`pqc-forward`。
- 安装编译好的二进制到 `/opt/pqc-frp/bin`；全部父目录和可执行文件由 root 管理，角色不可修改，目录和二进制均为 0755。
- `/opt/pqc-frp/etc` 和 `/opt/pqc-frp/run` 为 `root:wheel`、0755；路径必须短且固定，不用符号链接或共享临时目录。Unix socket 全路径不能超过 103 字节。
- 在 `etc` 下建立 `wire`、`tls`、`sign`、`forward` 四个配置目录，每个为 `root:对应私有组`、0750，配置文件及私钥为 `root:对应私有组`、0640。证书及公钥可设更窄权限；对端 ML-DSA 公钥分别放到 TLS 和 Signer 的配置树。
- `run` 下三条链路目录的属主是监听进程（不是拨号方），专组为下表指定，仅组内成员可遍历，目录用 2750。socket 本身应为 0660。用 `ls -lde /opt/pqc-frp/run/*` 查看继承 ACL，去掉外部环境继承的无关授权。不要以开放权限来绕过目录或 UID 错误。

| 子目录及 socket | 监听账号（客户端 / 服务端） | 专组 | 仅这两个角色入组 |
|---|---|---|---|
| `black/link.sock` | wire / tls | `pqc-black` | wire、tls |
| `red/link.sock` | tls / forward | `pqc-red` | tls、forward |
| `sig/link.sock` | sign / sign | `pqc-sig` | sign、tls |

若在空白测试机手工创建目录，先确认父目录属主正确且没有旧路径，再用 `sudo install -d -o root -g wheel -m 0755 /opt/pqc-frp/run` 创建父目录。客户端黑链路目录示例：`sudo install -d -o pqc-wire -g pqc-black -m 2750 /opt/pqc-frp/run/black`。服务端改属主为 `pqc-tls`；其余目录按表创建。用测试 CA 为两端签不同的 TLS 证书，各有单独的 TLS 私钥和 ML-DSA 私钥。参见 [Linux 说明凭据表](../deploy/README.zh.md#1-准备配置和测试证书)，凭据用途在 macOS 上相同。

## 2. 为每个角色装配配置

在 `etc/wire/config.json`、`etc/tls/config.json`、`etc/sign/config.json` 配置角色。以下简称对应上表的**绝对路径**；Peer 值填字符串形式的邻居数字 UID，如 `"InputPeer": "502"`。旧字段 `InputUID`、`OutputUID`、`SignerUID` 仍可用；不要同时配置互相冲突的值。

| `Role` | `Input` / `InputPeer` | `Output` / `OutputPeer` | 其余必填项 |
|---|---|---|---|
| `wire-client` | black / tls UID | 不填 | `NetworkAddress`：服务器私网 IP 和端口 |
| `wire-server` | 不填 | black / tls UID | `NetworkAddress`：本机私网 IP 和端口 |
| `tls-client` | red / forward UID | black / wire UID | 同下，另设 `ServerName` 匹配服务端证书 SAN |
| `tls-server` | black / wire UID | red / forward UID | `CertFile`、`TLSKeyFile`、`CAFile`、`PublicKey`（本方公钥）、`TrustedKeys`（对端公钥路径数组）、`Signer`（sig 绝对路径）、`SignerPeer`（sign UID） |
| `signer` | sig / tls UID | 不填 | `SigningKey`（本方 ML-DSA 私钥）、`SignerRole`（`client` 或 `server`）、`TrustedKeys`（相同对端公钥的本地副本） |

`etc/forward/frp.toml` 使用普通 FRP TCP 配置，**不要写入** `transport.pq` 或 TLS 私钥。客户端保留 `transport.tls.enable = true`，服务端保留 `transport.tls.force = true`，并为唯一测试端口设 `allowPorts`。两端设相同的 `transport.tcpMux` 和 FRP token。建议使用文件类型 token：`auth.tokenSource.type = "file"` 和 `auth.tokenSource.file.path = "/opt/pqc-frp/etc/forward/auth.token"`；此文件权限同其他角色私钥。Wire 独占隧道 TCP 端口，服务端业务口要跟它不同。FRP 使用 `PQC_PRIVSEP_RED=/opt/pqc-frp/run/red/link.sock` 和 `PQC_PRIVSEP_TLS_PEER`（本机 TLS 的数字 UID）。

也可参考 [Linux 客户端配置样例](../deploy/client.example.json) / [服务端配置样例](../deploy/server.example.json) 和其 `render.py` 生成的 JSON/TOML，但须手工按上表改本地路径和 UID。**不要**在 Mac 执行 Linux 安装器或复制 systemd unit。

## 3. 分进程启动

在独立终端以前台方式启动每个进程，先确认 `sudo -H -u 角色 /usr/bin/id` 的组列表匹配上表；没有 sudo 权限的是角色账号本身，不是操作部署的管理员。下面每条命令的运行目录用 `cd /`，不从用户可写目录运行。所有命令都用 `env -i` 避免从管理终端继承环境。每步看到 ready 日志或者监听文件后再继续；任何一步失败，停掉本次启动的角色，不要切换到非隔离模式。

1. 两端分别启动 Signer：
   ```sh
   sudo -H -u pqc-sign /usr/bin/env -i /opt/pqc-frp/bin/pqc-privsep /opt/pqc-frp/etc/sign/config.json
   ```
2. 服务端启动 frps（命令替换 UID）：
   ```sh
   sudo -H -u pqc-forward /usr/bin/env -i PQC_PRIVSEP_RED=/opt/pqc-frp/run/red/link.sock PQC_PRIVSEP_TLS_PEER="$(id -u pqc-tls)" /opt/pqc-frp/bin/frps -c /opt/pqc-frp/etc/forward/frp.toml
   ```
3. 客户端启动 Wire；服务端在第 4 步启动 TLS **之后**用同一命令启动 Wire：
   ```sh
   sudo -H -u pqc-wire /usr/bin/env -i /opt/pqc-frp/bin/pqc-privsep /opt/pqc-frp/etc/wire/config.json
   ```
4. 两端启动 TLS：
   ```sh
   sudo -H -u pqc-tls /usr/bin/env -i /opt/pqc-frp/bin/pqc-privsep /opt/pqc-frp/etc/tls/config.json
   ```
5. 客户端最后启动 frpc：
   ```sh
   sudo -H -u pqc-forward /usr/bin/env -i PQC_PRIVSEP_RED=/opt/pqc-frp/run/red/link.sock PQC_PRIVSEP_TLS_PEER="$(id -u pqc-tls)" /opt/pqc-frp/bin/frpc -c /opt/pqc-frp/etc/forward/frp.toml
   ```

若之后自行配置系统 [LaunchDaemons](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)，每个 daemon 必须设自己的非 root `UserName`，并确认实际主/附属组、绝对程序路径、环境和专属目录。不要使用登录用户的 LaunchAgent 来冒充四角色隔离；本原型也不接收 launchd 传入的预开 socket。launchd 不保证依赖启动顺序，不能把注册成功当作服务就绪。

## 4. 在 Mac 验收

- `ps -o pid,user,group,command -p PID` 查每个实际进程，确认四 UID 且非 root。检查三 socket 的组和 0660 权限；不匹配就停机修正组与目录继承，不放宽成所有用户可访问。
- 用目标角色实际尝试**打开但不读取**另一角色的测试密钥。例如 `sudo -H -u pqc-wire /bin/sh -c 'exec 3</opt/pqc-frp/etc/tls/tls.key'` 应报 Permission denied；TLS 打开 Signer 私钥、Signer 打开 TLS 私钥、无关角色打开 FRP token 各应失败。不要输出密钥内容。
- 用 Python 3 在无对应链路组的角色账号下试连测试 socket（`socket.AF_UNIX`、`connect`），应被目录/文件权限拒绝。单独在隔离 VM 把配置中一个 Peer 改为其他非 root UID，即使文件权限允许双方连接也要在处理请求前被内核 UID 校验拒绝。原生 `go test ./pkg/privsep` 另外覆盖实际 Darwin socket 双向凭据匹配、错误 UID 与非 Unix 连接拒绝。
- 用无敏感信息的应用测试流，两端 `tcpMux` 开/关各测一次，并观察 `sudo lsof -nP -iTCP -sTCP:LISTEN`，只有 Wire 监听隧道 TCP 端口。错 pin 不应进入 FRP 登录；关闭 TLS 角色应断开已有测试连接、无明文回退。正常结束用 Ctrl-C；异常退出遗留 socket 仅在确认所属进程和监听都停止后按具体路径清理，再按顺序启动。
- 原生测试只有在目标 Mac/VM 上跑过才证实运行时行为。交叉编译不能证明本机 UID、文件、网络隔离。此说明不把 macOS 权限分离称作完整 Sanctum 沙箱。

技术参考：[Apple XNU xucred 结构](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ucred.h) · [Go x/sys Darwin 接口](https://github.com/golang/sys/blob/master/unix/syscall_darwin.go)。
