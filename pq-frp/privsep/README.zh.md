# PQC-FRP TCP 权限分离原型（Linux）

基于 Echo-ui-ux/pqc-frp 的 c3a2241a00ac8c55a9f683c14c58f73eb886c964。
这是验证版本，不是完整 Sanctum 或生产部署包。不改 TLS/ML-DSA 线协议；TCP 上直接发标准 TLS 首字节，不额外发 FRP 自定义字节。

## 数据通路

```text
client  FRP ──明文 Unix── TLS ──密文 Unix── Wire
                       │ 签名 IPC            │ 纯 TCP / TLS 密文
                    ML-DSA signer            │
server  FRP ──明文 Unix── TLS ──密文 Unix── Wire
                       │ 签名 IPC
                    ML-DSA signer
```

- **Wire**：只能按固定 TCP 地址监听（服务端）或连接（客户端），不加载密钥。隧道 TCP 地址只由 Wire 绑定/连接；frps 普通业务代理监听与此独立。
- **TLS**：TLS 1.3/mTLS、X25519MLKEM768 和原有 PQFRPID1 身份校验；只收发 Unix IPC。持有 TLS 证书私钥和会话密钥，不读取 ML-DSA 私钥。服务端仅在认证完成后连接 FRP。
- **Signer**：持有 ML-DSA 私钥，只接受指定 UID 发送的有版本、角色与长度限制的握手请求；重算摘要、检查对端 pin，客户端签名前独立校验服务端证明。请求限速 16 次/秒、突发 32 次；审计不记请求内容。不会导出私钥。签名进程不能独立证明 TLS exporter 来自真实网络握手；服务端按现有协议先签名、后检查客户端持钥证明。不能据此声称被攻破的 TLS 进程绝对无法滥用签名。
- **FRP**：原有控制、yamux 和 TCP 业务转发；既不读取隧道私钥，也不监听原控制端口。由 TLS 通过已校验本地 UID 的专用 socket 传入远端指纹；frps 把指纹绑定到控制会话，拒绝其他指纹接管当前 RunID 或附加工作连接。业务进程仍必须能访问它被授权的本地应用/业务监听。
- Unix socket 两边检查 Linux `SO_PEERCRED`，拒绝未知 UID。TLS/signer 另用 seccomp 阻止新建非 AF_UNIX socket（amd64/arm64），并在安装该过滤器失败时退出。
- TLS 一体负责加密和解密；并非 Sanctum 的独立加/解密进程。暂不支持非 TCP 代理、visitor、XTCP、HTTP/HTTPS vhost、仪表盘、QUIC/WS 等传输。业务外侧两段仍不受该隧道自动保护。默认不开启隔离模式时，原有受保护 TCP 行为保持不变。隔离配置不包含原路径所需私钥，不能静默回退。

## 构建和回归

Go 1.27，Python 3.11+，OpenSSL；普通非 root 用户运行。不要在 4 GB 开发机上做全量编译，优先云端。
```sh
mkdir -p bin
go build -p 4 -trimpath -tags frpc,noweb -o bin/frpc ./cmd/frpc
go build -p 4 -trimpath -tags frps,noweb -o bin/frps ./cmd/frps
go build -p 4 -trimpath -o bin/pqc-privsep ./cmd/pqc-privsep
go build -p 4 -trimpath -o bin/pqc-keygen ./cmd/pqc-keygen
go test -p 4 -tags noweb ./cmd/pqc-privsep ./pkg/transport ./pkg/config/v1/validation ./client ./server
python3 pq-frp/privsep-smoke.py
```
脚本生成临时证书和密钥，只使用 127.0.0.1。覆盖 mux 开/关传输、原 FRP TCP 控制端口没打开、错误 ML-DSA pin 和错误 IPC UID 不到 FRP 登录、TLS 进程死亡切断在途流。脚本的同 UID 测试开关仅用于功能测试，不能证明文件/UID 隔离，绝不能放进服务配置。

## 不同 UID 的部署配置模板（先在隔离主机验收）

每台机创建四个不同、无登录 shell 的非 root 用户：`pqc-wire`、`pqc-tls`、`pqc-sign`、`pqc-forward`，各自没有 sudo 和其他服务的用户组。每条 IPC 设专用组，只加两端。不要放在双方可任意改写的公共目录。root 创建 `/run/pqc-frp` 0755 并用 tmpfiles 在重启后重建。各子目录示例：

| 目录 | setgid 目录创建者（客户端 / 服务端） | 组成员 | 模式 |
|---|---|---|---|
| black | wire / tls | wire、tls | 2750 |
| red | tls / forward | tls、forward | 2750 |
| sig | sign / sign | sign、tls | 2750 |

各角色只在自己负责的目录 bind socket；组只可遍历，socket 本身为 0660。每个服务定好私钥目录的属主并设 0700，密钥 0600；TLS 私钥仅 TLS 用户可读，身份私钥仅 signer 可读。公钥按配置复制。给 forward 单独的 FRP 配置/FRP token，勿复制 TLS 与 ML-DSA 私钥。所有配置由 root 管理，角色不可写；路径固定，不使用插件或可变配置来开启旁路。各服务使用 `role.service.example`，填绝对命令、该角色用户、必要链路组、唯一写入目录；不创建 socket 的 wire-server 和 frpc 删除 `ReadWritePaths`。TLS/signer 的 AddressFamilies 只填 AF_UNIX；Wire/FRP 按业务要求加 AF_INET（需要 IPv6 才加 AF_INET6）。给 Wire 和 FRP 再用部署机防火墙、独立网络命名空间或 systemd IPAddressAllow/Deny 限定各自网络范围；此模板不代填实际网段/端口规则。不要向服务传入预先打开的网络 FD。目录和 socket ACL 是生产约束，不是可选操作。

下面是布局示例，JSON 字段为大小写所示；路径可用绝对路径。把 uid 字符串换成同机对应用户 `id -u` 的数字，不要填写 root 或相同 UID。

| 角色 | Listen / Input | Dial / Output | 其余字段 |
|---|---|---|---|
| wire-client | `/run/pqc-frp/black/w.sock` | 固定外网地址 | `NetworkAddress`, `InputUID`=tls |
| wire-server | 固定隧道 TCP 绑定 | `/run/pqc-frp/black/t.sock` | `NetworkAddress`, `OutputUID`=tls |
| tls-client | `/run/pqc-frp/red/t.sock` | black/w.sock | `InputUID`=forward、`OutputUID`=wire |
| tls-server | black/t.sock | `/run/pqc-frp/red/f.sock` | `InputUID`=wire、`OutputUID`=forward |
| signer | `/run/pqc-frp/sig/s.sock` | 无 | `InputUID`=tls、`SigningKey` 指向身份私钥、`SignerRole` 为 client 或 server、`TrustedKeys` 为对端公钥路径数组 |

JSON 通用字段：`Role`、`Input`、`Output`、`InputUID`、`OutputUID`。TLS 两端都填 `CertFile`、`TLSKeyFile`、`CAFile`、`PublicKey`（本方 ML-DSA 公钥）、`TrustedKeys`（对端公钥路径数组）、`Signer`（sig/s.sock）、`SignerUID`；tls-client 还要 `ServerName`，须匹配证书。wire-server 不填 Input/UID，wire-client 不填 Output/UID。

FRP 在原 TCP 配置上移除 `transport.tls.{certFile,keyFile,trustedCaFile}` 与 `transport.pq`，客户端保留 `transport.tls.enable=true`，服务端保留 `transport.tls.force=true`。保持普通 FRP token 配对，服务端用 `allowPorts` 只授权测试端口；TCPMux 两边匹配。FRP service 设置 `PQC_PRIVSEP_RED`（客户端 red/t.sock，服务端 red/f.sock）及 `PQC_PRIVSEP_TLS_UID`（同机 TLS 用户 UID）。先启动两边 signer、frps 和 wire-client，再启动 tls-server、wire-server、tls-client，最后 frpc。异常退出后清理对应 bind socket 的旧文件时，先确认所属服务已停止；不要删除活 socket。

真实隔离验收仍要在目标 OS 确认：切换到每个角色用户逐个试读其他角色私钥、尝试越过允许的 IPC 路径，确保都失败；核对服务限制与各自网络范围；再跑功能测试、错 pin、断 TLS 进程及恢复测试。只通过回环功能测试也不能称为完成了生产沙箱审计。

## 连接限制
每角色可选 JSON 字段：`MaxPending`（默认 32）、`MaxEstablished`（128）、`HandshakeSeconds`（15）、`IdleSeconds`（600）、`DrainSeconds`（30）。握手和已建立转发使用独立并发槽，进程停机主动关闭两端。正常半关闭允许对端在 drain 窗口内回数据；超时关闭隧道。请按业务的最大响应时间、TCPMux 心跳与文件传输规模调整后测试，勿直接用公网流量验收。

部署包见 [deploy/README.zh.md](deploy/README.zh.md)。旧版原型的本地 IPC 与本版不互通，Wire/TLS/签名/FRP 应成套升级。外部 PQFRPID1 握手格式保持不变。
