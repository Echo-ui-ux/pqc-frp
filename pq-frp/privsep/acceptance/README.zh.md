# 四角色隔离版：两机重复验收

**只在两台一次性 Linux 测试机上运行。服务端脚本会主动杀掉 TLS 进程、断开在途测试连接，再启动服务端整套目标。不要在生产机执行。** 不改加密或发包，不需要任何生产数据，不接触公网地址；脚本不远程登录另一台主机。

## 环境与准备

- 两台机器使用同一个源码包、同一套构建，运行中的 systemd（≥249）、cgroup v2、cgroup BPF、Unix socket、`bpftool`、`setpriv`。验收工具用 Python **3.11+**，以便使用标准库 `tomllib`。
- 按[部署手册](../deploy/README.zh.md)安装两端。例：服务端私网 `10.10.0.10`，客户端私网 `10.10.0.20`，两端 `wire_port=17000`、`proxy_port=18080`、`tcp_mux=true`。客户端后端填 `127.0.0.1:19080`。
- 服务端 `proxy_bind` 用明确的私网 IPv4，`application_peer_cidrs` 至少允许服务端自身的代理监听 IP（例 `10.10.0.10/32`），因为验收从服务端自身以该源地址访问 **业务**端口。Wire 的 `wire_peer_cidrs` 仍只授权实际看到的测试客户端。
- 两端先后显式运行 `sudo /usr/local/libexec/pqc-frp/start-checked.sh`（先服务端，再客户端）。使用测试证书、测试 ML-DSA 密钥和测试 token。

## 按顺序运行

从源码仓库根目录执行：

**客户端终端一**：运行合成数据后端并保持打开。它只监听本机回环，不对公网或局域网直接服务。

```sh
python3 pq-frp/privsep/acceptance/probe.py --port 19080
```

**客户端终端二**：核对客户端四个角色的真实 UID、密钥访问、IPC、seccomp 与 cgroup BPF，保留 JSON：

```sh
sudo python3 pq-frp/privsep/acceptance/run.py client-check --mux on > client-on.json
```

**服务端**：确认这是一次性主机，再运行：

```sh
sudo python3 pq-frp/privsep/acceptance/run.py server-e2e --mux on --disposable > server-on.json
```

服务器依次做：

1. 用现有 `accept.py` 查四个不同的 OS UID、有效权限、非授权角色打不开密钥或 IPC、以及实际 cgroup BPF 挂载。
2. 走业务代理口往返各 512 KiB 的随机测试数据，校验请求、长度和回包。
3. 保持已建立的连接，停止服务端 TLS 主进程；要求在途连接确实 EOF/被重置。**超时不算断流通过。**
4. 等待目标、TLS 和转发退出，要求业务端口明确拒绝连接；连接超时不算通过。
5. 使用已验收启动器重启服务端，核对新 TLS invocation ID，再验证原来保持运行的客户端自动重连并完成新的双向传输。

成功后服务端保持恢复后的运行状态；如果已触发故障注入却无法通过，脚本尝试停止服务端目标并记录清理失败。测试完成后，在两边执行 `sudo systemctl stop pqc-frp.target`，并在客户端停止合成后端。日志 JSON 带每步结果及二进制 SHA-256，不写入密钥或测试数据；两端的 `pqc-privsep` 哈希应相同。为了验收关闭复用的模式，请恢复两台 VM 快照或换一对新机器，重新安装 `tcp_mux=false` 的配置，把命令的 `--mux on` 改成 `--mux off`；脚本不会改动已安装配置。这不是同时只重跑一边的混合模式测试。

## 如何读结果

- 只有客户端和服务端 JSON **均为 pass**，才能说该 mux 模式通过本验收。一次服务端 pass 不代表客户端隔离通过。
- 本命令检查正向转发及故障恢复；错误 pin / 工作连接身份不匹配另看 [部署手册的负向用例](../deploy/README.zh.md#3-邻接权限测试通过不等于业务验收通过)和 `TestPeerIdentitySession`。它不是性能压测，也不等于生产审计。
- 开发环境可以运行 `python3 -m unittest discover -s pq-frp/privsep/acceptance -p 'test_*.py' -v`。本次已在云端执行其中 9 项：TCP 合成数据回环、目标配置校验，以及用模拟 systemd 验证流程、失败清理与结果区分。此云端没有系统 systemd、且 AF_UNIX 返回 EPERM，所以没有把这些测试计为四角色整链路通过。
