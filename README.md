# go-openvpn-socks5

基于 Go 标准库零第三方依赖实现的 OpenVPN 转 SOCKS5 / HTTP 代理工具。通过运行并托管官方 `openvpn` 客户端进程，结合 Management Interface 实时状态监听、Kill Switch、推送 DNS 解析与可选网卡绑定，将任意 OpenVPN 连接安全地转换为本地 SOCKS5（TCP `CONNECT` + UDP `ASSOCIATE`）和 HTTP/HTTPS `CONNECT` 代理。

## 核心特性

- **零 Go 第三方依赖**：完全基于 Go 1.24 标准库实现，编译快速、安全可控。
- **OpenVPN 托管与实时监控**：通过 `--management 127.0.0.1 <port> --management-client` 自动拉起并守护 `openvpn`，断线自动指数退避重连。
- **SOCKS5（RFC 1928 / RFC 1929）**：完整支持 TCP `CONNECT`、UDP `ASSOCIATE` 与可选用户名密码认证。
- **HTTP / HTTPS `CONNECT` 代理（可选）**：设置 `-http-addr` 或 `HTTP_ADDR` 即可同时暴露 HTTP 代理与 `Basic` 认证。
- **Kill Switch（默认开启）**：仅当 OpenVPN 处于 `CONNECTED` 状态时才允许代理建连和转发，隧道断开立即拦截流量（SOCKS5 返回 `0x03`，HTTP 返回 `503`），防止真实 IP 泄漏。
- **防 DNS 泄漏与隧道内解析**：自动抓取 OpenVPN `PUSH_REPLY` 中的 `dhcp-option DNS`，或通过 `-dns` / `DNS_SERVERS` 指定上游 DNS，域名在代理端直接经隧道网络解析。
- **可选出口网卡绑定**：支持通过 `-bind-interface auto` 或指定网卡名（如 `tun0`、`utun4`）在 Linux（`SO_BINDTODEVICE`）和 macOS（`IP_BOUND_IF` / `IPV6_BOUND_IF`）强制绑定出口网卡。
- **健康检查端点（可选）**：设置 `-health-addr` 后可通过 `GET /healthz` 获取隧道与连接 JSON 状态。

## 架构概览

```text
应用 (curl / 浏览器 / CLI)
   │  SOCKS5 (TCP + UDP) / HTTP CONNECT
   ▼
ovpn-socks5 (SOCKS5 / HTTP Proxy + Kill Switch + Tunnel DNS)
   │  经容器路由表 或 SO_BINDTODEVICE / IP_BOUND_IF
   ▼
官方 openvpn 进程 (TUN 网卡 + Management TCP 实时状态流)
   │  TLS / 加密隧道
   ▼
远程 OpenVPN Server
```

---

## 快速开始（推荐：Docker Compose）

在 Docker 容器独立的网络命名空间内运行 OpenVPN，**不会修改宿主机路由表，也不会污染宿主机 DNS**，适合 macOS / Linux / Windows。

1. 准备配置文件：
   ```sh
   mkdir -p config
   cp /path/to/your/client.ovpn config/client.ovpn
   ```
   若服务端需要账号密码且未写死在 `.ovpn` 中，取消 [docker-compose.yml](docker-compose.yml) 中 `OVPN_USER` / `OVPN_PASS` 或 `OVPN_AUTH_FILE` 的注释。

2. 构建并启动：
   ```sh
   docker compose up -d --build
   ```

3. 查看运行状态与健康检查：
   ```sh
   docker compose logs -f
   curl -s http://127.0.0.1:8081/healthz
   ```

---

## 宿主机直接运行（Linux / macOS）

> 创建 `tun`/`utun` 网卡需要管理员权限，且宿主机需已安装 `openvpn`。

```sh
# 编译二进制
go build -o ovpn-socks5 ./cmd/ovpn-socks5

# 方式一：默认走系统路由表
sudo ./ovpn-socks5 -config ./client.ovpn -socks5-addr 127.0.0.1:1080 -http-addr 127.0.0.1:8080

# 方式二：若不希望接管宿主机默认路由，可配合 --route-nopull 并绑定 VPN 网卡（视服务端推送情况）
sudo ./ovpn-socks5 -config ./client.ovpn -bind-interface auto -dns 1.1.1.1:53
```

**关于 `-bind-interface` 与 `--route-nopull` 的说明**：
- 在 Docker 容器中无需设置 `-bind-interface`（留空即可），OpenVPN 推送的默认路由仅影响容器自身网络命名空间，所有流量天然走 `tun0`。
- 在宿主机直接运行时，若配合 `-openvpn-args "--route-nopull"` 且服务端不拦截源地址路由策略，可尝试 `-bind-interface auto` 将代理出口 Socket 绑定到 OpenVPN 创建的 TUN 网卡；但注意在部分 Linux/macOS 环境下，如果内核路由表中缺少目标网段经过 TUN 网卡的路由项，单靠绑定网卡可能仍受策略路由或源地址选择影响，此时更推荐直接使用 Docker 模式。

---

## 配置参数与环境变量

CLI Flag 优先级高于环境变量。

| CLI Flag | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `-config` | `OVPN_CONFIG` | `""` | `.ovpn` 配置文件路径（非 `-proxy-only` 模式必填） |
| `-openvpn-bin` | `OVPN_BINARY` | `openvpn` | `openvpn` 可执行文件路径或命令名 |
| `-auth-file` | `OVPN_AUTH_FILE` | `""` | `--auth-user-pass` 凭据文件路径 |
| `-ovpn-user` | `OVPN_USER` | `""` | OpenVPN 用户名（与 `-ovpn-pass` 成对使用，自动写入 `0600` 临时文件） |
| `-ovpn-pass` | `OVPN_PASS` | `""` | OpenVPN 密码 |
| `-openvpn-args` | `OVPN_EXTRA_ARGS` | `""` | 额外传给 `openvpn` 的参数（空格分隔，如 `--verb 3`） |
| `-socks5-addr` | `SOCKS5_ADDR` | `:1080` | SOCKS5 监听地址，设为空字符串禁用 |
| `-http-addr` | `HTTP_ADDR` | `""` | HTTP / HTTPS `CONNECT` 监听地址，为空时不启用 |
| `-health-addr` | `HEALTH_ADDR` | `""` | 健康检查 HTTP 监听地址（提供 `GET /healthz`） |
| `-proxy-user` | `PROXY_USER` | `""` | SOCKS5 与 HTTP 代理认证用户名（需与 `-proxy-pass` 成对配置） |
| `-proxy-pass` | `PROXY_PASS` | `""` | SOCKS5 与 HTTP 代理认证密码 |
| `-bind-interface` | `BIND_INTERFACE` | `""` | 出口网卡绑定：`""`（按路由表）、`auto`（自动匹配隧道 IP 网卡）或网卡名 |
| `-dns` | `DNS_SERVERS` | `""` | 逗号分隔的自定义 DNS（如 `1.1.1.1:53,8.8.8.8`） |
| `-auto-dns` | `AUTO_DNS` | `true` | `-dns` 为空时是否自动使用 OpenVPN 推送的 DNS |
| `-kill-switch` | `KILL_SWITCH` | `true` | OpenVPN 未处于 `CONNECTED` 时阻断全部代理流量 |
| `-dial-timeout` | `DIAL_TIMEOUT` | `15s` | 出站连接与 DNS 解析超时 |
| `-proxy-only` | `PROXY_ONLY` | `false` | 仅启动代理服务，不拉起 `openvpn`（适合独立 sidecar 容器） |
| `-log-level` | `LOG_LEVEL` | `info` | 日志级别：`debug`、`info`、`warn`、`error` |

---

## 验证代理

```sh
# 验证 SOCKS5（使用 --socks5-hostname 确保域名在代理端走隧道 DNS 解析）
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me

# 若开启了代理认证
curl --socks5-hostname 127.0.0.1:1080 -U proxyuser:proxypass https://ifconfig.me

# 验证 HTTP 代理
curl -x http://127.0.0.1:8080 https://ifconfig.me

# 查看健康状态
curl -i http://127.0.0.1:8081/healthz
```
