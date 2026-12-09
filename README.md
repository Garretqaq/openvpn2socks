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

## Docker 部署（推荐）

在 Docker 容器独立的网络命名空间内运行 OpenVPN，**不会修改宿主机路由表，也不会污染宿主机 DNS**，适合 macOS / Linux / Windows。

### 方式一：使用预构建镜像（推荐）

镜像由 GitHub Actions 自动构建并发布到 GHCR，支持 `linux/amd64` 与 `linux/arm64`。

```sh
mkdir -p openvpn2socks && cd openvpn2socks
mkdir config
# 把 VPN 配置文件放到 config/ 目录（见下文「VPN 配置文件准备」）

docker run -d \
  --name ovpn-socks5 \
  --restart unless-stopped \
  --cap-add NET_ADMIN \
  --device /dev/net/tun \
  -v $(pwd)/config:/vpn:ro \
  -p 127.0.0.1:1080:1080 \
  -p 127.0.0.1:8080:8080 \
  -p 127.0.0.1:8081:8081 \
  -e OVPN_CONFIG=/vpn/client.ovpn \
  -e SOCKS5_ADDR=:1080 \
  -e HTTP_ADDR=:8080 \
  -e HEALTH_ADDR=:8081 \
  ghcr.io/garretqaq/openvpn2socks:latest
```

### 方式二：Docker Compose（本地构建）

仓库自带 [docker-compose.yml](docker-compose.yml)，克隆后把配置文件放进 `config/` 即可：

```sh
git clone https://github.com/Garretqaq/openvpn2socks.git
cd openvpn2socks
mkdir -p config
# 把 VPN 配置文件放到 config/ 目录（见下文「VPN 配置文件准备」）

docker compose up -d --build
```

> 想直接用预构建镜像而不本地构建，把 docker-compose.yml 里的 `build: .` 替换为 `image: ghcr.io/garretqaq/openvpn2socks:latest` 即可。

### 方式三：Docker Compose（预构建镜像，供其他机器访问）

方式一 / 方式二默认只监听 `127.0.0.1`，仅本机可用。如果要让**局域网 / 公网上的其他机器**也使用这个代理，需要两处改动：

1. 端口映射去掉 `127.0.0.1:` 前缀，让代理监听所有网卡；
2. **必须**配置 `PROXY_USER` / `PROXY_PASS` 代理认证，否则就是一个公开代理，会很快被扫描滥用。

完整的 `docker-compose.yml`：

```yaml
services:
  ovpn-socks5:
    image: ghcr.io/garretqaq/openvpn2socks:latest
    container_name: ovpn-socks5
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    ports:
      - "1080:1080"    # 去掉 127.0.0.1: 前缀，监听所有网卡，其他机器可访问
      - "8080:8080"
      # - "8081:8081"  # 健康检查端口建议只留给本机，不对外开放
    volumes:
      - ./config:/vpn:ro
    environment:
      OVPN_CONFIG: /vpn/client.ovpn
      SOCKS5_ADDR: ":1080"
      HTTP_ADDR: ":8080"
      HEALTH_ADDR: ":8081"
      KILL_SWITCH: "true"
      AUTO_DNS: "true"
      LOG_LEVEL: info
      # 代理账号密码（SOCKS5 和 HTTP 代理共用）
      PROXY_USER: "myuser"
      PROXY_PASS: "your_proxy_password"
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:8081/healthz >/dev/null || exit 1"]
      interval: 15s
      timeout: 5s
      retries: 3
      start_period: 15s
```

修改环境变量后需要重建容器（`docker compose restart` 不会重新读取 environment）：

```sh
docker compose up -d
```

其他机器上使用（把 `SERVER_IP` 换成运行代理的服务器 IP）：

```sh
# SOCKS5（--socks5-hostname 让域名在代理端解析）
curl --socks5-hostname SERVER_IP:1080 -U myuser:your_proxy_password http://10.19.x.x/

# HTTP 代理
curl -x http://myuser:your_proxy_password@SERVER_IP:8080 http://10.19.x.x/
```

浏览器 / 系统代理设置：类型选 SOCKS5，服务器 `SERVER_IP`，端口 `1080`，填入上面的用户名和密码。

**注意事项：**

- 服务器防火墙 / 云安全组需要放行 TCP `1080`、`8080`（腾讯云等需在控制台安全组添加规则，仅改 compose 不够）。
- 密码建议只用字母和数字，避免 `$`、`#`、`!`、空格等字符，否则 compose 解析或客户端 URL 中需要额外转义。
- 如果只给同一内网的几台机器使用，更安全的做法是把端口绑定到内网网卡 IP，例如 `"10.0.12.15:1080:1080"`，这样公网完全不可达。

### 启动后验证

```sh
# 查看日志，出现 Initialization Sequence Completed 即 VPN 连接成功
docker compose logs -f          # Compose 方式
docker logs -f ovpn-socks5      # docker run 方式

# 健康检查（返回隧道状态 JSON）
curl -s http://127.0.0.1:8081/healthz

# 通过代理访问外网，返回的 IP 应为 VPN 出口 IP
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

---

## VPN 配置文件准备

### 1. 准备 `.ovpn` 文件及配套证书

向 VPN 服务提供方获取客户端配置（通常是一个 `.ovpn` 文件，可能附带 `ca.crt`、客户端证书 `.crt` / `.key` 等文件）。**所有文件必须放在同一目录**（因为 `.ovpn` 内部用相对路径引用证书）。

```sh
mkdir -p config
cp /path/to/your/client.ovpn config/client.ovpn   # 必须命名为 client.ovpn
cp /path/to/your/ca.crt /path/to/your/client*.crt /path/to/your/client*.key config/
```

### 2. 配置文件命名要求

| 文件 | 要求 | 说明 |
| --- | --- | --- |
| `client.ovpn` | **必须**（固定文件名） | OpenVPN 客户端配置，docker-compose.yml 中 `OVPN_CONFIG` 默认指向 `/vpn/client.ovpn` |
| `ca.crt` | 视 `.ovpn` 而定 | 配置里有 `ca ca.crt` 时需要，文件名需与配置内引用一致 |
| `*.crt` / `*.key` | 视 `.ovpn` 而定 | 配置里有 `cert` / `key` 指令时需要，文件名需与配置内引用一致 |

目录结构示例：

```text
openvpn2socks/
├── docker-compose.yml
└── config/               # 挂载到容器内 /vpn（只读）
    ├── client.ovpn
    ├── ca.crt
    ├── client.crt
    └── client.key
```

### 3. 账号密码认证（可选）

如果 `.ovpn` 中包含 `auth-user-pass` 指令，说明服务端需要账号密码，二选一配置：

**方式 A：环境变量**（推荐，修改 docker-compose.yml 或 docker run 命令）

```yaml
environment:
  OVPN_USER: your_vpn_username
  OVPN_PASS: your_vpn_password
```

**方式 B：凭据文件**

```sh
printf 'your_vpn_username\nyour_vpn_password\n' > config/auth.txt
chmod 600 config/auth.txt
```

```yaml
environment:
  OVPN_AUTH_FILE: /vpn/auth.txt
```

> 若 `.ovpn` 中没有 `auth-user-pass`（纯证书认证），则无需任何额外配置，直接启动即可。

### 4. 代理访问认证（可选）

为避免代理被他人滥用，建议开启代理认证。`PROXY_USER` 与 `PROXY_PASS` 同时作用于 SOCKS5 和 HTTP 代理：

```yaml
environment:
  PROXY_USER: proxyuser
  PROXY_PASS: proxypass
```

如果要把代理开放给其他机器使用，请参考上文「方式三：Docker Compose（预构建镜像，供其他机器访问）」的完整配置。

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

---

## 常见问题

**Q：日志报 `Cannot open file ... ca.crt` / `key` 找不到？**
`.ovpn` 中引用的证书是相对路径，请确认 `ca.crt`、`.crt`、`.key` 等文件与 `client.ovpn` 放在同一个 `config/` 目录，且文件名与配置内 `ca` / `cert` / `key` 指令完全一致。

**Q：`curl ifconfig.me` 返回的还是本机 IP？**
说明 VPN 未连接成功或流量未经代理。先 `docker logs` 确认出现 `Initialization Sequence Completed`，并确认使用的是 `--socks5-hostname` 而不是 `--socks5`（后者在本地解析域名）。

**Q：健康检查一直报未连接？**
检查服务端地址、端口是否可达，证书是否过期，以及 `.ovpn` 中是否有 `auth-user-pass` 但未配置 `OVPN_USER` / `OVPN_PASS`。

**Q：如何更新镜像？**
```sh
docker pull ghcr.io/garretqaq/openvpn2socks:latest
docker rm -f ovpn-socks5 && <重新执行 docker run 命令>
# 或 Compose 方式
docker compose pull && docker compose up -d
```
