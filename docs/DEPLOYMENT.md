# 部署与构建指南

[返回项目首页](../README.md) · [English](DEPLOYMENT_EN.md)

[部署服务](#运行服务) · [ICE 节点](#ice) · [证书与客户端](#clients) · [账号与拼图](#account) · [状态接口](#stats) · [源码构建](#build)

## 运行服务

### 1. 准备部署配置

在已安装 **Docker Engine 和 Compose 插件**的 Linux 服务器上操作，先确认 `docker compose version` 可用。Compose 使用主机网络；`INTERNAL_IP` 必须是宿主机实际可绑定的地址。

从同一个 [GitHub Release](https://github.com/kunkundi/crossdesk-server/releases) 下载 **`compose.yaml`** 和 **`env.example`**，放在单独的部署目录中。在该目录执行：

```bash
cp env.example .env
```

Release 附件中的 `env.example` 已固定对应镜像 tag。源码仓库中的文件名是 [`.env.example`](../.env.example)，其镜像值为 `latest`；使用它时请自行选择固定发布 tag。后续 Compose 命令都在配置目录执行。

### 2. 编辑 `.env`

用文本编辑器填写以下配置，替换所有示例地址。云服务器存在公网 NAT 时，公网和内网 IP 通常不同；公网 IP 直接配置在网卡上时，两项可以相同。

| 配置 | 用途 / 默认值 |
| --- | --- |
| `CROSSDESK_IMAGE` | 使用与部署文件配套的固定发布 tag |
| `EXTERNAL_IP` | 公网 IP，用于默认 TURN 地址与自动证书生成 |
| `INTERNAL_IP` | Coturn 监听和中继使用的本机网卡 IP |
| `CROSSDESK_SERVER_PORT` | WSS / HTTPS 共用端口，Compose 默认 `9099` |
| `COTURN_PORT` | STUN / TURN 端口，默认 `3478` |
| `MIN_PORT` / `MAX_PORT` | TURN 媒体端口范围，默认 `50000`–`60000` |
| `COTURN_AUTH_SECRET` | 信令服务与 Coturn 共享的签名密钥，不填入客户端 |
| `COTURN_STATELESS_NONCE_SECRET` | 独立的 nonce 密钥，生成后持久保存 |
| `CROSSDESK_DATA_DIR` | 数据与证书的宿主机目录，默认 `/var/lib/crossdesk` |
| `CROSSDESK_LOG_DIR` | 业务日志的宿主机目录，默认 `/var/log/crossdesk` |
| `CROSSDESK_TLS_CERT_PATH` / `CROSSDESK_TLS_KEY_PATH` | 服务端实际使用的证书链与私钥的**绝对路径**，可指向 ACME 客户端写的任意文件名；留空沿用 `certs/api.crossdesk.cn_*` |
| `LUCKY_CERT_DIR` | ACME（Lucky）写证书的宿主机目录，容器内只读挂载；留空用 `${CROSSDESK_DATA_DIR}/certs` |
| `CROSSDESK_TLS_CERT_FILE` / `CROSSDESK_TLS_KEY_FILE` | 仅 Coturn 用：上面两个路径的文件名部分（它挂的是目录不是文件） |
| `CROSSDESK_CAPTCHA_ADDR` | 拼图 sidecar 的 `host:port`，默认 `127.0.0.1:8080`；**留空即关闭拼图闸门** |
| `CROSSDESK_DEVICE_TICKET_DAYS` | 设备免拼图票据有效期，默认 `90`（`1`–`3650`），每次登录续期 |

使用 Lucky 等 ACME 客户端时，把 `LUCKY_CERT_DIR` 指向它输出证书的目录，并把 `CROSSDESK_TLS_CERT_PATH` / `CROSSDESK_TLS_KEY_PATH` 指到该目录下的证书链与私钥文件（容器内路径，例如 `/var/lib/crossdesk/certs/example.com.crt`）。服务端按 `CROSSDESK_TLS_RELOAD_INTERVAL_MS`（默认 60000）轮询文件，续期后自动热加载，**不需要重启容器**；新证书的 `notAfter` 若早于当前已加载的证书会被拒绝并告警，重载失败保留旧证书。

分别运行两次下面的命令，将两个不同的输出填入上述两个密钥字段：

```bash
openssl rand -hex 32
openssl rand -hex 32
```

可选项 `COTURN_PUBLIC_HOST` 用于向客户端公布独立的 TURN 域名 / IP，留空时使用 `EXTERNAL_IP`。`COTURN_CREDENTIAL_TTL_SECONDS` 默认 `3600` 秒，范围为 `60`–`86400`；`COTURN_LOG_LEVEL` 默认 `warning`，`COTURN_MEMORY_LIMIT` 默认 `512m`。完整参数见 [环境变量示例](../.env.example)。

客户端登录和会话协商时由信令服务签发临时 TURN 用户名、密码；不要在客户端或 Web 页面中配置服务器共享密钥。更新服务端时同时核对客户端的版本兼容性。

### 3. 放通端口并启动

防火墙及云安全组需要允许：

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| `CROSSDESK_SERVER_PORT`，默认 `9099` | TCP | WSS、状态接口与管理后台 |
| `COTURN_PORT`，默认 `3478` | TCP / UDP | STUN / TURN |
| `MIN_PORT`–`MAX_PORT`，默认 `50000`–`60000` | UDP | TURN 中继媒体 |

保存 `.env` 后执行：

```bash
sudo docker compose config -q
sudo docker compose pull
sudo docker compose up -d --no-build
sudo docker compose ps
```

`crossdesk_server` 会首次生成证书并创建数据库；`crossdesk_coturn` 等待证书文件就绪后启动。`crossdesk_captcha`（拼图 sidecar）以 `network_mode: host` 只监听回环，**不要为它开放任何端口，也不要把 `CROSSDESK_CAPTCHA_ADDR` 指向公网地址**——它的 `/api/v1/manage/*` 没有任何鉴权层可依赖。Compose 的健康检查只确认密钥和证书文件存在，还需通过下文的状态接口及实际客户端连接验证服务。

> **拼图 sidecar 没有可用的健康检查。** `go-captcha-service:1.0.5` 自带的 `-health-check` 自检是坏的（输出 `HTTP health check failed: <nil>` 并退出 1），镜像又是 scratch 基础、没有 shell 可写探测命令，所以 `compose.yaml` 显式禁用了它的 healthcheck，`crossdesk_server` 只等它**启动**（`service_started`）而不等它就绪。放流量前请手工确认一次：
>
> ```bash
> curl -s "http://127.0.0.1:8080/api/v1/public/get-data?id=slide-default" | head -c 80
> # 期望以 {"code":200, 开头；连不通就检查 crossdesk_captcha 容器与 8080 端口占用
> ```
>
> sidecar 不可达时服务端按**失败关闭**处理：登录会被拒（而不是跳过拼图），所以这是可用性问题，不是安全问题。

> 国内网络拉取 `docker.io` 常超时。此时把 `.env` 的 `CROSSDESK_CAPTCHA_IMAGE` 改成镜像站前缀即可，例如 `docker.1ms.run/wenlng/go-captcha-service:1.0.5`；镜像 tag 必须保持 `1.0.5`，服务端只认 `check-data` 的 `data == "ok"`。

本文连接示例均使用 Compose 默认端口 **9099**；如果修改了端口，后续 URL 和客户端配置也要一起修改。直接运行二进制且不传端口参数时，程序默认使用 **9090**。

### TURN 中继目的地址

默认配置拒绝向三个 IPv4 私网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、链路本地网段 `169.254.0.0/16` 和阿里云实例元数据地址 `100.100.100.200` 转发流量。局域网客户端仍可连接 TURN 服务并使用公网对端。

如果确需通过 TURN 访问某台内网设备，在部署目录的 `compose.yaml` 中，向 `services.coturn.command` 添加一项，例如 `--allowed-peer-ip=192.168.50.20`。请替换为实际设备地址并保留五条拒绝规则。单个地址的允许规则优先于对应网段的拒绝规则。运行 `sudo docker compose config -q` 校验配置，再运行 `sudo docker compose up -d --no-deps coturn` 应用。重建会中断该实例上已有的中继会话。

使用 `--external-ip=EXTERNAL_IP/INTERNAL_IP` 映射时，Coturn 会自动放行映射中的 `INTERNAL_IP`。如果该地址还承载 SSH、Web 等服务，可用宿主机防火墙限制 Coturn 发往此地址的流量，仅放行目的端口在 `MIN_PORT` 到 `MAX_PORT` 范围内且确由 Coturn 使用的中继连接及其回包。

<a id="ice"></a>

### 会话 ICE 节点

默认根据 `COTURN_PUBLIC_HOST`（为空时用 `EXTERNAL_IP`）和 `COTURN_PORT` 下发 STUN、UDP / TCP TURN 节点。需要自定义完整列表时，在 `.env` 设置 `CROSSDESK_ICE_SERVERS`；它会**替代默认列表**，不是追加。示例：

```dotenv
CROSSDESK_ICE_SERVERS='[{"urls":["stun:203.0.113.10:3478"]},{"urls":["turn:203.0.113.10:3478?transport=udp","turn:203.0.113.10:3478?transport=tcp"]}]'
```

将示例 IP 换成实际地址。TURN 条目未提供 `shared_secret` 时使用 `COTURN_AUTH_SECRET`；单独指定的密钥必须与对应 TURN 服务一致，只保存在服务端。变量未设置或留空时使用默认列表；显式 `[]` 表示不下发 STUN / TURN，仅允许本地候选。

当前解析器支持 `stun:` 和 `turn:`，TURN 可选择 UDP / TCP，STUN URL 不接受 `transport` 参数；原生 ICE 路径暂不支持 `turns:`。配置最多 16 个条目、合计 32 个 URL，STUN / TURN 各最多 8 个不同节点；非法配置会阻止启动。校验规则见 [配置签发实现](../src/ice_server_config_issuer.cpp)。

上报 `ice_config_version: 1` 的客户端接收带有效期的完整会话配置，替代本地 ICE 列表；服务端同时保留旧临时 TURN 凭据以兼容相应旧客户端。备用 STUN / TURN 也应在这里配置，让原生端和 Web 使用相同节点。修改 `.env` 后重新创建信令容器；改地址不会迁移已建立的媒体路径。

<a id="clients"></a>

## 证书与客户端连接

### 使用 Lucky 等 ACME 客户端的证书

生产部署推荐让 Lucky（或任意 ACME 客户端）签发受信任的域名证书，再把目录只读挂进容器：

1. 在 Lucky 里配置该域名（含正确 SAN）的 ACME 证书，输出目录记作宿主机路径 `/path/to/lucky/certs`。
2. 在 `.env` 里设置：

   ```dotenv
   LUCKY_CERT_DIR=/path/to/lucky/certs
   CROSSDESK_TLS_CERT_PATH=/var/lib/crossdesk/certs/example.com_bundle.crt
   CROSSDESK_TLS_KEY_PATH=/var/lib/crossdesk/certs/example.com.key
   CROSSDESK_TLS_CERT_FILE=example.com_bundle.crt
   CROSSDESK_TLS_KEY_FILE=example.com.key
   ```

   路径前缀 `/var/lib/crossdesk/certs` 是容器内的固定挂载点，文件名随便起；后两个变量给 Coturn 用，必须与路径的最后一段一致。
3. `docker compose up -d --no-build` 后查看日志中的 `TLS material: cert=..., key=..., reload_interval_ms=...` 与 `TLS context loaded and published`。
4. 证书续期后**不需要重启**：服务端在 60 秒内（可调）发现文件变化并热加载，`docker compose logs -f crossdesk-server` 能看到新的重载记录，已建立的连接不会被断开。
5. 如果日志出现 `TLS certificate expires earlier than the loaded one; refusing to publish a stale renewal`，说明 ACME 客户端写出了半截或回滚的证书，检查它的原子写（写临时文件后 rename）后再重试。

使用 ACME 证书后，客户端**不需要导入根证书**，也不需要再执行下文的 `certutil` / `update-ca-certificates`。

### 信任自己的服务器证书

不配置 ACME 时，默认文件位于 `${CROSSDESK_DATA_DIR}/certs/`：

| 文件 | 用途 |
| --- | --- |
| `api.crossdesk.cn_root.crt` | 分发到客户端的根证书 |
| `api.crossdesk.cn_bundle.crt` | 服务端证书链 |
| `api.crossdesk.cn.key` | 服务端私钥，保留在服务器 |

这些是程序约定的**文件名**，不要求服务器使用 `api.crossdesk.cn` 域名。[自动生成脚本](../docker/generate_certs.sh) 只将 `EXTERNAL_IP` 写入证书的 IP 地址范围；客户端应使用该 IP。使用自定义域名时，需提供包含该域名的有效证书链和私钥，分别放到 `bundle.crt` 和 `.key` 对应的上述路径。

[启动脚本](../docker/start.sh) 会复用已有证书。升级镜像或修改 `.env` 中的 IP 后，原证书仍会生效。使用受系统信任的 CA 证书时通常无需额外导入根证书。

将自己部署的 `api.crossdesk.cn_root.crt` 复制到客户端后，按平台导入系统信任库：

```powershell
# Windows：管理员 PowerShell，替换为实际文件路径
certutil -addstore "Root" "C:\path\to\api.crossdesk.cn_root.crt"
```

```bash
# Ubuntu / Debian
sudo cp /path/to/api.crossdesk.cn_root.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
```

```bash
# macOS
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain /path/to/api.crossdesk.cn_root.crt
```

在 iPhone 或 iPad 上手动安装根证书描述文件后，打开 **设置 → 通用 → 关于本机 → 证书信任设置**，为该根证书启用完全信任。

<a id="certificate-rotation"></a>

### 更换旧版自动生成的证书

旧版脚本签发的服务器证书有效期为 3650 天，即使设备已信任根证书，iOS 仍会拒绝连接。可用 `openssl x509 -in api.crossdesk.cn_bundle.crt -noout -dates` 查看服务器证书的起止日期。新版脚本签发的服务器证书有效期为 825 天，请在到期前换证。

1. 在服务器上用新版脚本运行 `bash docker/generate_certs.sh <EXTERNAL_IP> <新建空目录的绝对路径>`，将两个参数替换为实际值。脚本每次生成一套新证书。
2. 将新目录中的 `api.crossdesk.cn_root.crt` 分发给所有客户端并启用信任，切换前保留对旧根证书的信任。
3. 在部署目录运行 `sudo docker compose down`。将 `${CROSSDESK_DATA_DIR}/certs` 移到备份位置，把新目录放到原来的 `certs` 路径，然后运行 `sudo docker compose up -d --no-build`。
4. 使用配置的 IP 重新连接。确认客户端均可连接后移除旧根证书的信任。如需回退，停止服务、恢复备份的证书目录，再启动服务。

### 配置控制端与被控端

1. 在桌面端打开 **设置 → 常规 → 自建服务配置**。
2. 填写服务器 IP / 域名及信令端口 `9099`，确认后返回。地址不带协议、路径或端口；当前版本由服务端下发 TURN 地址，无需单独填写 TURN 端口。
3. 勾选 **自建服务配置**，点击设置窗口的 **保存**。控制端与被控端使用同一套服务。
4. 信任证书后重新连接客户端，等待连接服务器成功，使用被控端当前显示的 ID 和密码连接。

桌面端使用**系统信任库**，此弹窗没有证书文件选择器。切换服务器后重新核对设备 ID；当前桌面端自动启用 SRTP，可与浏览器互通。

- **Web：** 在主脚本加载前设置 `window.CROSSDESK_CONFIG.signalingUrl`，详见 [Web 部署指南](https://github.com/kunkundi/crossdesk-web-client/blob/HEAD/docs/DEPLOYMENT.md#configuration)。浏览器同样需要信任 WSS 证书，会话 ICE 节点由服务端下发。
- **原生移动端：** 在应用的服务器设置中填写同一信令主机与端口。证书处理受平台影响，建议使用系统受信任 CA 签发的证书，尤其是 Android；具体见 [iOS](https://github.com/kunkundi/crossdesk/tree/HEAD/apps/ios) 和 [Android](https://github.com/kunkundi/crossdesk/tree/HEAD/apps/android) 应用说明。

<a id="stats"></a>

## 服务状态接口

`GET /stats` 和 `GET /api/stats` 与 WSS 共用 HTTPS 端口，**无需管理登录**，返回汇总统计并允许跨域读取。可在服务器上使用以下命令检查；替换示例 IP，若调整了数据目录也需修改根证书路径：

```bash
curl --fail --cacert /var/lib/crossdesk/certs/api.crossdesk.cn_root.crt \
  https://203.0.113.10:9099/stats
```

使用受信任 CA 的域名证书时：

```bash
curl --fail https://your-domain.example.com:9099/stats
```

| 字段 | 含义 |
| --- | --- |
| `online_device_count` | 当前在线原生设备总数（电脑 + 移动端），排除 `web-*` 与 `C-*` |
| `online_pc_client_count` | 当前在线电脑客户端数，未上报平台的原生设备也计入此项 |
| `online_mobile_client_count` | 当前在线 iOS / Android 客户端数，按已上报平台识别，排除 `web-*` 与 `C-*` |
| `online_web_client_count` | 当前在线 `web-*` 客户端数 |
| `online_cli_client_count` | 在线 `cli-*` 控制端数量 |
| `active_connection_count` | 活动远控连接数，按 host 与各 guest 的连接分别计数 |
| `online_duration_seconds` | 当前在线设备的本次在线时长合计 |

服务端不再统计或返回累计在线、累计控制、累计被控时长。旧数据库中的对应列保留但停止读写，新数据库不创建这些列；本次在线与远控时长继续提供。

时长单位为秒。管理后台的明细接口使用 `/api/admin/*`，需要管理登录；公共状态接口不会返回设备明细。

<a id="account"></a>

## 账号、同账号免密与拼图验证码

服务端在存在账号（`/admin/accounts` 里至少一个）时启用账号闸门：

- **同账号设备互连不需要密码。** 两台设备登录同一账号后，它们之间的远控会话服务端直接放行，被控端设过的连接密码、是否首次连接、是否刚改过密码都不影响。客户端对同账号设备不必保存密码；**非同账号**设备仍按原来的方式校验连接密码。
- **设备登录需要先过拼图。** 设备首次登录（或换了账号、换了设备密钥、票据过期）时服务端回 `{"status":"fail","reason":"captcha_required","error_code":"CAPTCHA_REQUIRED"}`，客户端随后调用同一条 HTTPS 端口上的两条路由：

  ```bash
  # 取一张缺口拼图（返回主图与拼图块的 base64，不含答案；display_x/display_y 是拼图块初始摆放位置）
  curl --fail --cacert ... https://<host>:9099/api/captcha/challenge

  # 用户横向拖动后提交缺口在主图里的绝对坐标，格式严格为 "x,y"（十进制定点，不是偏移量、不是展示位置）
  curl --fail --cacert ... -X POST https://<host>:9099/api/captcha/verify \
    -H 'Content-Type: application/json' \
    -d '{"challenge_id":"<上一步返回值>","value":"135,131"}'
  # 成功回 {"ticket":"<43 字符>","expires_in":300}
  ```

  注意拼图**只有一次机会**：`check-data` 调用即消费挑战，答错后同一个 `challenge_id` 再提交正确答案也会失败，必须重新取图。

  把 `ticket` 作为 `captcha_ticket` 字段重发 `login`，通过后回包带 `device_login_ticket`；此后这台设备用该票据跳过拼图，有效期由 `CROSSDESK_DEVICE_TICKET_DAYS` 控制并在每次登录时续期。
- 拼图票据**一次性、5 分钟、绑定来源 IP 段**（IPv4 `/24`、IPv6 `/48`）。反向代理时必须让服务端看到真实客户端地址，否则同一出口下的其它客户端无法复用票据。
- 拼图失败与密码失败共用一套限流：来源 20 次 / 目标 5 次 / 900 秒窗口，指数退避 60 秒起、最长 4 小时。锁定状态在管理后台 **风控** 页可查，也能在那里手动加锁 / 解锁。
- 登录记录写入 `login_audit`（保留 `CROSSDESK_LOG_RETENTION_DAYS` 天），`GET /api/admin/login-audit` 可按账号、设备、事件查询。
- 管理后台登录（`/api/admin/login`）同样需要 `captcha_ticket`，前端会自己先调上面两条接口。
- **不做旧客户端兼容**：不认识 `CAPTCHA_REQUIRED` 的旧客户端会直接登录失败，升级时必须服务端与客户端同版本发布。
- 只想在可信内网关掉拼图时，把 `.env` 的 `CROSSDESK_CAPTCHA_ADDR` **留空**并重建信令容器；只有空地址表示关闭。
- 改账号密码用 `change_account_password`（需旧密码）；成功后该账号**其它设备全部作废**——解绑、清空登录公钥、删免拼图票据与重连票据，下次登录要重新输密码并重新过拼图。

<a id="build"></a>

## 从源码构建

CI 在 **Ubuntu 22.04、amd64 / arm64** 上构建。安装 Git、C++17 编译工具链和 [Xmake](https://xmake.io/guide/quick-start.html)；第三方 C++ 依赖由 Xmake 下载。下面的 Linux 依赖命令与 CI 基线一致：

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates git curl unzip build-essential

git clone https://github.com/kunkundi/crossdesk-server.git
cd crossdesk-server
xmake f -c -m release -y
xmake b -vy crossdesk_server
```

首次构建前需确保 `xmake --version` 可用。其他系统的源码配置见 [xmake.lua](../xmake.lua)，当前发布流程只提供 Linux 二进制与容器镜像。切换 Debug 使用 `xmake f -m debug`；`xmake r -d crossdesk_server` 表示使用调试器运行。

认证队列回归与旧协议 WSS 集成测试（需要 Python 3、`websockets>=15` 和 `openssl` 命令）：

```bash
xmake b credential_queue_test credential_server_fixture
xmake r credential_queue_test
# 按当前平台、架构和构建模式替换 fixture 路径。
python3 tests/credential_server_integration.py \
  --fixture build/linux/x86_64/release/credential_server_fixture --clients 2100
```

测试在临时目录创建独立证书与数据库，验证来源等待超过 15 秒、断线释放名额、队列到期，以及集中登录、停服和重启后的再次登录。所有登录都执行真实 Argon2id 校验，模拟客户端不重试登录；TCP/TLS 握手并发限制为 64，避免本机 listen 队列先溢出。集中登录用例提高回环 IP 的来源额度，来源限额另有独立用例；结果不代表默认配置允许同一 IP 下 2100 台设备同时接纳，也不代表生产机器性能。

### 构建自己的运行镜像

Dockerfile **只打包已编译的 Linux 二进制**。先在与目标镜像架构相同的 Ubuntu 22.04 环境完成 Release 编译，再在仓库根目录执行：

```bash
# amd64；arm64 将 x86_64 替换为 arm64
install -Dm755 build/linux/x86_64/release/crossdesk_server dist/crossdesk_server
sudo docker build -f docker/dockerfile -t crossdesk-server:local .
```

在仓库根目录将 `.env.example` 复制为 `.env`，按部署章节填写配置，并将 `CROSSDESK_IMAGE` 设为 `crossdesk-server:local`。然后执行：

```bash
sudo docker compose config -q
sudo docker compose pull coturn
sudo docker compose up -d --no-build
```

直接运行二进制时，需要先准备 [main.cpp](../src/main.cpp) 规定的 `/var/lib/crossdesk/certs`、数据库和日志路径；`CROSSDESK_DATA_DIR` / `CROSSDESK_LOG_DIR` 是 Compose 的宿主机挂载设置，不是二进制的路径覆盖参数。二进制不会自动生成证书。

二进制另外接受两个路径覆盖变量，便于并排部署与测试：`CROSSDESK_CERTS_DIR`（证书目录）与 `CROSSDESK_DB_PATH`（SQLite 文件，其 `-wal`/`-shm` 伴生文件与账号密码密钥会自动跟随）。留空或未设置时沿用上面的默认值，Compose 部署不需要设置它们。

### CI 构建的镜像

`cli` 分支每次成功构建后会把 `linux/amd64` 镜像推送到 GHCR：

- `ghcr.io/bigjokeryo/crossdesk-server:latest` —— 部署默认
- `ghcr.io/bigjokeryo/crossdesk-server:test` —— 跟随 `cli` 最新提交
- `ghcr.io/bigjokeryo/crossdesk-server:sha-<7 位提交>` —— 固定构建，回滚用
- 推送 `v*` 标签时另有 `ghcr.io/bigjokeryo/crossdesk-server:<tag>`

包是公开的，`docker compose pull` 匿名即可拉取。测试环境在 `.env` 里设置 `CROSSDESK_IMAGE=ghcr.io/bigjokeryo/crossdesk-server:latest`，再执行部署章节的拉取与启动命令；正式部署请固定 `sha-*` 或版本 tag。流程见 [镜像工作流](../.github/workflows/docker-ghcr.yml)。
