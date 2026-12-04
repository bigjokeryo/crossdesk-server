# CrossDesk Server

为 [CrossDesk](https://github.com/kunkundi/crossdesk) 提供设备注册、在线状态、远程会话信令与临时 TURN 凭据，内置 Web 管理后台。信令使用 WSS，设备资料、在线状态与活动会话使用 SQLite 持久化。

[English](README_EN.md) · [下载发布配置](https://github.com/kunkundi/crossdesk-server/releases) · [Docker 镜像](https://hub.docker.com/r/crossdesk/crossdesk-server/tags) · [客户端](https://github.com/kunkundi/crossdesk) · [Web 客户端](https://github.com/kunkundi/crossdesk-web-client)

[![Build](https://github.com/kunkundi/crossdesk-server/actions/workflows/build.yml/badge.svg)](https://github.com/kunkundi/crossdesk-server/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/kunkundi/crossdesk-server)](https://github.com/kunkundi/crossdesk-server/releases)
[![Docker Pulls](https://img.shields.io/docker/pulls/crossdesk/crossdesk-server)](https://hub.docker.com/r/crossdesk/crossdesk-server)
[![License: LGPL v3](https://img.shields.io/badge/license-LGPL--3.0-blue)](LICENSE)

[部署服务](#运行服务) · [连接客户端](#clients) · [账号与拼图](#account) · [管理后台](#admin) · [状态接口](#stats) · [维护与排查](#operations) · [源码构建](#build)

## 组件与能力

| 组件 | 职责 |
| --- | --- |
| CrossDesk Server | WSS 信令、设备身份与密码验证、在线状态、会话协调、临时 TURN 凭据 |
| Coturn | 在客户端无法直连时中继媒体与数据；由独立容器运行 |
| go-captcha-service | 生成缺口拼图并校验滑动偏移；由独立容器运行，只监听回环 |
| SQLite | 保存设备记录、账号、通讯录、登录审计、在线状态及活动会话信息 |
| Web 管理后台 | 在线与日活指标、客户端与会话管理，账号与设备管理，设备数据查询 / 导出 / 清理 |

客户端优先尝试 P2P 直连，必要时通过 TURN 中继。当前 [Compose](compose.yaml) 和 [CI](.github/workflows/build.yml) 面向 **Linux amd64 / arm64**；发布镜像以 Ubuntu 22.04 为运行环境。

<a id="运行服务"></a>

## 快速部署

准备安装了 Docker Engine 与 Compose 插件的 **Linux amd64 / arm64** 服务器，部署使用 host 网络。从**同一 [Release](https://github.com/kunkundi/crossdesk-server/releases)** 下载 `compose.yaml` 和 `env.example` 到独立部署目录，执行：

```sh
cp env.example .env
openssl rand -hex 32
openssl rand -hex 32
```

启动前编辑 `.env`：保留对应发布版本的固定镜像 tag，`EXTERNAL_IP` 填公网 IP，`INTERNAL_IP` 填 Coturn 能绑定的本机地址。将上面两次生成的不同密钥分别填入 `COTURN_AUTH_SECRET` 和 `COTURN_STATELESS_NONCE_SECRET`。源码仓库的文件名是 [`.env.example`](.env.example)，默认镜像为 `latest`，使用时需自行选择固定 tag。

按配置同时放通防火墙与云安全组：

| 默认端口 | 协议 | 服务 |
| --- | --- | --- |
| `9099` | TCP | WSS 信令、HTTPS 状态接口及后台 |
| `3478` | TCP / UDP | STUN / TURN |
| `50000`–`60000` | UDP | TURN 中继 |

在配置目录执行：

```sh
sudo docker compose config -q
sudo docker compose pull
sudo docker compose up -d --no-build
sudo docker compose ps
```

首次启动生成证书与数据库，随后按下文完成**证书信任与客户端配置**。Compose 健康检查仅检查证书文件，仍需验证 HTTPS 与真实远控连接。Compose 默认端口为 `9099`，独立二进制默认端口为 `9090`。

[完整部署指南](docs/DEPLOYMENT.md) · [自定义 ICE / TURN 节点](docs/DEPLOYMENT.md#ice)

<a id="clients"></a>
<a id="证书与客户端连接"></a>

## 证书与客户端

生产环境建议直接用 Lucky 等 ACME 客户端签发的域名证书：把 `LUCKY_CERT_DIR` 指向它的输出目录，再用 `CROSSDESK_TLS_CERT_PATH` / `CROSSDESK_TLS_KEY_PATH` 指定**容器内**的证书链与私钥绝对路径（`CROSSDESK_TLS_CERT_FILE` / `CROSSDESK_TLS_KEY_FILE` 给 Coturn 用，填这两个文件的名字）。服务端每 60 秒（`CROSSDESK_TLS_RELOAD_INTERVAL_MS`）检查一次文件，续期后**自动热加载，无需重启容器**；新证书过期时间早于当前已加载的证书时拒绝加载并保留旧证书。使用 ACME 证书时客户端无需导入根证书。

不接 ACME 时，自动生成的证书只覆盖 `EXTERNAL_IP`。将本次部署的 `${CROSSDESK_DATA_DIR}/certs/api.crossdesk.cn_root.crt` 导入各客户端信任库；使用域名时需提供匹配的证书链和私钥。修改 `.env` 的 IP 不会重新生成已有证书。

桌面端打开 **设置 → 常规 → 自建服务配置**，填写主机和信令端口，确认返回后勾选启用并**保存**；两端必须使用同一服务器，TURN 地址由服务端下发。Web 的 WSS 地址与浏览器证书信任见 [Web 部署指南](https://github.com/kunkundi/crossdesk-web-client/blob/HEAD/docs/DEPLOYMENT.md#configuration)。

[证书文件、ACME 接入、各系统信任命令与客户端配置](docs/DEPLOYMENT.md#clients)

<a id="account"></a>

### 账号、同账号免密与拼图验证码

在后台 **账号管理**（`/admin/accounts`）建好账号后，服务端启用账号闸门：两台设备登录同一账号即视为已认证，**它们之间远控不再校验连接密码**；不同账号仍需密码。

设备登录首次（或换账号、换设备密钥、票据过期）会返回 `captcha_required`，客户端先请求同端口上的 `/api/captcha/challenge` 拿缺口拼图、把用户横向拖动的偏移 POST 到 `/api/captcha/verify` 换一次性票据，再带 `captcha_ticket` 重发登录；通过后拿到 90 天（`CROSSDESK_DEVICE_TICKET_DAYS`）的设备票据，此后免拼图。拼图失败与密码失败共用同一套限流（来源 20 次 / 目标 5 次 / 900 秒，退避 60 秒起最长 4 小时），锁定状态在后台**风控管理**页可查、可手动解除。

想在内网关掉拼图，把 `.env` 的 `CROSSDESK_CAPTCHA_ADDR` **留空**并重建信令容器即可。**本版不做旧客户端兼容**，服务端与客户端需同版本发布。

[完整说明](docs/DEPLOYMENT.md#account)

### 服务端连接授权码

如需限制可登录本服务器的客户端，在 `.env` 中设置 `CROSSDESK_AUTH_CODE_ENABLED=on` 并生成 `CROSSDESK_AUTH_CODE`（1–256 字符，建议 `openssl rand -hex 32`），重建容器后生效。启用后所有登录请求（含重连）必须在 JSON **顶层**携带匹配的 `server_auth_code` 字段；启用但授权码为空或非法会导致启动失败。未配置或 `CROSSDESK_AUTH_CODE_ENABLED` 为 `1`/`true`/`on` 以外的值时功能关闭，现有客户端无需改动。

<a id="admin"></a>

## 后台管理

在 `.env` 中**同时设置** `ADMIN_USERNAME` 和 `ADMIN_PASSWORD`，执行 `sudo docker compose up -d --no-build` 重新创建容器，然后打开 `https://你的服务器:9099/admin`。

| 页面 | 用途 |
| --- | --- |
| 运行概览 | 电脑 / 移动端 / Web 在线数、控制端日活、活动会话、筛选与断开会话 |
| 数据管理 | 精确查询设备、导出 JSON 摘要、复核管理员密码后清理数据 |
| 风控管理 | 查看密码与拼图失败引发的限制，手动加锁 / 解除 |
| 账号管理 | 创建 / 删除账号、重置或查看账号密码，查看账号下的设备 |
| 关于 | 服务端版本、许可证和项目链接 |

后台登录本身也需要先通过拼图；登录记录可用 `GET /api/admin/login-audit`（按账号、设备、事件过滤）查询，保留 `CROSSDESK_LOG_RETENTION_DAYS` 天。

统计口径、恢复逻辑、登录限制和数据操作范围见 [后台管理指南](docs/ADMIN.md)。断开远控会话不会让设备本身离线。

<a id="stats"></a>

## 检查服务状态

替换示例 IP，并使用本次部署的根证书；自定义数据目录时同步调整路径：

```sh
curl --fail --cacert /var/lib/crossdesk/certs/api.crossdesk.cn_root.crt \
  https://203.0.113.10:9099/stats
```

`/stats` 与 `/api/stats` 无需管理登录，提供汇总数据，不返回设备明细；[字段说明](docs/DEPLOYMENT.md#stats)。还需实际连接客户端，验证媒体与中继链路。

<a id="operations"></a>

## 日常维护

- 持久化数据与日志目录，默认 `/var/lib/crossdesk` 和 `/var/log/crossdesk`。应用日志写入文件，Compose 容器日志已关闭。
- 升级前备份 `.env`、`compose.yaml`、证书与数据库。密码验证成功后会升级旧摘要，旧服务端无法验证升级后的记录，回滚需使用升级前备份。
- 按部署规模核对留存与容量。默认日志保留 185 天、离线设备 180 天后清理、信令连接上限 8,192；这些是配置默认值，不是吞吐保证。

[日志与升级](docs/OPERATIONS.md) · [认证、恢复、容量、留存与备份](docs/OPERATIONS.md#operations)

<a id="build"></a>

## 从源码构建

使用 Git、C++17 编译器与 Xmake；发布基线为 Ubuntu 22.04、amd64 / arm64。[构建指南](docs/DEPLOYMENT.md#build) 包含依赖安装、现有回归测试及镜像打包步骤；Dockerfile 用于打包已编译的二进制。

## 反馈与许可

[提交问题](https://github.com/kunkundi/crossdesk-server/issues)时请附上服务端 tag、两端客户端版本、部署方式及脱敏日志。CrossDesk Server 使用 [LGPL-3.0](LICENSE) 许可。
