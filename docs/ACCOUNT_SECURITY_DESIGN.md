# 账号登录体系设计（服务端定型版）

> 状态：Phase 1 服务端已实现并通过测试。日期：2026-12-04。
> 关联代码：`src/signal_negotiation.cpp`、`src/device_db_manager/`、`src/signal_server.cpp`、`src/captcha_service.cpp`、`src/admin/`、`compose.yaml`。
>
> 修订（2026-12-04 二次）：**不做任何旧版本兼容，也不留应急闸门**（项目刚 fork，无历史包袱）。免拼图机制从「仅 unattended 的票据」改为「所有设备共用的长期设备票据」。
>
> 修订（2026-12-04 三次，落地回写）：按实际实现修正了接口路径（统一 `/api/captcha/*`）、builder 名（`slide-default`）、未绑定账号设备的票据规则、`visited` 通讯录写入点，并补记两处数据层修复。
>
> 修订（2026-12-04 四次，联调回写）：用真实 `go-captcha-service:1.0.5` 容器实测后修正了 sidecar 契约——成功信封是 `code:200`（不是 0）、字段是蛇形命名、图片字段带 `data:` 前缀、`check-data` 的 `value` 是 `"x,y"` 绝对坐标而非偏移量、`gocaptcha.json` 必须用新版 schema。

## 0. 决策摘要

| # | 决策 | 结论 |
|---|------|------|
| 1 | 免密边界 | **同账号即完全可信**。同账号设备首次连接也不需要连接密码，与被控端是否设过密码、是否首次、是否改过密码全部无关。 |
| 2 | 通讯录 | 同账号设备 + 该账号连接过的设备；条目可编辑（备注名、分组）；**排序只在各客户端本地记录**，不上传。 |
| 3 | 验证码 | **全量强制**：设备登录与 Web 后台登录都要拖拼图；旧客户端直接登录失败，不做兼容提示，无开关。 |
| 4 | 锁定 | 沿用现有 `DeviceAuthLimiter`，管理后台可视化 + 手动解锁。 |
| 5 | 免拼图 | 所有设备**首次登录**拼一次图，成功后发长期设备票据（默认 90 天，每次登录续期）；票据失效（过期 / 换账号 / 改密 / 设备密钥变更）才重新拼图。 |
| 6 | Lucky 证书 | 宿主机目录 bind mount 进容器，证书/私钥路径全部走 `CROSSDESK_TLS_CERT_PATH` / `CROSSDESK_TLS_KEY_PATH` 两个环境变量；服务端继续周期轮询重载。 |
| 7 | 附加能力 | 设备管理（移除/撤销密钥）、登录审计+新设备通知、改密需原密码且强制其他设备重新验证、通讯录可编辑。 |

约束：部署域名不是 `api.crossdesk.cn`，所有写死该域名的路径都要参数化。

---

## 1. 同账号完全可信（免密核心）

### 1.1 信任模型

账号是唯一信任根：

- 一台设备首次加入账号时验证一次账号密码（或由已登录同账号设备授权），随后服务端把 `device_id ↔ account_username ↔ login_public_key` 三者绑定落库。
- 此后该设备登录只凭 Ed25519 设备密钥（现有 `crossdesk.device-login.v1` challenge-response），**不再校验账号密码**（仍需一次性设备票据，见 §3.5；票据是「反自动化」门槛，不是身份凭据）。
- 同账号设备之间的远控会话**一律跳过目标连接密码**，无论目标设备有没有设置密码、是否第一次被连接、密码是否刚被修改。

### 1.2 代码影响

`src/signal_negotiation.cpp` 现有 `SameAccountControl(controller_user_id, target_id)` 只在 `password.empty()` 时跳过校验。改为**无条件**跳过（已实现）：

```cpp
// 账号即信任根，password 在这里完全不被读取。
if (SameAccountControl(user_id, transmission_id)) { on_verified(); return true; }
```

两处调用点（`query_user_id_list` 的在线探测、`join_transmission` 的连接授权）都已去掉 `password.empty()` 前置条件。客户端即使还带着上次输入的旧密码也不会被拒，服务端根本不校验它。

`ApplyAccountGate()` 保持结构，但把"同账号重新登录需要密码"的分支去掉：只要 `GetAccountOfDevice(device_id)` 命中，直接 `account_verified=true`，并下发通讯录。

安全边界（必须保留）：
- 设备密钥是唯一免密凭据；撤销设备 = 删除 `account_devices` 行 + 清空 `devices.login_public_key` + 删 `device_reconnect_credentials` + 删 `device_login_tickets`。
- 设备首次绑定密钥时仍必须账号密码或授权（见 §6.1）。
- 同账号免密**不跨账号**：`account_devices` 是唯一判定来源，`C-` 克隆前缀要 strip 后再查。

---

## 2. 通讯录

### 2.1 数据模型

新增表（`device_db_manager.cpp` 的 `InitDB()` 内追加，沿用现有 `ExecuteSchemaStatement` 风格）：

```sql
CREATE TABLE IF NOT EXISTS account_contacts (
  account_username TEXT NOT NULL,
  device_id        TEXT NOT NULL,
  relation         TEXT NOT NULL CHECK(relation IN ('member','visited')),
  first_seen_at    INTEGER NOT NULL,
  last_connected_at INTEGER NOT NULL DEFAULT 0,
  alias            TEXT NOT NULL DEFAULT '',
  group_name       TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (account_username, device_id)
);
CREATE INDEX IF NOT EXISTS idx_account_contacts_last
  ON account_contacts(account_username, last_connected_at DESC);
```

- `relation='member'`：`account_devices` 里的设备（同账号登录）。
- `relation='visited'`：本账号的设备曾连接/被连接过的设备。
- `alias` / `group_name`：可编辑，客户端上传。
- **排序不入库**：客户端本地按自己的规则排。

写入时机（已实现）：

- `BindAccountDevice()` 成功后在同一事务里 upsert `member` 行（`relation='member'`，`first_seen_at` 用当前时间），因此早期已绑定的设备也会补上。
- `StartRemoteControlSession()` 在 `COMMIT` 前调用 `RecordVisitedContacts(host, guest)`：按两端各自的账号分别 upsert 对方的 `visited` 行并刷新 `last_connected_at`；`member` 行永不降级为 `visited`。
- `RemoveDevice()` 通过 `devices` 上的 `AFTER DELETE` trigger 级联清掉 `account_contacts` 与 `device_login_tickets` 行。
- 设备离线保留 180 天（复用 `CROSSDESK_OFFLINE_RETENTION_DAYS`），超期软删 `visited` 行（`CleanupAccountContacts` 只删 `relation='visited'` 且 `last_connected_at>0` 的超期行）。

### 2.2 协议

登录成功回包（`CompleteLogin`）新增 `account_contacts`（客户端同版本，`account_devices` 原字段保留给服务端内部/管理面使用）：

```json
"account_contacts": [
  {"device_id":"123456789","relation":"member","online":true,
   "last_connected_at":1733300000,"alias":"客厅台式机","group":"家里"}
]
```

新增消息类型：

| type | 方向 | 字段 |
|------|------|------|
| `update_contact` | C→S | `device_id`, `alias`(≤32,缺省=不改,空串=清除), `group`(同上), `request_id` |
| `update_contact` | S→C | `status`, `device_id`, `request_id`；失败 `reason="Unknown contact"` |
| `contacts_sync` | C→S | 请求全量刷新，回包 `account_contacts`（同时补写调用者自己的 `member` 行） |
| `list_devices` | C→S | 空；回包 `devices:[{device_id, alias, group, online, last_connected_at, key_bound, self}]` |
| `revoke_device` | C→S | `device_id`, `request_id`；非本账号设备统一回 `reason="Unknown device"`（不泄露存在性） |
| `change_account_password` | C→S | `old_password`, `new_password`(8..64，必须含大写、小写和数字，且必须不同)；成功后回 `status` |

编辑权限：只能改本账号内的条目；`alias/group` 长度限制 32 字符、禁控制字符。

### 2.3 客户端

`DeviceLogin::AccountDevices()` 目前是死数据，改为解析 `account_contacts` 并落本地缓存；DeskHub 墙用它替代"本机最近连接"作为数据源。客户端**不**上传排序。

---

## 3. 全量强制拼图验证码

### 3.1 触发口径

设备登录（WSS `login` 与 `device_key` 路径）与 Web 后台（`POST /api/admin/login`）**每次**都要求验证票据，除非命中 §3.5 的设备长期票据。

临时控制器注册（`C-` 前缀、无稳定设备身份）不参与闸门——没有可绑定的设备行，也就没有可签发的票据。

### 3.2 协议

登录改成两阶段，**旧客户端直接失败**（无兼容、无开关）：

阶段一（客户端发 `login`，无 `captcha_ticket` 或票据无效）：

```json
{"type":"login","user_id":"123456789","device_key":{...},
 "captcha_ticket":""}
```

服务端回：

```json
{"type":"login","status":"fail","reason":"captcha_required",
 "error_code":"CAPTCHA_REQUIRED",
 "captcha_ticket_state":"missing"}   /* missing | expired | account_mismatch | device_key_changed */
```

阶段二：客户端 `GET https://<host>:<port>/api/captcha/challenge` 拿 `{challenge_id, master_image, tile_image, image_width, image_height, tile_width, tile_height, display_x, display_y, ttl_seconds, builder}`（**不含答案，也不含 captchaKey**）。`master_image` 是主图 JPEG 的裸 base64，`tile_image` 是拼图块 PNG 的裸 base64（**都不带 `data:` 前缀**），`display_x`/`display_y` 是拼图块在缩略图条里的摆放位置，只用于初始渲染对齐，**不是答案**。用户拖动后 `POST /api/captcha/verify` 提交 `{challenge_id, value}`，`value` 必须是 **`"x,y"` 绝对坐标对**（用户拖到的落点），成功回 `{ticket, expires_in:300}`。再带 `captcha_ticket` 重发 `login`。

- 票据一次性、5 分钟有效、绑定来源 IP 段（IPv4 /24、IPv6 /48）；`captcha_ticket` 字段 ≤64 字符（实际 43 字符 base64url）。
- `verify` 无论成功失败都会消费掉该 `challenge_id`，同一个挑战不能重试。
- 基础设施故障（sidecar 不可达、响应畸形）回 `503`/`captcha_unavailable`，**不计入用户失败次数**。
- 验证失败计入 `DeviceAuthLimiter`，与密码失败共用窗口。
- **旧客户端不受支持**：它们不认识 `CAPTCHA_REQUIRED`，会显示登录失败。部署时客户端必须同版本升级。
- Web 后台：`POST /api/admin/login` 增加 `captcha_ticket` 必填字段，缺失回 `400 {"error":"captcha_required"}`；前端先调 `/api/captcha/challenge` + `/api/captcha/verify`（同一套路由，走同源）。

### 3.3 拼图实现：go-captcha-service sidecar（不自研）

选型结论：**不手搓图像代码**，用开源成品 [go-captcha-service](https://github.com/wenlng/go-captcha-service)（Go，Apache-2.0，官方 Docker 镜像），基于 [go-captcha](https://github.com/wenlng/go-captcha) 核心库。**固定版本 `v1.0.5`**（`wenlng/go-captcha-service:1.0.5`）。

候选对比（已核）：

| 方案 | 形态 | 结论 |
|---|---|---|
| `go-captcha-service` | Go 独立服务，HTTP + gRPC，官方镜像 | **采用**。滑块/拖拽/点选/旋转全有，内置内存/Redis 缓存与 TTL |
| `go-captcha` | Go 库 | 需自写 HTTP 层，不如直接用 service |
| `captcha-pro` | TS 前端库 + 示例后端 | 前端 widget 好，但 Slint 桌面端用不上 |
| `tianai-captcha` / `aj-captcha` | Java | 桌面端用不上，且要多背一个 JVM |

架构：

```
客户端(Slint/Web) --HTTPS--> crossdesk-server(唯一公网入口)
                                   |  反代 /api/captcha/*
                                   v
                        go-captcha-service:8080 (仅内部网络)
```

- compose 新增服务 `captcha`：`image: ${CROSSDESK_CAPTCHA_IMAGE:-wenlng/go-captcha-service:1.0.5}`（国内可直接把变量换成 `docker.1ms.run/wenlng/go-captcha-service:1.0.5`），`network_mode: host` 但**不映射宿主端口给公网**（只监听回环，靠 server 反代），按**文件**挂载 `docker/captcha/config.json`、`docker/captcha/gocaptcha.json`；`slide-default` 用镜像内置资源，不必挂 `resources`。
  - **镜像基于 scratch，没有 shell，绝不能把目录挂到 `/app`**（会遮蔽 `/app/go-captcha-service` 二进制，容器直接起不来）。只能像上面那样按文件挂载。
  - **`gocaptcha.json` 必须是 1.0.5 的新 schema**：顶层要有 `config_version: 1`、`resources: {...}`，且各 builder 放在 `builder.{click_config_maps, click_shape_config_maps, slide_config_maps, drag_config_maps, rotate_config_maps}` 下面，每个 builder 内再分 `master`/`thumb` 两级。旧版扁平 schema（直接把 `slide_config_maps` 放顶层、thumb 参数平铺）会导致**所有 builder 一律 404 `captcha type not found`**。
  - 只写 `builder.slide_config_maps."slide-default"` 时 slide 可用、其它 builder 仍 404；完全不挂 `gocaptcha.json` 时用镜像内置默认，6 个 builder 全部可用。
  - 镜像内置 `/app/config.json` 还支持 `http_host`、`grpc_host`、`enable_dynamic_config`、`enable_service_discovery`、`auth_apis` 等键，仓库里的精简版可跑但缺这些。
  - 官方默认 `slide-default`：master 300×220，thumb `range_graph_size {60,70}`、`range_graph_angles [{20,35}]`、`generate_graph_number:1`、`enable_graph_vertical_random:false`、`range_dead_zone_directions ["left","right"]`。
- 服务端配置项（全部走环境变量，**空地址表示禁用**，便于本地无 sidecar 时联调）：
  - `CROSSDESK_CAPTCHA_ADDR`（默认 `127.0.0.1:8080`；空 = 关闭拼图闸门）
  - `CROSSDESK_CAPTCHA_BUILDER`（默认 `slide-default`）
  - `CROSSDESK_CAPTCHA_API_KEY`（可选，作为 `X-API-Key` 发给 sidecar 的 manage/public 接口）
  - `CROSSDESK_CAPTCHA_TIMEOUT_MS`（100..30000，默认 3000）
  - `CROSSDESK_CAPTCHA_CHALLENGE_TTL_SECONDS` / `CROSSDESK_CAPTCHA_TICKET_TTL_SECONDS`（30..3600，默认 300）
  - `CROSSDESK_CAPTCHA_DISABLED`（仅 `1/true/on` 才真关；其它任何值保持启用，防误关）
- C++ 侧新增两条 HTTP 路由（复用现有 TLS 端口与 `OnHttp` 白名单）：
  - `GET /api/captcha/challenge`（也接受 POST）→ 内部 `GET /api/v1/public/get-data?id=slide-default`，**白名单裁剪**后回给客户端：只透出 `master_image`/`tile_image`/`image_width`/`image_height`/`tile_width`/`tile_height`/`display_x`/`display_y`，任何包含答案的字段（`tileX`/`tileY` 等）一律丢弃；`captchaKey` 留在服务端，与自生成的 43 字符 `challenge_id` 建立内存映射。sidecar 的响应是**蛇形命名 + `code:200` 信封**（不是 0），两个图片字段带 `data:image/...;base64,` 前缀，服务端解析时剥掉。
  - `POST /api/captcha/verify` → 内部 `POST /api/v1/public/check-data`，body `{id:"slide-default", captchaKey:<查表>, value:"<x>,<y>"}`（请求体是驼峰）；`data == "ok"` 才算通过，通过后签发我们自己的 `captcha_ticket`（一次性、5 分钟、绑 IP 段）。
  - **`value` 的语义已实测确定**：`get-data` 的 `display_x/display_y` 不是答案，`check-data` 要的是拼图块在主图里的**真实落点坐标**（上游 `slide.Validate(sx, sy, dx, dy, 4)` 容差 4px）。答案无法从 `get-data` 推导，必须由客户端上报用户拖到的绝对坐标。
  - **`check-data` 调用即消费**：答错后 challenge 状态变 `failure`，再提交正确答案也返回 failure，所以同一 `challenge_id` 只有一次机会。
  - 两条路由支持 `OPTIONS` 预检（`204` + CORS 头），失败回 `Cache-Control: no-store`。

客户端：

- Web 后台：引入 [go-captcha-jslib](https://github.com/wenlng/go-captcha-jslib)（原生 JS，零框架依赖），放进 `admin/web/`，`/api/admin/login` 先要 `captcha_ticket`。
- Slint 桌面端：写一个拖动控件（背景图 + 拼图块 + 水平拖动 + 上报落点坐标 `"x,y"`），约 200 行，无图像处理逻辑。

为什么不是纯 C++ 自研：服务端目前只有 openssl/sqlite/spdlog/websocketpp/json 五个依赖、单二进制部署；sidecar 把「图像生成 + 答案校验 + 缓存 + 过期」整体外包，C++ 侧只做反代与票据消费，干净度得以保留。代价是多一个容器与一条内部依赖。

> 实现备注（2026-12-04）：`src/captcha_service.cpp` 是一个约 1000 行的自包含实现——极简 HTTP/1.1 客户端（POSIX socket + `poll`，只处理 `Content-Length` 与 `chunked` 结束），配一个只为读这几个字段而写的微型 JSON 读取器（`FindJsonField` 递归搜索），**没有引入任何新依赖**。`/api/v1/manage/*` 既不转发也不在路由白名单里。backend 可注入（`MakeHttpCaptchaBackend` / `MakeFakeCaptchaBackend`），单测因此完全不需要 sidecar。

### 3.4 限流

沿用 `DeviceAuthLimiter`：
- 来源维度 20 次 / 目标 5 次 / 900s 窗口，指数退避 60s→4h，30min 恢复。
- 拼图失败与密码失败计数合并。

### 3.5 设备长期票据（免拼图）

所有设备一视同仁（不区分 unattended / GUI）：

1. 设备首次登录（无票据）必须过拼图，通过后服务端签发 `device_login_ticket`（32 字节随机，仅返回给客户端一次，库内存 SHA-256）。
2. 登录成功回包携带：

```json
{"type":"login","status":"success", ...,
 "device_login_ticket":"<base64url 43 字符>","device_login_ticket_expires_at":<ts>}
```

3. 之后每次登录带 `captcha_ticket` 字段传这个设备票据即可跳过拼图；**每次登录成功自动续期到 90 天后**。
4. 存储：`device_login_tickets(device_id TEXT PRIMARY KEY, account_username, token_hash, login_public_key, expires_at, created_at, last_used_at)`；一个设备只保留最新一张（upsert，旧票据作废）。
5. 有效期 `CROSSDESK_DEVICE_TICKET_DAYS`，默认 90（取值 1..3650，非法回默认）。
6. **未绑定账号的设备同样能拿到票据**：免拼图的凭据是「这台设备 + 它的登录公钥」，与账号无关；之后一旦绑定了账号，票据行里的 `account_username` 与新账号不一致，正是下表中「换账号」那一行，会要求重新拼图。

必须重新拼图（票据失效）的四种情况：

| 触发 | 处理 |
|---|---|
| 票据过期（90 天不登录） | 登录回 `captcha_required`，状态 `expired` |
| 换账号登录 | 票据行 `account_username` 不匹配 → 删除行并要求拼图，状态 `account_mismatch` |
| 改密码后（其他设备） | §6.3 删除该账号所有其他设备的票据与免密绑定 |
| 设备密钥变更（重装系统/删 identity.json/重新绑定） | `login_public_key` 不匹配 → 删除该设备票据并要求拼图，状态 `device_key_changed` |

撤销设备（§6.1）同时删除票据。

### 3.6 票据校验顺序（设备登录，已实现）

1. `captcha_ticket` 为空 → `CAPTCHA_REQUIRED`（state=missing）。
2. 令牌形状不是 43 字符 url-safe base64 → 直接按无票据处理。
3. 按 `device_id` 查票据行并做常数时间比对；不存在或**令牌不匹配** → 不删行，回 `CAPTCHA_REQUIRED`（state=expired，避免用错误令牌探测票据是否存在）。
4. `account_username` 与该 `device_id` 当前账号不一致 → 删除票据，`CAPTCHA_REQUIRED`（state=account_mismatch）。
5. `login_public_key` 与设备当前绑定的公钥不一致 → 删除票据，`CAPTCHA_REQUIRED`（state=device_key_changed）。
6. `expires_at` 已过 → 删除，`CAPTCHA_REQUIRED`（state=expired）。
7. 全部通过 → 跳过拼图，登录成功后 `expires_at=now+90d`、刷新 `last_used_at`（**不重发 token**）。
8. 未通过设备票据时，再尝试把它当作一次性拼图票据消费（`ConsumeTicket`，绑定来源 IP 段）；成功则 `used_device_ticket=false`，登录成功后签发**全新的**设备票据。

两种失败都走同一条失败记账：用 `DeviceAuthLimiter` 的 `DeviceLogin` 操作位记一次失败（与密码失败共用窗口），并写 `login_audit` 的 `captcha_fail`；成功写 `captcha_ok`。

---

## 4. 锁定可视化与解锁

**不需要新接口**：管理后台的「风控」（`/admin/risk`）面板已经满足全部需求，本次只把它和拼图失败接上。

- `GET /api/admin/risk` 返回的每一行就是「锁定记录」：`scope`（controller/ip/pair）、`target`、`failures`/`threshold`、`retry_after`（剩余锁定秒数，>0 即锁定中）、`reset_after`、`manual`、`reason`、`operations`、`expires_at`。页面每 5 秒刷新并显示倒计时。
- `POST /api/admin/risk` 的 `{action:"restrict"}` / `{action:"clear"}` 就是加锁与解锁：需要管理员会话 + `X-CrossDesk-CSRF`；`clear` 同时清 `auth_source_rules` 行与该来源下所有 destination 记录（`ClearMatching`，保留在途预留的 generation 检查）；每次操作写 `LOG_INFO` 审计。
- **拼图失败已计入同一套预算**：`ApplyDeviceCaptchaGate()` 失败时用 `DeviceAuthLimiter::Verify(principal, pair, []{return false;}, Operation::DeviceLogin)` 记一次失败，所以后台「失败次数」把密码错误与拼图错误合并计数，`operations` 列会显示 `device_login`。来源键是已认证设备 ID（未认证时退回来源 IP），与密码失败完全同构——这意味着**拼图猜解不比密码猜解更便宜**，且锁定后两台设备都从同一个 `retry_after` 冷却里恢复。
- 复核密码失败（`/api/admin/device-data/*` 的 `Reauthenticate`）用的是 `AdminAuth` 自己的 `reauth_failures_`（5 次/1 分钟），不进这张表。

---

## 5. Lucky 证书对接

### 5.1 现状问题

- `signal_server.cpp:301-302` 写死 `certs_dir_/api.crossdesk.cn_bundle.crt|.key`。
- `compose.yaml` 的 healthcheck 与 coturn 的 `--cert/--pkey` 也写死同两个文件名。
- `docker/start.sh` 首次生成证书时同样写死。

### 5.2 方案

宿主机目录 bind mount + **两个**路径环境变量（绝对路径，可带任意目录与文件名）：

```yaml
# compose.yaml
environment:
  CROSSDESK_TLS_CERT_PATH: "${CROSSDESK_TLS_CERT_PATH:-/var/lib/crossdesk/certs/api.crossdesk.cn_bundle.crt}"
  CROSSDESK_TLS_KEY_PATH:  "${CROSSDESK_TLS_KEY_PATH:-/var/lib/crossdesk/certs/api.crossdesk.cn.key}"
volumes:
  - "${CROSSDESK_DATA_DIR:-/var/lib/crossdesk}:/var/lib/crossdesk"
  - "${LUCKY_CERT_DIR:-/var/lib/crossdesk/certs}:/var/lib/crossdesk/certs:ro"
healthcheck:
  test: ["CMD-SHELL", "test -s \"$${CROSSDESK_TLS_CERT_PATH}\" && test -s \"$${CROSSDESK_TLS_KEY_PATH}\""]
```

coturn 同样引用同一组变量：

```yaml
command:
  - "--cert=${CROSSDESK_TLS_CERT_PATH:-/certs/api.crossdesk.cn_bundle.crt}"
  - "--pkey=${CROSSDESK_TLS_KEY_PATH:-/certs/api.crossdesk.cn.key}"
```

代码改动：

- `SignalServer` 构造增加 `cert_path`/`key_path`（从 env 读，缺省回退到 `certs_dir/api.crossdesk.cn_*`），`ReloadTlsContext()` 用成员而非拼字符串。
- **Lucky 原子写兼容**：现有 `last_write_time + file_size` 代次检测已经能感知替换；额外加：
  - 若读到的证书 `notAfter` 比当前已加载的更旧，拒绝重载并 WARN（防 Lucky 写入不完整文件）。
  - 重载失败保留旧 context（已有行为），不中断连接。
  - 轮询间隔可配 `CROSSDESK_TLS_RELOAD_INTERVAL_MS`，默认 60s。
- 保留 `docker/generate_certs.sh` 作为无 Lucky 时的兜底；`start.sh` 仅在目标路径不存在时才生成。

### 5.3 部署要点

- 宿主机 Lucky 证书目录 → `${LUCKY_CERT_DIR}`，容器内只读。
- `.env` 填 `CROSSDESK_TLS_CERT_PATH` / `CROSSDESK_TLS_KEY_PATH` 指向真实文件名。
- 文档补一节"使用 Lucky ACME 证书"，含 custom domain 与 SAN 说明。
- 因为域名不是你自己的 `api.crossdesk.cn`，`DEPLOYMENT.md`/`README.md` 里所有硬编码路径改为变量引用。

---

## 6. 附加能力

### 6.1 设备管理

- 客户端可查看同账号设备列表（复用通讯录），支持"移除设备"。
- 新消息：
  - `list_devices` → `{devices:[{device_id, alias, online, last_login_at, platform, version, key_bound}]}`
  - `revoke_device` → `{device_id, request_id}`，服务端删除 `account_devices` 行、清空 `login_public_key`、删 `device_reconnect_credentials`、删 `device_login_tickets`，并断开该设备当前连接（通过 presence/connection 表定位）。
- 权限：只能撤销本账号设备；允许撤销自己当前会话（明确二次确认）。
- 管理后台同步展示，`AdminDeviceData` 已有清理能力可复用。

### 6.2 登录审计与新设备通知

新表：

```sql
CREATE TABLE IF NOT EXISTS login_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_username TEXT NOT NULL DEFAULT '',
  device_id TEXT NOT NULL,
  event TEXT NOT NULL,           -- login_ok / login_fail / locked / captcha_fail / captcha_ok / device_bound / device_revoked
  source_address TEXT NOT NULL DEFAULT '',
  client_platform TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_audit_account_time
  ON login_audit(account_username, created_at DESC);
```

- 保留 185 天（复用 `CROSSDESK_LOG_RETENTION_DAYS`），维护线程清理。
- 首次在某账号下出现的新设备（`relation='member'` 且 `first_seen_at` 在 24h 内）→ 给该账号其他已登录设备推 `account_new_device` 通知（复用 `NotificationService`）。
- 管理后台新增"登录审计"页，可按账号/设备/结果/时间筛选。

### 6.3 改密增强

- 新增 `change_account_password`：需 `old_password` + `new_password`，防未授权改密。
- 改密成功后：**其他设备全部作废**——删除其 `device_login_tickets`、`account_devices` 行、`devices.login_public_key`、`device_reconnect_credentials`，并断开在线连接。这些设备下次登录必须重新输入账号密码并重新过拼图。发起改密的当前设备保持免密。
- 管理后台 `ResetAccountPassword` 保持现状（管理员直接重置），但同样执行上面的「其他设备全部作废」。

### 6.4 通讯录条目编辑

见 §2.2 `update_contact`。客户端本地存排序。

---

## 7. 数据库迁移与兼容

- 全部新表用 `CREATE TABLE IF NOT EXISTS`，新增列用现有 `EnsureTextColumn`/`EnsureIntegerColumn`。
- 新表/新 trigger 建在 accounts 块之后、`password_secret` 列迁移之前；索引统一加在 `InitDB()` 末尾的 indexes 循环里。
- `devices` 上的 `AFTER DELETE` trigger 级联清 `account_contacts` 与 `device_login_tickets`。
- 旧库升级：无 `account_contacts` 时不需要一次性回填脚本——`BindAccountDevice()` 会在下次绑定时补 `member` 行，`contacts_sync` 也会补调用者自己的 `member` 行；`visited` 从下一次连接开始自然积累。
- 管理后台只读实例（`ReadOnly` 模式）不执行 `InitDB()`，因此**不会**尝试建表；读新表时表可能不存在，`ListAccountContacts`/`ListLoginAudit` 等读接口对缺表返回空结果而不抛异常。
- 不做旧版本协议兼容（见 §0 决策 3）。

### 7.1 本次顺带修复的数据层缺陷

- `UnbindAccountDevice()` 与 `RemoveDevice()` 里的 `DELETE FROM account_devices WHERE device_id = ?` 原先走 `sqlite3_exec`，**占位符根本不会被绑定**，实际删除的是字面量 `?`——账号绑定在撤销设备后仍然残留。两处都改成了 prepared statement。
- `BindAccountDevice()` 在同一条事务里补写 `member` 通讯录行，使「绑定即入通讯录」成为不变量。
- 设备票据的 `login_public_key` 绑定在设备本身没有公钥时按空串比较；重装后清空公钥与从未绑定公钥在数据上不可区分，这是有意的：没有密钥就没有「密钥变更」。

---

## 8. 开发计划

### Phase 1 — 服务端定型（已实现）

1. ✅ `DeviceDBManager`：`account_contacts`、`login_audit`、`device_login_tickets` 三张表 + `devices` 删除 trigger + 六个索引；CRUD 在 `src/device_db_manager/account_contacts.cpp`（`UpsertAccountContact`、`ListAccountContacts`、`UpdateAccountContact`、`CleanupAccountContacts`、`RecordLoginAudit`、`ListLoginAudit`、`CountLoginAudit`、`CleanupLoginAudit`、`IssueDeviceLoginTicket`、`GetDeviceLoginTicket`、`VerifyDeviceLoginTicket`、`TouchDeviceLoginTicket`、`DeleteDeviceLoginTicket`、`DeleteDeviceLoginTicketsForAccount`、`CleanupExpiredDeviceLoginTickets`）。
2. ✅ `SignalNegotiation`：
   - `SameAccountControl` 无条件免密（§1），`query_user_id_list` 与 `join_transmission` 两处都已去掉 `password.empty()` 前置条件。
   - `ApplyAccountGate` 下发 `account_contacts`，并在成功时补写 `member` 行。
   - `update_contact` / `contacts_sync` / `list_devices` / `revoke_device` / `change_account_password` 五个消息处理。
   - 登录接入验证码两阶段 + 设备票据校验/续期（§3.6）；`DEVICE_KEY_REQUIRED` 的 `device_key` 路径同样过闸门（`src/device_login.cpp`）。
3. ✅ `CaptchaService`（`src/captcha_service.{h,cpp}`）：sidecar 的客户端 + 票据签发器；极简 HTTP/1.1 客户端与微型 JSON 读取器，无新依赖；内存存待校验挑战与已签发票据（上限 16384，TTL 5 分钟）；backend 可注入以便单测。
4. ✅ `SignalServer`：`/api/captcha/challenge`、`/api/captcha/verify` 两条 HTTP 路由（反代 sidecar）；TLS 路径参数化（`CROSSDESK_TLS_CERT_PATH`/`CROSSDESK_TLS_KEY_PATH`/`CROSSDESK_TLS_RELOAD_INTERVAL_MS`），`notAfter` 倒退保护，重载失败保留旧 context。
5. ✅ `compose.yaml`：新增 `captcha` 服务（`${CROSSDESK_CAPTCHA_IMAGE:-wenlng/go-captcha-service:1.0.5}`）+ `docker/captcha/config.json`、`docker/captcha/gocaptcha.json`（1.0.5 的 v1 schema，实测 5 个 builder 全部可用）；server 与 `docker/start.sh` 全量证书参数化；coturn 复用同一组证书文件变量。
   - **sidecar 没有可用的 healthcheck**：1.0.5 的 `-health-check` 是取值为字符串的 flag（传 `--health-check` 直接 exit 2），而 `-health-check=true` 的自检本身是坏的（`[App] Filed to health check` + `HTTP health check failed: <nil>`，exit 1）；镜像基于 scratch，既没有 `/bin/sh` 也没有 curl，镜像自带的 `CMD-SHELL` HEALTHCHECK 必然失败。因此 `captcha` 服务显式 `healthcheck: disable: true`，`crossdesk-server` 对它的 `depends_on` 从 `service_healthy` 降级为 `service_started`，就绪性由 server 侧每次请求失败关闭来兜底。
6. ✅ `AdminController`：`/api/admin/login` 接入验证码（缺票回 400 `captcha_required`）；新增 `/api/admin/login-audit` 查询接口。
   - 锁定视觉化与解锁复用现成的 `/admin/risk` 面板与 `/api/admin/risk` 接口（§4），**未新增 `/api/admin/risk/locks`**。
7. ✅ 单元测试：新增 `tests/account_contacts_test.cpp`（存储层）、`tests/captcha_service_test.cpp`（票据与地址桶）、`tests/account_security_test.cpp`（端到端：闸门、票据、通讯录、设备管理、改密）；全量 11 个测试 target 通过。

### Phase 2 — 部署

8. `compose.yaml`/`.env.example`/`docker/start.sh` 全量参数化证书路径（两个变量）。
9. `docs/DEPLOYMENT.md`、`README.md` 重写证书章节，加 Lucky ACME 一节。
10. 迁移与回滚脚本、验证清单（见 §9）。

### Phase 3 — 客户端（与服务端同版本发布）

11. Slint 拼图控件 + 登录状态机（`device_login.cpp` 支持两阶段 + 设备票据持久化）。
12. 通讯录 UI（DeskHub 墙改用 `account_contacts`）、条目编辑、设备管理页。

> 注：用户口径是「服务端这版定型，客户端需要改的一并做，只是先尽快把服务端部署上去」，因此 Phase 1/2 先上线，Phase 3 必须紧随其后同版本发布。**没有旧客户端兼容，也没有 `CROSSDESK_CAPTCHA_DEVICE_ENFORCE` 之类的应急闸门**；回滚手段只有「回退服务端镜像 + 客户端同版本回退」。

---

## 9. 部署验证清单

- [ ] `docker compose config` 无未解析变量
- [ ] `curl "http://127.0.0.1:8080/api/v1/public/get-data?id=slide-default"` 返回 `code:200`（sidecar 没有可用 healthcheck，必须手工确认）
- [ ] 容器启动后日志出现 `TLS context loaded and published`
- [ ] `openssl s_client -connect <host>:<port> -servername <domain>` 证书链与 Lucky 一致
- [ ] 替换 Lucky 证书文件后 60s 内服务端日志出现新的 TLS 重载记录，已有连接不断
- [ ] coturn 启动成功且使用新证书（`turn.log` 无 cert 错误）
- [ ] `/stats` 可访问；`/api/admin/login` 缺 `captcha_ticket` 时要求拼图
- [ ] 浏览器打开后台登录页能看到拼图（主图 + 可拖动的拼图块），拖动后自动提交校验并登录成功
- [ ] 后台登录在不带 `captcha_ticket` 时返回 400 `captcha_required`，带有效票据返回 200 且下发 `cd_admin_session`
- [ ] 同一张票只能用一次：第二次提交同一 `captcha_ticket` 返回 400 `captcha_required`
- [ ] 首次设备登录返回 `CAPTCHA_REQUIRED`，过拼图后登录成功且回包含 `device_login_ticket`
- [ ] 带设备票据再登录 **不再**弹拼图；删掉本地 `identity.json` 后必须重拼图
- [ ] 同账号两台设备互连不需要密码（含目标设过密码/改过密码/首次连接三种情况）
- [ ] 登录成功回包含 `account_contacts`
- [ ] 拼图失败 5 次后被锁定，后台可见并手动解锁
- [ ] 撤销设备后该设备立即掉线且无法再免密登录
- [ ] 改密后其他设备全部要求重输密码 + 重拼图
- [ ] `login_audit` 有记录、按账号可查

---

## 10. 风险项

| ID | 风险 | 处理 |
|----|------|------|
| R1 | ~~纯 C++ 无图像库，自研拼图背景图生成成本高~~ | 已决策：用 go-captcha-service sidecar（§3.3），不引图像库 |
| R2 | 全量强制拼图 + 旧客户端硬失败 | 无闸门可退；服务端与客户端同版本发布，上线前两端联调；回滚 = 回退镜像与客户端版本 |
| R3 | 设备长期票据泄露 | 库内只存 SHA-256、绑 device_id + login_public_key + 账号、90 天到期、每次登录续期、改密/撤销设备即删、可整体作废 |
| R4 | 同账号完全可信 = 单点失陷即全账号失陷 | 依赖 §6.1 撤销能力 + §6.2 审计与通知 + 改密强制重新验证；文档明确告知用户 |
| R5 | ReadOnly DB 实例读缺失表 | 只读实例不建表，读取缺失表返回空结果 |
| R6 | Lucky 写文件非原子导致读到半截证书 | 保持"重载失败保留旧 context"；加 `notAfter` 倒退检测；建议 Lucky 侧写临时文件后 rename |
| R7 | 服务端与 coturn 共用证书路径，改配置易漏 | 两个 env 变量统一引用，compose 里 coturn 直接复用 |
| R8 | 国内环境拉不到 `docker.io` 镜像 | `CROSSDESK_CAPTCHA_IMAGE` 可覆盖为 `docker.1ms.run/...` 镜像前缀；sidecar 不得外网可达 |
| R9 | 服务端与 sidecar 版本耦合（答案格式可能变） | 镜像固定 `1.0.5`；已按实测契约对齐（`code:200` 信封、蛇形字段名、`value` 为 `"x,y"` 绝对坐标）；`check-data` 只认 `data == "ok"`，其它一律按未通过；sidecar 不可达时失败关闭（登录被拒）而不是放行 |
| R10 | sidecar 无健康探测（self-check 损坏、scratch 无 shell） | 只能保证启动顺序（`service_started`），不保证就绪；sidecar 起得慢或崩溃时表现为登录被拒。部署验证清单要求先手工 `curl /api/v1/public/get-data?id=slide-default` 确认 200 再放流量 |
| R11 | 拼图答案是拼图块在主图里的**真实落点**（`Block.X,Block.Y`），不是接口返回的 `display_x/display_y`（后者只是拼图块在展示区的位置） | 客户端必须提交拼图块被拖到的绝对坐标；平台侧联调时不要拿 `display_x/display_y` 当答案（两者不同，会导致恒 `challenge_mismatch`）。容差 `padding=4`，且一次 `check-data` 即消费 challenge，答错必须重新取题 |

---

## 11. 待确认

1. 通讯录里的「refused/被拒绝」类记录是否要保留（现在设计只有 member/visited 两类）？

## 12. 账号密码强度策略（已定稿）

账号密码只有**一条**规则，由 `src/common/password_policy.h` 的 `PasswordPolicy::ValidAccountPassword` 实现，后台建号、后台重置密码、`change_account_password` 三处共用：

- 长度 **8..64 字节**（闭区间）。
- 必须同时包含**大写字母、小写字母、数字**各至少一个；不要求特殊字符。
- 只按 ASCII 判定，非 ASCII 字节既不满足任何字符类也算进长度。
- 违规时的对外文案统一为 `Password must be 8-64 characters with upper, lower and digit`（`PasswordPolicy::RuleText()`）。

历史差异（本次已消除）：后台建号/重置原本是 8..128 且只要求「字母+数字」，`change_account_password` 只查 8..64，两边不一致，导致一边能设、另一边拒绝。设备永久密码的 `ValidPermanentPassword`（8..64 + 大小写 + 数字）规则本来就更严，**不随本次改动变化**。

## 13. 拼图人工/联调验证方法（附）

后台登录页已内置拼图控件；需要在**不依赖浏览器**的情况下验证拼图链路时，按下面步骤用真实 sidecar 走一遍（已实测通过）：

1. 起服务端并指向真实 sidecar（`CROSSDESK_CAPTCHA_ADDR=127.0.0.1:8080`、`CROSSDESK_CAPTCHA_BUILDER=slide-default`、`ADMIN_USERNAME`/`ADMIN_PASSWORD` 打开后台）。
2. `GET /api/captcha/challenge` 拿一道题，把 `master_image` / `tile_image` 用 base64 解出落到文件（**裸 base64，没有 `data:` 前缀**）。
3. 在 `master.jpg` 上找缺口：缺口是拼图块被均匀压暗后贴上去的，把「局部中值亮度 − 像素亮度」阈值化，取**尺寸与拼图块不透明外接框相同**的那块暗斑，其左边界减拼图块不透明外接框左边界即为 `Block.X`（`Block.Y` 同理）。注意：不能直接用 `display_x/display_y`，也不能只做 NCC 模板匹配（缺口是原图内容的压暗副本，与拼图块纹理天然歧义）。
4. `POST /api/captcha/verify`，body `{"challenge_id":"<id>","value":"<Block.X>,<Block.Y>"}`，成功回 `{"ticket":"<43 字符>","expires_in":300}`。
5. `POST /api/admin/login`，body 带上 `captcha_ticket`，成功回 `{"ok":true}` 且下发 `Set-Cookie: cd_admin_session=...`；**同一张票再提交一次必须回 400 `captcha_required`**（单次使用）。

后台登录**不写 `login_audit`**（该表只记设备侧事件，由 `signal_negotiation.cpp` 的 `AuditLogin` 写入），所以验证后台登录只能看 HTTP 响应与 `cd_admin_session` cookie，不要去找审计记录。

