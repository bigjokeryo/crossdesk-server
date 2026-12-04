# 账号登录体系设计（服务端定型版）

> 状态：设计已定稿，待开发。日期：2026-12-04。
> 关联代码：`src/signal_negotiation.cpp`、`src/device_db_manager/device_db_manager.cpp`、`src/signal_server.cpp`、`src/admin/`、`compose.yaml`。
>
> 修订（2026-12-04 二次）：**不做任何旧版本兼容，也不留应急闸门**（项目刚 fork，无历史包袱）。免拼图机制从「仅 unattended 的票据」改为「所有设备共用的长期设备票据」。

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

`src/signal_negotiation.cpp` 现有 `SameAccountControl(controller_user_id, target_id)` 只在 `password.empty()` 时跳过校验。改为：

```cpp
// 伪代码
bool skip_target_password =
    accounts_enabled && SameAccountControl(controller, target);
if (!skip_target_password && password.empty()) { 要求密码 }
```

即同账号时**无条件**跳过，不再看 `password` 是否为空。同时 `query_user_id_list` 的在线探测也走同一判定。

`ApplyAccountGate()` 保持结构，但把"同账号重新登录需要密码"的分支去掉：只要 `GetAccountOfDevice(device_id)` 命中且设备密钥校验通过，直接 `account_verified=true`，并下发通讯录。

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

写入时机：
- `BindAccountDevice()` 成功后 upsert `member` 行。
- `StartRemoteControlSession()` / `join_transmission` 成功后 upsert 双方的 `visited` 行并刷新 `last_connected_at`。
- 设备离线保留 180 天（复用 `CROSSDESK_OFFLINE_RETENTION_DAYS`），超期软删 `visited` 行。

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
| `update_contact` | C→S | `device_id`, `alias`(≤32), `group`(≤32), `request_id` |
| `update_contact` | S→C | `status`, `device_id`, `request_id` |
| `contacts_sync` | C→S | 请求全量刷新，回包 `account_contacts` |

编辑权限：只能改本账号内的条目；`alias/group` 长度限制 32 字符、禁控制字符。

### 2.3 客户端

`DeviceLogin::AccountDevices()` 目前是死数据，改为解析 `account_contacts` 并落本地缓存；DeskHub 墙用它替代"本机最近连接"作为数据源。客户端**不**上传排序。

---

## 3. 全量强制拼图验证码

### 3.1 触发口径

设备登录（WSS `login`）与 Web 后台（`POST /api/admin/login`）**每次**都要求验证票据，除非命中 §3.5 的设备长期票据。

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

阶段二：客户端 `GET https://<host>:<port>/captcha/challenge` 拿 `{challenge_id, mode, image_width, image_height, master_image, tile_image, tile_width, tile_height, ttl}`（**不含答案，也不含 captchaKey**），用户拖动后 `POST /captcha/verify` 提交 `{challenge_id, offset_x}`，成功回 `{captcha_ticket, expires_in:300}`。再带 `captcha_ticket` 重发 `login`。

- 票据一次性、5 分钟有效、绑定来源 IP（/24 段）与本次 TLS 连接；`captcha_ticket` 字段 ≤64 字符。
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
                                   |  反代 /captcha/*
                                   v
                        go-captcha-service:8080 (仅内部网络)
```

- compose 新增服务 `captcha`：`image: wenlng/go-captcha-service:1.0.5`，与本服务同网络但**不映射宿主端口**（绝不暴露公网），挂载 `captcha/config.json`、`captcha/gocaptcha.json`、`captcha/resources/gocaptcha`。
- C++ 侧新增两条 HTTP 路由（复用现有 TLS 端口与 `OnHttp` 白名单）：
  - `GET /captcha/challenge` → 内部 `GET /api/v1/public/get-data?id=slide-default`，**白名单裁剪**后回给客户端：只透出 `masterImage`/`tileImage`/`imageWidth`/`imageHeight`/`tileWidth`/`tileHeight`，任何包含答案的字段（`tileX`/`tileY` 等）一律丢弃；`captchaKey` 留在服务端，与自生成的 `challenge_id` 建立内存映射。
  - `POST /captcha/verify` → 内部 `POST /api/v1/public/check-data`，body `{id:"slide-default", captchaKey:<查表>, value:<offset_x>}`；`data == "ok"` 才算通过，通过后签发我们自己的 `captcha_ticket`（一次性、5 分钟、绑 IP 段与连接）。
- `/api/v1/manage` 不对外，也不在 C++ 白名单里转发。
- 内部调用用一个极简 HTTP/1.1 客户端（`src/captcha_service.cpp` 内实现，纯 socket，只支持 POST/GET + Content-Length），**不新增第三方依赖**。
- 内部共享密钥 `CAPTCHA_INTERNAL_TOKEN`（可选）由 C++ 侧作为 `X-API-Key` 携带；public 接口仅靠网络隔离，compose 不映射端口即可。

客户端：

- Web 后台：引入 [go-captcha-jslib](https://github.com/wenlng/go-captcha-jslib)（原生 JS，零框架依赖），放进 `admin/web/`，`/api/admin/login` 先要 `captcha_ticket`。
- Slint 桌面端：写一个拖动控件（背景图 + 拼图块 + 水平拖动 + 上报 x），UI 约 200 行，无图像处理逻辑。

为什么不是纯 C++ 自研：服务端目前只有 openssl/sqlite/spdlog/websocketpp/json 五个依赖、单二进制部署；sidecar 把「图像生成 + 答案校验 + 缓存 + 过期」整体外包，C++ 侧只做反代与票据消费，干净度得以保留。代价是多一个容器与一条内部依赖。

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
5. 有效期 `CROSSDESK_DEVICE_TICKET_DAYS`，默认 90。

必须重新拼图（票据失效）的四种情况：

| 触发 | 处理 |
|---|---|
| 票据过期（90 天不登录） | 登录回 `captcha_required` |
| 换账号登录 | 票据行 `account_username` 不匹配 → 作废并要求拼图 |
| 改密码后（其他设备） | §6.3 删除该账号所有其他设备的票据与免密绑定 |
| 设备密钥变更（重装系统/删 identity.json/重新绑定） | `login_public_key` 不匹配 → 删除该设备票据并要求拼图 |

撤销设备（§6.1）同时删除票据。

### 3.6 票据校验顺序（设备登录）

1. `captcha_ticket` 为空 → `CAPTCHA_REQUIRED`（state=missing）。
2. 按 `device_id` 查票据行，不存在 → `CAPTCHA_REQUIRED`（state=expired）。
3. `account_username` 与该 `device_id` 当前账号不一致 → 删除票据，`CAPTCHA_REQUIRED`（state=account_mismatch）。
4. `login_public_key` 与本次 challenge 绑定的公钥不一致 → 删除票据，`CAPTCHA_REQUIRED`（state=device_key_changed）。
5. `expires_at` 已过 → 删除，`CAPTCHA_REQUIRED`（state=expired）。
6. 全部通过 → 跳过拼图，登录成功后刷新 `expires_at`/`last_used_at`。

---

## 4. 锁定可视化与解锁

服务端已有完整限流，本次只补管理面：

- `GET /api/admin/risk/locks`：返回 `{scope, target, locked_until, remaining_seconds, reason}` 列表（来自 `DeviceAuthLimiter::Snapshot()` + `auth_source_rules`）。
- `POST /api/admin/risk/locks/clear`：`{scope, target}`，需要 CSRF + 管理员会话，写审计。
- 后台新增"锁定状态"面板，显示倒计时，支持单个/全部解锁。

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
- `InitDB()` 末尾加一次性迁移块，沿用 `BEGIN IMMEDIATE`/`COMMIT` + 异常 `ROLLBACK` 模式。
- 旧库升级：无 `account_contacts` 时从 `account_devices` + `remote_control_sessions` 回填，`first_seen_at` 用当前时间。
- 管理后台只读实例（`ReadOnly` 模式）不执行 `InitDB()`，因此**不会**尝试建表；只需保证读新表时表可能不存在时不抛异常，返回空结果。
- 不做旧版本协议兼容（见 §0 决策 3）。

---

## 8. 开发计划

### Phase 1 — 服务端定型（必须）

1. `DeviceDBManager`：新增 `account_contacts`、`login_audit`、`device_login_tickets` 三张表 + 迁移；新增 CRUD（`UpsertContact`、`ListContacts`、`UpdateContactAlias`、`RecordLoginAudit`、`ListLoginAudit`、`UpsertDeviceLoginTicket`、`GetDeviceLoginTicket`、`TouchDeviceLoginTicket`、`DeleteDeviceLoginTicket`、`DeleteDeviceLoginTicketsForAccount`）。
2. `SignalNegotiation`：
   - `SameAccountControl` 无条件免密（§1）。
   - `ApplyAccountGate` 下发 `account_contacts`。
   - `update_contact` / `contacts_sync` / `list_devices` / `revoke_device` / `change_account_password` 五个消息处理。
   - 登录接入验证码两阶段 + 设备票据校验/续期（§3.6）；`CAPTCHA_REQUIRED`。
3. `CaptchaService`（`src/captcha_service.{h,cpp}`）：**不是图像生成器**，而是 sidecar 的客户端 + 票据签发器；封装 `get-data` / `check-data`（极简 HTTP/1.1 客户端，无新依赖），内存存待校验挑战与已签发票据（上限 16384，TTL 5 分钟）。
4. `SignalServer`：`/captcha/challenge`、`/captcha/verify` 两条 HTTP 路由（反代 sidecar）；TLS 路径参数化。
5. `compose.yaml`：新增 `captcha` 服务（`wenlng/go-captcha-service:1.0.5`，不映射宿主端口）+ `captcha/config.json`、`captcha/gocaptcha.json`（`slide-default` 用内置资源即可，可不挂 resources）。
6. `AdminController`：锁定列表/解锁、登录审计查询、`/api/admin/login` 接入验证码。
7. 单元测试：`account_contacts_test`、`device_login_ticket_test`、`login_audit_test`、`captcha_ticket_test`；扩展 `admin_auth_test`。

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
- [ ] 容器启动后日志出现 `TLS context loaded and published`
- [ ] `openssl s_client -connect <host>:<port> -servername <domain>` 证书链与 Lucky 一致
- [ ] 替换 Lucky 证书文件后 60s 内服务端日志出现新的 TLS 重载记录，已有连接不断
- [ ] coturn 启动成功且使用新证书（`turn.log` 无 cert 错误）
- [ ] `/stats` 可访问；`/api/admin/login` 缺 `captcha_ticket` 时要求拼图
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

---

## 11. 待确认

1. 通讯录里的「refused/被拒绝」类记录是否要保留（现在设计只有 member/visited 两类）？
