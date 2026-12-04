# Admin dashboard guide

[Project overview](../README_EN.md) · [中文](ADMIN.md)

[Enable the dashboard](#admin) · [Risk controls](#device-risk-controls) · [Accounts](#account-management) · [Daily activity](#daily-active-controllers) · [Authentication](#refresh-and-authentication) · [Device data requests](#device-data-requests)

<a id="admin"></a>

## Admin dashboard

Set both `ADMIN_USERNAME` and `ADMIN_PASSWORD` in `.env`, then run `sudo docker compose up -d --no-build` again. Setting only one does not enable the dashboard. Open **`https://server-address:9099/admin`**, trust the certificate, and log in with that account.

| Area / control | Action |
| --- | --- |
| Top metrics | View separate online PC, mobile (iOS / Android), and Web client counts, plus today’s and yesterday’s daily active controllers; active connections are counted separately |
| Client Presence | Defaults to online PCs; switch PC/Mobile/Web; mobile clients are identified by their reported `ios` / `android` platform; combine platform, version and Online/Controlled/Offline/All filters, search IDs, sort, and paginate; platform/version options cover all reported values in the current category, with counts and pagination following the filters; Controlled counts and lists only devices currently being controlled, once per device |
| Details | Expand platform/version, current online/control durations and remote peers |
| Active Sessions → Disconnect | Confirm to disconnect the selected session; devices stay online |
| Refresh lists / Logout | Refresh manually / sign out |

The top navigation includes **Overview** (`/admin/overview`) for metrics, clients and active sessions; **Data management** (`/admin/data`) for querying, exporting and cleaning device records; **Risk controls** (`/admin/risk`) for password restrictions; **Accounts** (`/admin/accounts`) to create accounts and reset or reveal account passwords; and **About** (`/admin/about`) for the server version, project description, license and project links. Each page supports direct links, reloads and browser back/forward navigation. If authentication is required, signing in opens the originally requested page. `/admin` continues to show the overview by default.

### Device risk controls

Open **Risk controls** (`/admin/risk`) to inspect controller/source-IP totals and source → destination failure counts, thresholds and remaining waits. **No destination-wide failure total or cooldown is retained.** The page refreshes every 5 seconds and supports search, filters and pagination.

- **Add restriction**: choose a controller ID or source IP, duration and optional reason. Adding the same source updates its rule. Durations range from 1 minute to 30 days, with at most 4,096 active rules. Individual IPv4/IPv6 addresses are supported.
- **Controller ID**: enter B's key-verified device ID without `C-`. This restricts B's password queries/joins, not other devices connecting to B. A legacy client's claimed `C-B` is not a verified identity and uses its source IP instead.
- **Source IP**: an explicit administrator rule restricts all password authentication from that TCP peer, including legacy login, initial key binding and signed controllers' remote-password checks. Signature login remains available. Client-supplied addresses are not trusted.
- **Clear**: clearing a controller/IP removes its manual rule, aggregate failures and all source → destination records. Clearing one pair does not clear the source total. In-flight reservations remain, but failures already computing at clear time cannot restore old counts. Controller and IP manual rules must be cleared independently.

Signature login, valid legacy reconnect credentials, existing sessions and administrator login remain unaffected. Manual rules persist; automatic counts are process-local and reset on restart. Upgrade preserves old IP rules and **removes old destination-device rules**, rather than silently converting them into controller bans.

`GET /api/admin/risk` accepts `search`, `scope=all|controller|ip|pair`, `kind=all|manual|auto` and `offset` (50 rows per page). Manual and automatic records for the same source are merged and classified as manual. `POST /api/admin/risk` requires authentication, JSON and `X-CrossDesk-CSRF` from `/api/admin/data-session`:

```json
{"action":"restrict","scope":"controller","target":"123456789","duration_seconds":3600,"reason":"Repeated password attempts"}
```

Clear with `{"action":"clear","scope":"controller","target":"123456789"}`; use `scope: "ip"` for IP rules. Pair records support only `clear`: submit the exact `scope: "pair"` and raw `target` returned by GET. Old `scope: "device"` requests are rejected. Successful actions log the administrator, action, scope and target. Rules are rechecked before enqueueing, hashing and authentication completion.

Legacy clients still share source-IP limits and can affect each other behind one NAT. Verified controllers have independent failure budgets and credential queue source quotas; explicit IP rules and global resource bounds still apply. With destination totals removed, distributed guessing through many identities needs registration limits and source-level response.

Captcha failures and password failures **share one budget**: the `Operation::DeviceLogin` counters, thresholds and backoff are identical, so the failure counts on this page include both, and a `device_login` value in the `operations` column means both kinds are counted. There is no "puzzle guessing is free" gap. The source key prefers a device ID that completed device-key verification and falls back to the source IP otherwise. Admin password re-confirmation (the cleanup step on the data page) has its own budget and never appears here.

<a id="account-management"></a>

### Accounts

**Accounts** (`/admin/accounts`) creates accounts, resets their passwords, deletes them, and — after re-confirming the administrator password — **reveals an account's current password** (only when that password was set through the console or a client after this feature shipped; otherwise the reveal returns `password_unavailable`).

Account passwords follow **one** rule: 8..64 bytes containing at least one uppercase letter, one lowercase letter and one digit (no special characters required). Console creation, console reset and the client's `change_account_password` share the same implementation, so a password accepted by one path is accepted by the others; violations return `400 invalid_account` in the console and `Password must be 8-64 characters with upper, lower and digit` as the protocol `reason`.

An account is what turns the server-side account gate on: **once at least one account exists, device logins need the slide puzzle**, and two devices on the same account skip the remote-connection password. Deleting an account removes its membership; its devices can still log in but must repeat the account and puzzle flow. Deleting an account does not touch devices themselves, historical audit rows, or presence.

The server maintains the membership and contact relations: `BindAccountDevice` writes a `member` row, a remote-control session writes a `visited` row for both ends (upgrades to `member`, never downgrades back), and a device delete cascades through a trigger. `visited` rows expire after `CROSSDESK_LOG_RETENTION_DAYS`; `member` rows live as long as the binding.

All endpoints require a valid admin session; POST/DELETE also require JSON and `X-CrossDesk-CSRF`:

| Method and path | Purpose |
| --- | --- |
| `GET /api/admin/accounts` | Account list with device counts and `password_revealable` |
| `POST /api/admin/accounts` | `{"username","password"}`; duplicates return `409 account_exists` |
| `POST /api/admin/accounts/<name>/password` | Reset an account password |
| `POST /api/admin/accounts/<name>/password/reveal` | Reveal the password after re-confirmation; `404 account_not_found` / `409 password_unavailable` / `503` |
| `DELETE /api/admin/accounts/<name>` | Delete an account |
| `GET /api/admin/login-audit` | Login audit: `account`, `device`, `event`, `limit` (default 50, max 200), `offset`; returns `items` and `total` |

The audited event whitelist is `login_ok`, `login_fail`, `locked`, `captcha_ok`, `captcha_fail`, `device_bound`, `device_revoked`, `password_changed`, `ticket_issued` and `ticket_rejected`, retained for `CROSSDESK_LOG_RETENTION_DAYS` (default 185) days. Device-side account messages (`update_contact`, `contacts_sync`, `list_devices`, `revoke_device`, `change_account_password`) travel over signaling, not the admin API. A successful account password change unbinds that account's other devices, clears their login keys, and deletes their puzzle-exemption and reconnect tickets.

### Daily active controllers

Days follow **UTC+8**, starting at midnight regardless of the host timezone. Successful remote-session joins count toward the metric. Native controllers are deduplicated by device ID, with `C-` identities merged into the original device; Web controllers use temporary `web-*` IDs, so obtaining a new ID can count again. Login, presence, and failed authentication do not count. This measures clients, not unique people or confirmed media transmission.

Ending a session preserves that day's count. A maintenance task runs about every 5 seconds and counts confirmed sessions that span midnight into the new day. Counts survive restarts. Recovering sessions contribute to a new day only after rejoining or confirmation by both peers. Legacy recovery uses saved relationships and both peers logging in within the recovery window; this neither proves media is flowing nor grants new control permissions. Credential-aware sessions require both peers to report that the connection is alive. Unconfirmed sessions remain recovering, excluded from active connections and new daily counts until recovery or expiry.

Collection starts when the feature is enabled: earlier dates display `—`, and the first day is marked partial. Only today and yesterday are retained. Admin `/api/admin/stats` and `/api/admin/overview` expose counts and coverage in `stats.daily_active_controllers`; the public stats API keeps its existing fields.

Web and CLI temporary identities, presence and historical associations are removed on disconnect, so they leave no offline device entry. Today's and yesterday's activity contributions are preserved. Background batches clean legacy and interrupted offline temporary records.

### Refresh and authentication

On wider screens, device and session lists appear side by side with search and pagination kept visible. Mobile layouts keep search and client-type selection available, group platform/version/sort controls under filters, and show compact records or cards with touch-friendly actions.

While visible, the overview refreshes data every 5 seconds and updates displayed durations every second. Data management and About do not poll device or session lists. Admin sessions are held in memory, expire after 8 hours by default, and require a new login after a server restart. Dashboard login cookies require HTTPS.

Admin login starts a 15-minute cooldown after 5 failures from one source IP or 20 failures across all sources within 15 minutes. Wrong usernames and passwords share these budgets. Changing usernames, cookies or connections does not reset failures, and successful logins do not clear unexpired failures. During cooldown, credentials are not verified and no session cookie is issued; the API returns `429 too_many_login_attempts`, a `Retry-After` header and JSON `retry_after` in seconds. The login page displays the wait time. Rejected requests do not extend cooldown, and existing admin sessions remain valid.

Console login also requires the slide puzzle first: the page fetches a ticket from `/api/captcha/challenge` and `/api/captcha/verify` and sends it as `captcha_ticket` to `/api/admin/login`. A missing or invalid ticket returns `400 captcha_required` and does not consume login failures. Leaving `CROSSDESK_CAPTCHA_ADDR` empty disables the server-side gate, after which console login is password-only again. Tickets are single-use, expire after 5 minutes, and are bound to an address block, so a reverse proxy must expose the real client address.

The source is the TCP peer IP; `X-Forwarded-For` and source fields in request bodies are not trusted. Users behind one NAT or reverse proxy share a source quota. Admin and device-password limits are independent. Counters are local to the server process and reset on restart; multiple instances need coordinated limits in a trusted gateway or shared store.

Transport peer IPs are used in memory for connection handling and authentication rate limits. They are not returned through the admin API, displayed in the dashboard or recorded in new signaling connection logs. The server does not query external IP geolocation services or display regional distributions. Historical logs and logs from the separate Coturn service retain their respective retention policies.

Frontend source lives in [src/admin/web](../src/admin/web), installed at `/crossdesk-server/admin` in the container. A custom `CROSSDESK_ADMIN_WEB_DIR` must also be explicitly passed through Compose's `environment` and its directory mounted. Adding it to `.env` alone does not pass it into the container. Restart the service after frontend changes to refresh its asset cache.

Upgrading requires deploying the new server binary/image and matching admin assets. Remove obsolete `CROSSDESK_GEOIP_*` variables and the unused API key from your deployment environment. Existing database files remain compatible; legacy location columns, if present, are no longer read or written.

### Device data requests

Open **Data management → Device data requests** and enter the original device ID without its `C-` prefix, plus a request reference containing no personal information, such as `REQ-2026-001`. References allow ASCII letters, digits, `-`, and `_`, up to 64 characters. An exact-ID query covers the device and its `C-` identity: presence, platform/version, association counts, today/yesterday activity, and active/recovering session counts.

Queries and JSON exports omit passwords, salts, hashes, and other device IDs. An export is a current database summary, not a full connection history or database backup: sessions include only this device's role and start time, while associations are represented by counts.

Export and cleanup require the **admin password again** and confirmation that the requester and scope have been checked. This checkbox records a manual check; the system does not prove device ownership. A public device ID or shared remote-access password alone does not establish the right to request data.

Query a preview before cleanup, select a scope, and re-enter the device ID:

- **History only:** remove presence/platform/version, historical associations involving the device or its controller identity, and its daily activity contributions. Preserve the device ID and password digest so existing access credentials remain valid.
- **History and identity:** also remove the registration, salt, and hash. The old identity becomes invalid; subsequent registration may assign a new ID. Continued use creates new records.

Both identities must be offline with no active or recovering session. Disconnecting a session does not log the device out; exit its client or close its signaling connection first. Otherwise the API returns `409 device_busy`. Cleanup is serialized with signaling writes and rechecks state and the preview version inside a transaction. Changes since the preview return `409 stale_preview`; query again. Associated in-memory subscriptions, network information, and password-change result caches are also removed without changing other devices' identities or counts.

`GET /api/admin/data-session` obtains the session CSRF token. `POST /api/admin/device-data/query|export|cleanup` requires JSON, a valid admin session, and `X-CrossDesk-CSRF`; export/cleanup also verify the admin password. Five failed password checks pause verification for one minute across all admin sessions. Parameterized SQL, transactions, and preview checks protect cleanup. Operations reject more than 10,000 related associations or sessions rather than truncating results or partially deleting. A one-second SQL execution budget causes a failed operation to roll back; query state again before retrying.

Successful queries, exports, and cleanup commit with an `admin_data_audit` entry in the same transaction. If audit writing fails, data is not returned and cleanup is not committed. Audits include time, administrator, request reference, action, scope, and deletion counts, excluding device IDs, IPs, credentials, and data snapshots. They expire according to `CROSSDESK_LOG_RETENTION_DAYS` (185 days by default). Operators manage verification materials separately using the request reference.

**Scope:** exports exclude legacy location fields, runtime subscriptions, logs, and backups. Cleanup removes matching database rows, including any legacy location fields within them, but does not scan logs, backups, snapshots, external log copies, or client-local records. Handle those copies separately when required; a successful cleanup does not mean every copy is erased. Exports download to the administrator's browser without a separate server-side export file. Verify the recipient before delivery and store downloads appropriately.
