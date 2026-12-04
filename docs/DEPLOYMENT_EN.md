# Deployment and build guide

[Project overview](../README_EN.md) · [中文](DEPLOYMENT.md)

[Run services](#run-services) · [ICE endpoints](#ice) · [Certificates and clients](#clients) · [Accounts and the captcha](#account) · [Status API](#stats) · [Build](#build)

## Run services

### 1. Prepare the deployment files

Use a Linux server with **Docker Engine and the Compose plugin** installed, and confirm that `docker compose version` works. Compose uses host networking; `INTERNAL_IP` must be an address the host can bind.

Download **`compose.yaml`** and **`env.example`** from the same [GitHub Release](https://github.com/kunkundi/crossdesk-server/releases) into a dedicated deployment directory. Run there:

```bash
cp env.example .env
```

The release's `env.example` pins the corresponding image tag. The source repository instead provides [`.env.example`](../.env.example), which uses `latest`; choose a fixed release tag when using that file. Run all subsequent Compose commands from the configuration directory.

### 2. Edit `.env`

Complete these values in a text editor and replace every example address. Public and private IPs usually differ on cloud hosts behind NAT. They can be identical when the public IP is assigned directly to the host's interface.

| Variable | Purpose / default |
| --- | --- |
| `CROSSDESK_IMAGE` | Fixed release tag matching the deployment files |
| `EXTERNAL_IP` | Public IP used for the default TURN endpoint and generated certificate |
| `INTERNAL_IP` | Local interface IP used by Coturn for listening and relaying |
| `CROSSDESK_SERVER_PORT` | Shared WSS / HTTPS port; Compose defaults to `9099` |
| `COTURN_PORT` | STUN / TURN port; defaults to `3478` |
| `MIN_PORT` / `MAX_PORT` | TURN media port range; defaults to `50000`–`60000` |
| `COTURN_AUTH_SECRET` | Signing secret shared by signaling and Coturn; never enter it in clients |
| `COTURN_STATELESS_NONCE_SECRET` | Separately generated, persistent nonce secret |
| `CROSSDESK_DATA_DIR` | Host data/certificate directory; defaults to `/var/lib/crossdesk` |
| `CROSSDESK_LOG_DIR` | Host application-log directory; defaults to `/var/log/crossdesk` |
| `CROSSDESK_TLS_CERT_PATH` / `CROSSDESK_TLS_KEY_PATH` | **Absolute paths** of the certificate chain and private key the server serves; point them at whatever filenames your ACME client publishes. Empty keeps `certs/api.crossdesk.cn_*` |
| `LUCKY_CERT_DIR` | Host directory the ACME client (Lucky) writes to; mounted read-only. Defaults to `${CROSSDESK_DATA_DIR}/certs` |
| `CROSSDESK_TLS_CERT_FILE` / `CROSSDESK_TLS_KEY_FILE` | Coturn only: the basenames of the two paths above (it mounts a directory, not files) |
| `CROSSDESK_CAPTCHA_ADDR` | Slide-captcha sidecar `host:port`, default `127.0.0.1:8080`; **empty disables the gate** |
| `CROSSDESK_DEVICE_TICKET_DAYS` | Device puzzle-exemption ticket lifetime, default `90` (`1`–`3650`), renewed on every login |

When using Lucky or another ACME client, point `LUCKY_CERT_DIR` at its output directory and set `CROSSDESK_TLS_CERT_PATH` / `CROSSDESK_TLS_KEY_PATH` to the chain and key inside it (container paths, for example `/var/lib/crossdesk/certs/example.com.crt`). The server polls the files every `CROSSDESK_TLS_RELOAD_INTERVAL_MS` (default 60000) and reloads them on renewal, **without a container restart**. A renewal whose `notAfter` is earlier than the loaded certificate is refused with a warning, and a failed reload keeps the previous certificate.

Run the following twice and use the two different outputs for the two secret fields above:

```bash
openssl rand -hex 32
openssl rand -hex 32
```

Optional `COTURN_PUBLIC_HOST` advertises a separate TURN hostname/IP; an empty value uses `EXTERNAL_IP`. `COTURN_CREDENTIAL_TTL_SECONDS` defaults to `3600` seconds, with a range of `60`–`86400`. `COTURN_LOG_LEVEL` defaults to `warning`, and `COTURN_MEMORY_LIMIT` to `512m`. See the [environment example](../.env.example) for all options.

The signaling server issues temporary TURN usernames/passwords during client login and session negotiation. Keep server shared secrets out of clients and Web pages. Check client compatibility when upgrading the server.

### 3. Open ports and start

Allow these ports through the host firewall and cloud security group:

| Port | Protocol | Purpose |
| --- | --- | --- |
| `CROSSDESK_SERVER_PORT`, default `9099` | TCP | WSS, status API, and admin dashboard |
| `COTURN_PORT`, default `3478` | TCP / UDP | STUN / TURN |
| `MIN_PORT`–`MAX_PORT`, default `50000`–`60000` | UDP | TURN media relay |

After saving `.env`, run:

```bash
sudo docker compose config -q
sudo docker compose pull
sudo docker compose up -d --no-build
sudo docker compose ps
```

`crossdesk_server` creates its certificate and database on first startup; `crossdesk_coturn` waits for the certificate files. `crossdesk_captcha` (the slide-captcha sidecar) runs with `network_mode: host` and listens on loopback only: **publish no port for it, and never point `CROSSDESK_CAPTCHA_ADDR` at a public address** — its `/api/v1/manage/*` routes have no authentication layer to fall back on. The Compose health check only verifies that the key/certificate files exist. Also verify the status API below and an actual client connection.

> **The captcha sidecar has no working health check.** `go-captcha-service:1.0.5` ships a `-health-check` self-test that is broken (it prints `HTTP health check failed: <nil>` and exits 1), and the scratch base image has no shell for a probe command. `compose.yaml` therefore disables its healthcheck and `crossdesk_server` only waits for it to **start** (`service_started`), not to become ready. Before taking traffic, confirm it by hand:
>
> ```bash
> curl -s "http://127.0.0.1:8080/api/v1/public/get-data?id=slide-default" | head -c 80
> # expect it to start with {"code":200,; if not, check the crossdesk_captcha container and port 8080
> ```
>
> When the sidecar is unreachable the server fails **closed**: logins are rejected rather than skipping the puzzle. That is an availability concern, not a security one.

> Pulling from `docker.io` often times out in mainland China. Set `CROSSDESK_CAPTCHA_IMAGE` in `.env` to a mirror prefix such as `docker.1ms.run/wenlng/go-captcha-service:1.0.5`; keep the tag at `1.0.5`, since the server only accepts `data == "ok"` from `check-data`.

All connection examples below use the Compose default, **9099**. If you change it, update subsequent URLs and client settings as well. Running the binary directly without a port argument defaults to **9090**.

### TURN relay destinations

The default configuration denies relay traffic to the three private IPv4 ranges (`10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`), the link-local range `169.254.0.0/16`, and the Alibaba Cloud instance metadata address `100.100.100.200`. Clients on a LAN can still connect to TURN and reach public peers.

If TURN must reach a specific private device, add an entry such as `--allowed-peer-ip=192.168.50.20` to `services.coturn.command` in the deployment's `compose.yaml`. Substitute the device's address and keep the five deny rules. The explicit allow takes precedence over the matching denied range. Run `sudo docker compose config -q` to validate, then `sudo docker compose up -d --no-deps coturn` to apply. Recreating the container interrupts its active relay sessions.

With an `--external-ip=EXTERNAL_IP/INTERNAL_IP` mapping, Coturn automatically allows the mapped `INTERNAL_IP`. If that address also hosts SSH, HTTP, or other services, the host firewall can restrict Coturn traffic to that address. Allow connections to relay ports within `MIN_PORT` through `MAX_PORT` that Coturn actually owns, along with their return traffic.

<a id="ice"></a>

### Session ICE endpoints

By default, signaling advertises STUN and UDP / TCP TURN endpoints using `COTURN_PUBLIC_HOST` (or `EXTERNAL_IP`) and `COTURN_PORT`. To supply a complete custom list, set `CROSSDESK_ICE_SERVERS` in `.env`. This **replaces**, rather than appends to, the default list. For example:

```dotenv
CROSSDESK_ICE_SERVERS='[{"urls":["stun:203.0.113.10:3478"]},{"urls":["turn:203.0.113.10:3478?transport=udp","turn:203.0.113.10:3478?transport=tcp"]}]'
```

Replace the documentation IP with your own endpoint. A TURN entry uses `COTURN_AUTH_SECRET` unless it supplies its own `shared_secret`, which must match that TURN service. Keep those secrets on the server. An unset or blank variable selects the default list; `[]` explicitly advertises no STUN / TURN servers and permits host candidates only.

The current parser accepts `stun:` and `turn:` URLs. TURN supports UDP / TCP; STUN URLs do not accept a `transport` parameter. `turns:` is not supported by the current native ICE path. It allows up to 16 entries, 32 URLs overall, and 8 distinct endpoints of each STUN / TURN kind. Invalid configuration prevents startup. See [the configuration issuer](../src/ice_server_config_issuer.cpp) for validation rules.

Clients advertising `ice_config_version: 1` receive a complete, expiring session configuration; its endpoints replace their local ICE list. The server also provides legacy temporary TURN credentials for compatible older clients. Configure backup STUN / TURN servers here so native and Web clients receive the same list. Recreate the signaling container after changing `.env`; changing endpoints does not migrate an already established media path.

<a id="clients"></a>

## Certificates and client setup

### Certificates from Lucky or another ACME client

For production, let Lucky (or any ACME client) issue a domain certificate and bind-mount its directory read-only:

1. Configure an ACME certificate for the domain (with the correct SANs) in Lucky; note its output directory, say `/path/to/lucky/certs`.
2. In `.env`:

   ```dotenv
   LUCKY_CERT_DIR=/path/to/lucky/certs
   CROSSDESK_TLS_CERT_PATH=/var/lib/crossdesk/certs/example.com_bundle.crt
   CROSSDESK_TLS_KEY_PATH=/var/lib/crossdesk/certs/example.com.key
   CROSSDESK_TLS_CERT_FILE=example.com_bundle.crt
   CROSSDESK_TLS_KEY_FILE=example.com.key
   ```

   The `/var/lib/crossdesk/certs` prefix is the fixed in-container mount point and the filenames are free-form; the last two variables are for Coturn and must match the final path components.
3. After `docker compose up -d --no-build`, check the log for `TLS material: cert=..., key=..., reload_interval_ms=...` and `TLS context loaded and published`.
4. Renewals need **no restart**: the server notices the file change within 60 seconds (configurable), hot-reloads, and logs the new reload while existing connections stay up.
5. If the log shows `TLS certificate expires earlier than the loaded one; refusing to publish a stale renewal`, the ACME client wrote a truncated or rolled-back certificate. Make it write a temporary file and rename it, then retry.

With an ACME certificate, clients need **no** root import and you can skip the `certutil` / `update-ca-certificates` steps below.

### Trust your server's certificate

Without ACME, default files are stored under `${CROSSDESK_DATA_DIR}/certs/`:

| File | Purpose |
| --- | --- |
| `api.crossdesk.cn_root.crt` | Root certificate distributed to clients |
| `api.crossdesk.cn_bundle.crt` | Server certificate chain |
| `api.crossdesk.cn.key` | Server private key, retained on the server |

These are **filenames expected by the program**; your server does not need the `api.crossdesk.cn` domain. The [certificate generator](../docker/generate_certs.sh) includes only `EXTERNAL_IP` as an IP subject alternative name. Use that IP in clients. For a custom domain, supply a valid certificate chain covering that domain and its private key at the `bundle.crt` and `.key` paths listed above.

The [startup script](../docker/start.sh) reuses existing certificates across image upgrades and IP changes in `.env`. A certificate issued by a system-trusted CA usually needs no separate root import.

Copy your deployment's `api.crossdesk.cn_root.crt` to each client and import it into the system trust store:

```powershell
# Windows: administrator PowerShell; substitute the actual file path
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

After manually installing the root certificate profile on an iPhone or iPad, open **Settings → General → About → Certificate Trust Settings** and enable full trust for that root.

<a id="certificate-rotation"></a>

### Replace certificates issued by the old generator

The old generator issued server certificates valid for 3650 days. iOS rejects them even when the device trusts the root. Run `openssl x509 -in api.crossdesk.cn_bundle.crt -noout -dates` to check the server certificate's validity dates. The updated generator issues server certificates valid for 825 days. Schedule replacement before expiry.

1. On the server, run the updated script with `bash docker/generate_certs.sh <EXTERNAL_IP> <absolute-path-to-new-empty-directory>`. Substitute the actual IP and directory. Each run creates a new root and server certificate.
2. Distribute the new directory's `api.crossdesk.cn_root.crt` to all clients and enable trust for it. Keep the old root trusted until the switch is complete.
3. In the deployment directory, run `sudo docker compose down`. Move `${CROSSDESK_DATA_DIR}/certs` to a backup location, put the new directory at the original `certs` path, then run `sudo docker compose up -d --no-build`.
4. Reconnect using the configured IP. Once all clients connect, remove trust for the old root. To roll back, stop the services, restore the saved certificate directory, and start the services again.

### Configure the controller and host

1. In the desktop client, open **Settings → General → Self-Hosted Config**.
2. Enter the server IP/hostname and signaling port `9099`, then confirm. The address field takes no URL scheme, path, or port. Current clients receive TURN endpoints from the server; there is no separate TURN-port field.
3. Enable **Self-Hosted Config** and click **Save** in the parent settings window. Configure both clients to use the same server.
4. After trusting the certificate, reconnect the clients and wait for a server connection. Use the host's currently displayed ID and password.

The desktop client uses the **system trust store** and has no certificate-file picker in this dialog. Recheck the device ID after switching servers. Current desktop builds enable SRTP automatically for browser interoperability.

- **Web:** set `window.CROSSDESK_CONFIG.signalingUrl` before loading the main script. Follow the [Web deployment guide](https://github.com/kunkundi/crossdesk-web-client/blob/HEAD/docs/DEPLOYMENT_EN.md#configuration); the browser must also trust the WSS certificate. Session ICE endpoints come from the server.
- **Native mobile clients:** configure the same signaling host and port in the app's server settings. Certificate handling depends on the platform; a system-trusted CA certificate is recommended, particularly on Android. See the [iOS](https://github.com/kunkundi/crossdesk/tree/HEAD/apps/ios) and [Android](https://github.com/kunkundi/crossdesk/tree/HEAD/apps/android) app guides for platform-specific setup.

<a id="stats"></a>

## Status API

`GET /stats` and `GET /api/stats` share the WSS HTTPS port, return aggregate statistics, allow cross-origin reads, and **do not require admin login**. Check from the server with the command below. Replace the example IP and adjust the root-certificate path if you changed the data directory:

```bash
curl --fail --cacert /var/lib/crossdesk/certs/api.crossdesk.cn_root.crt \
  https://203.0.113.10:9099/stats
```

For a domain with a trusted CA certificate:

```bash
curl --fail https://your-domain.example.com:9099/stats
```

| Field | Meaning |
| --- | --- |
| `online_device_count` | Total online native devices (PC + mobile), excluding `web-*`, `cli-*` and `C-*` |
| `online_pc_client_count` | Online PC clients, including native devices that have not reported a platform |
| `online_mobile_client_count` | Online iOS / Android clients, identified by their reported platform and excluding `web-*`, `cli-*` and `C-*` |
| `online_web_client_count` | Online `web-*` clients |
| `online_cli_client_count` | Online `cli-*` controllers |
| `active_connection_count` | Active remote-control connections, counted separately for each host–guest pair |
| `online_duration_seconds` | Sum of the current online periods of online devices |

Cumulative online, controlling, and controlled durations are no longer collected or returned. Legacy database columns remain unused for compatibility; new databases omit them. Current online and remote-session durations remain available.

Durations are in seconds. Detailed admin APIs use `/api/admin/*` and require admin login; the public status API does not return device details.

<a id="account"></a>

## Accounts, same-account passwordless control and the captcha

The account gate turns on as soon as at least one account exists (`/admin/accounts`):

- **Same-account devices need no password.** Once two devices are logged into the same account, the server authorizes their remote-control sessions directly. Whether the host set a connection password, whether this is the first connection, and whether the password was just changed make no difference. Clients do not need to store passwords for same-account devices; **other accounts** still require the connection password as before.
- **Device login requires the slide puzzle first.** On the first login — or after an account switch, a device-key change, or ticket expiry — the server answers `{"status":"fail","reason":"captcha_required","error_code":"CAPTCHA_REQUIRED"}`. The client then calls two routes on the same HTTPS port:

  ```bash
  # Fetch a slide challenge (base64 master/thumb images, no answer;
  # display_x/display_y is where the thumb sits initially, not the answer)
  curl --fail --cacert ... https://<host>:9099/api/captcha/challenge

  # Submit the notch's absolute coordinates on the master image as "x,y"
  # (decimal integers, NOT an offset and NOT the display position)
  curl --fail --cacert ... -X POST https://<host>:9099/api/captcha/verify \
    -H 'Content-Type: application/json' \
    -d '{"challenge_id":"<id from above>","value":"135,131"}'
  # Success returns {"ticket":"<43 chars>","expires_in":300}
  ```

  The puzzle gets **exactly one attempt**: `check-data` consumes the challenge, so a wrong answer burns the `challenge_id` — resubmitting the correct value fails too and the client must fetch a new image.

  Resend `login` with the ticket in the `captcha_ticket` field. A successful login returns `device_login_ticket`; that ticket then skips the puzzle, lives for `CROSSDESK_DEVICE_TICKET_DAYS`, and is renewed on every login.
- Tickets are **single-use, valid for 5 minutes, and bound to an address block** (IPv4 `/24`, IPv6 `/48`). Behind a reverse proxy the server must see the real client address, otherwise clients behind the same egress cannot reuse their ticket.
- Puzzle failures and password failures share one limiter: 20 source failures / 5 target failures per 900-second window, with exponential backoff starting at 60 seconds and capped at 4 hours. See the admin **Risk controls** page for current locks and to lock/unlock manually.
- Logins are recorded in `login_audit` (retained for `CROSSDESK_LOG_RETENTION_DAYS` days); `GET /api/admin/login-audit` filters by account, device, and event.
- Admin login (`/api/admin/login`) also requires a `captcha_ticket`; the dashboard fetches it through the same two routes.
- **No old-client compatibility**: a client that does not understand `CAPTCHA_REQUIRED` simply fails to log in, so the server and clients must ship in the same version.
- To disable the puzzle on a trusted LAN, leave `CROSSDESK_CAPTCHA_ADDR` **empty** and recreate the signaling container; only an empty address turns the gate off.
- Account password changes go through `change_account_password` (old password required). Success **invalidates every other device** of that account — unbinding it, clearing its login key, and deleting its puzzle-exemption and reconnect tickets — so those devices must re-enter the password and solve a new puzzle.

<a id="build"></a>

## Build from source

CI builds on **Ubuntu 22.04, amd64 / arm64**. Install Git, a C++17 toolchain, and [Xmake](https://xmake.io/guide/quick-start.html). Xmake downloads the C++ dependencies. These Linux dependency commands match the CI baseline:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates git curl unzip build-essential

git clone https://github.com/kunkundi/crossdesk-server.git
cd crossdesk-server
xmake f -c -m release -y
xmake b -vy crossdesk_server
```

Ensure `xmake --version` works before the first build. See [xmake.lua](../xmake.lua) for other platform configurations; the current release workflow provides only Linux binaries and images. Select Debug with `xmake f -m debug`; `xmake r -d crossdesk_server` runs through a debugger.

Credential queue regression and legacy WSS integration tests require Python 3, `websockets>=15` and the `openssl` command:

```bash
xmake b credential_queue_test credential_server_fixture
xmake r credential_queue_test
# Substitute the fixture path for your platform, architecture and build mode.
python3 tests/credential_server_integration.py \
  --fixture build/linux/x86_64/release/credential_server_fixture --clients 2100
```

The test creates isolated certificates and databases in a temporary directory. It checks source waits beyond 15 seconds, disconnect cancellation, expiry, burst login and another burst after restart. Every login performs real Argon2id verification with no client login retry. TCP/TLS handshake concurrency is capped at 64 to avoid overflowing the local listen queue first. The burst case raises the loopback source quota; separate cases enforce source limits. Results do not imply default admission of 2100 devices behind one IP or production-machine performance.

### Build a local runtime image

The Dockerfile **packages an already compiled Linux binary**. Complete a Release build on Ubuntu 22.04 with the same architecture as the target image, then run from the repository root:

```bash
# amd64; replace x86_64 with arm64 for an arm64 build
install -Dm755 build/linux/x86_64/release/crossdesk_server dist/crossdesk_server
sudo docker build -f docker/dockerfile -t crossdesk-server:local .
```

Copy `.env.example` to `.env` in the repository root, complete the deployment settings above, and set `CROSSDESK_IMAGE=crossdesk-server:local`. Then run:

```bash
sudo docker compose config -q
sudo docker compose pull coturn
sudo docker compose up -d --no-build
```

Direct binary execution requires the certificate, database, and log paths defined in [main.cpp](../src/main.cpp), including `/var/lib/crossdesk/certs`. `CROSSDESK_DATA_DIR` / `CROSSDESK_LOG_DIR` configure Compose host mounts; they do not override paths in the binary. The binary does not generate certificates.

The binary does accept three path overrides for side-by-side deployments and tests: `CROSSDESK_CERTS_DIR` (certificate directory) and `CROSSDESK_DB_PATH` (the SQLite file; its `-wal`/`-shm` companions and the account-password key follow it). Unset or empty keeps the defaults above, so Compose deployments need neither.

### CI-built images

Every successful build of the `cli` branch publishes `linux/amd64` images to GHCR:

- `ghcr.io/bigjokeryo/crossdesk-server:latest` — deployment default
- `ghcr.io/bigjokeryo/crossdesk-server:test` — follows the tip of `cli`
- `ghcr.io/bigjokeryo/crossdesk-server:sha-<7-char commit>` — immutable build for rollback
- `ghcr.io/bigjokeryo/crossdesk-server:<tag>` when a `v*` tag is pushed

The package is public, so `docker compose pull` works anonymously. Set `CROSSDESK_IMAGE=ghcr.io/bigjokeryo/crossdesk-server:latest` in `.env` and follow the pull/start commands above; pin a `sha-*` or release tag for production. See the [image workflow](../.github/workflows/docker-ghcr.yml).
