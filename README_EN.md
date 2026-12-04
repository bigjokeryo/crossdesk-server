# CrossDesk Server

Device registration, presence, remote-session signaling, and temporary TURN credentials for [CrossDesk](https://github.com/kunkundi/crossdesk), with a built-in Web admin dashboard. Signaling uses WSS; device records, presence, and active sessions are persisted in SQLite.

[中文](README.md) · [Release files](https://github.com/kunkundi/crossdesk-server/releases) · [Docker images](https://hub.docker.com/r/crossdesk/crossdesk-server/tags) · [Desktop client](https://github.com/kunkundi/crossdesk) · [Web client](https://github.com/kunkundi/crossdesk-web-client)

[![Build](https://github.com/kunkundi/crossdesk-server/actions/workflows/build.yml/badge.svg)](https://github.com/kunkundi/crossdesk-server/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/kunkundi/crossdesk-server)](https://github.com/kunkundi/crossdesk-server/releases)
[![Docker Pulls](https://img.shields.io/docker/pulls/crossdesk/crossdesk-server)](https://hub.docker.com/r/crossdesk/crossdesk-server)
[![License: LGPL v3](https://img.shields.io/badge/license-LGPL--3.0-blue)](LICENSE)

[Deployment](#run-services) · [Client setup](#clients) · [Accounts and the captcha](#account) · [Admin dashboard](#admin) · [Status API](#stats) · [Maintenance](#operations) · [Build](#build)

## Components and capabilities

| Component | Responsibility |
| --- | --- |
| CrossDesk Server | WSS signaling, device identities and password verification, presence, session coordination, and temporary TURN credentials |
| Coturn | Relays media and data when clients cannot connect directly; runs in a separate container |
| go-captcha-service | Generates the slide puzzle and checks the drag offset; runs in a separate container, bound to loopback |
| SQLite | Stores devices, accounts, contacts, login audit, presence, and active sessions |
| Web admin dashboard | Online/daily activity metrics, client/session management, account and device management, device-data queries, export, and cleanup |

Clients try P2P connections and use TURN when needed. The current [Compose deployment](compose.yaml) and [CI](.github/workflows/build.yml) target **Linux amd64 / arm64**. Release images use Ubuntu 22.04 as their runtime environment.

<a id="run-services"></a>

## Quick deployment

Use a **Linux amd64 / arm64** server with Docker Engine and the Compose plugin. The deployment uses host networking. Download `compose.yaml` and `env.example` from the **same [Release](https://github.com/kunkundi/crossdesk-server/releases)** into a dedicated directory, then run:

```sh
cp env.example .env
openssl rand -hex 32
openssl rand -hex 32
```

Edit `.env` before starting. Keep the fixed release image tag, set `EXTERNAL_IP` to the public IP and `INTERNAL_IP` to a local address Coturn can bind. Put the two different generated secrets in `COTURN_AUTH_SECRET` and `COTURN_STATELESS_NONCE_SECRET`. The source repository uses [`.env.example`](.env.example) instead of the release asset's `env.example`; its image defaults to `latest`, so select a fixed tag for deployment.

Open the configured ports in both the firewall and cloud security group:

| Default port | Protocol | Service |
| --- | --- | --- |
| `9099` | TCP | WSS signaling, HTTPS stats, and admin |
| `3478` | TCP / UDP | STUN / TURN |
| `50000`–`60000` | UDP | TURN relay |

From the configuration directory:

```sh
sudo docker compose config -q
sudo docker compose pull
sudo docker compose up -d --no-build
sudo docker compose ps
```

The first start creates certificates and a database. Then complete **certificate trust and client setup** below. Compose's health check only checks certificate files; verify HTTPS and an actual remote session too. The Compose port defaults to `9099`; the standalone binary defaults to `9090`.

[Full deployment guide](docs/DEPLOYMENT_EN.md) · [Custom ICE / TURN endpoints](docs/DEPLOYMENT_EN.md#ice)

<a id="clients"></a>

## Certificates and clients

For production, use a domain certificate issued by Lucky or another ACME client: point `LUCKY_CERT_DIR` at its output directory and set `CROSSDESK_TLS_CERT_PATH` / `CROSSDESK_TLS_KEY_PATH` to the **container** paths of the chain and key (`CROSSDESK_TLS_CERT_FILE` / `CROSSDESK_TLS_KEY_FILE` carry the two basenames for Coturn). The server re-checks the files every 60 seconds (`CROSSDESK_TLS_RELOAD_INTERVAL_MS`) and **hot-reloads a renewal without a restart**; a certificate whose `notAfter` predates the loaded one is refused and the old one stays active. With an ACME certificate, clients need no root import.

Without ACME, the generated certificate covers only `EXTERNAL_IP`. Import your deployment's root certificate from `${CROSSDESK_DATA_DIR}/certs/api.crossdesk.cn_root.crt` into each client's trust store. For a custom domain, supply a matching certificate chain and key. Changing the IP in `.env` does not regenerate existing certificates.

In the desktop client, open **Settings → General → Self-Hosted Config**, enter the host and signaling port, confirm, enable the checkbox, and **Save**. Both peers must use the same server. TURN endpoints are supplied by the server. For Web, configure the WSS endpoint and browser certificate trust using the [Web guide](https://github.com/kunkundi/crossdesk-web-client/blob/HEAD/docs/DEPLOYMENT_EN.md#configuration).

[Certificate files, the ACME flow, trust commands, and platform setup](docs/DEPLOYMENT_EN.md#clients)

<a id="account"></a>

### Accounts, same-account passwordless control and the captcha

Once an account exists (see **Accounts** at `/admin/accounts`), the account gate turns on: two devices logged into the same account are mutually trusted, so **their remote-control sessions skip the connection password**; different accounts still require it.

The first device login (or one after an account switch, a device-key change, or ticket expiry) answers `captcha_required`. The client fetches a slide puzzle from `/api/captcha/challenge` on the same port, POSTs the horizontal offset to `/api/captcha/verify` for a single-use ticket, then repeats `login` with `captcha_ticket`; success returns a 90-day (`CROSSDESK_DEVICE_TICKET_DAYS`) device ticket that skips the puzzle from then on. Puzzle and password failures share one limiter (20 source / 5 target per 900 seconds, backoff from 60 seconds up to 4 hours); the admin **Risk controls** page shows current locks and can clear them.

To disable the puzzle on a trusted LAN, leave `CROSSDESK_CAPTCHA_ADDR` **empty** and recreate the signaling container. **This release has no old-client compatibility**, so server and clients must ship in the same version.

[Full details](docs/DEPLOYMENT_EN.md#account)

### Server-wide connection authorization code

To restrict which clients may log in, set `CROSSDESK_AUTH_CODE_ENABLED=on` in `.env`, generate `CROSSDESK_AUTH_CODE` (1–256 characters, e.g. `openssl rand -hex 32`), and recreate the container. When enabled, every login request (including reconnect) must carry a matching top-level `server_auth_code` JSON field; enabling with an empty or invalid code aborts startup. If unset or `CROSSDESK_AUTH_CODE_ENABLED` is anything other than `1`/`true`/`on`, the feature stays off and existing clients need no changes.

<a id="admin"></a>

## Admin dashboard

Set **both** `ADMIN_USERNAME` and `ADMIN_PASSWORD` in `.env`, recreate the container with `sudo docker compose up -d --no-build`, then open `https://your-server:9099/admin`.

| Page | Purpose |
| --- | --- |
| Overview | Online PC/mobile/Web clients, daily active controllers, active sessions, filtering, and session disconnection |
| Data management | Exact-device queries, JSON summary export, and cleanup with password confirmation |
| Risk controls | Password and puzzle failures that triggered limits, plus manual lock/unlock |
| Accounts | Create/delete accounts, reset or reveal account passwords, and inspect an account's devices |
| About | Server version, license, and project links |

Console login itself requires the slide puzzle first; login records are queryable through `GET /api/admin/login-audit` (filtered by account, device, and event) and retained for `CROSSDESK_LOG_RETENTION_DAYS` days.

See the [admin guide](docs/ADMIN_EN.md) for metric definitions, recovery behavior, authentication limits, and data-operation scope. Disconnecting a session leaves its devices online.

<a id="stats"></a>

## Check service health

Replace the example IP and use your deployment's root certificate (adjust the path if needed):

```sh
curl --fail --cacert /var/lib/crossdesk/certs/api.crossdesk.cn_root.crt \
  https://203.0.113.10:9099/stats
```

`/stats` and `/api/stats` expose aggregate counts without admin authentication; they do not return device details. See [field definitions](docs/DEPLOYMENT_EN.md#stats). Test a client session to verify media and relay connectivity.

<a id="operations"></a>

## Maintenance

- Persist the data and log directories. Defaults are `/var/lib/crossdesk` and `/var/log/crossdesk`; application logs are written to files, with Compose container logging disabled.
- Before upgrades, back up `.env`, `compose.yaml`, certificates, and the database. Password hashes are upgraded after successful verification; an older server cannot read upgraded hashes, so rollback requires a pre-upgrade backup.
- Review retention and capacity for your deployment. Defaults include 185-day logs, 180-day offline-device cleanup, and 8,192 signaling connections; these are configuration defaults, not a throughput guarantee.

[Logs and upgrades](docs/OPERATIONS_EN.md) · [Authentication, recovery, capacity, retention, and backups](docs/OPERATIONS_EN.md#operations)

<a id="build"></a>

## Build from source

Use Git, a C++17 compiler, and Xmake. The release baseline is Ubuntu 22.04 on amd64 / arm64. The [build guide](docs/DEPLOYMENT_EN.md#build) includes dependency setup, existing regression tests, and image packaging; the Dockerfile packages an already compiled binary.

## Feedback and license

[Report issues](https://github.com/kunkundi/crossdesk-server/issues) with the server tag, both client versions, deployment method, and sanitized logs. CrossDesk Server uses [LGPL-3.0](LICENSE).
