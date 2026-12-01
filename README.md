# Validthru

**Self-hosted SSL/TLS certificate monitoring for public endpoints and private infrastructure.**

Validthru watches every certificate you depend on (public websites, internal
services, certificate files on servers) and tells you before anything expires,
breaks or silently changes.

![Validthru dashboard](docs/images/overview.png)

- **Public endpoints**: the server scans HTTPS, SMTP/IMAP/POP3/FTP (STARTTLS)
  and any other TLS endpoint it can reach.
- **Private certificates**: a lightweight agent (single static binary) runs on
  internal hosts, reads certificate files and scans internal endpoints, then
  reports to the server over HTTPS. The server never needs inbound access to
  your private networks.
- **Real validation**: expiry, chain of trust (including your private CAs) and
  hostname matching are evaluated and reported independently.
- **Conditional webhooks**: notify Slack, Microsoft Teams, Discord, Google Chat
  or any HTTP endpoint when certificates cross expiry thresholds, expire, become
  invalid, can't be checked, get renewed, or when an agent goes offline. Filter
  by source, labels and name patterns. Payloads are HMAC-signed and retried with
  exponential backoff.
- **Dashboard**: overview, searchable inventory, per-certificate history, and
  full management of monitors, agents and webhooks.
- **Operations-friendly**: one binary with an embedded database (SQLite, no
  CGO), health probes, structured logs, graceful
  shutdown, Docker images and hardened systemd units.

## Contents

- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Monitoring private certificates with the agent](#monitoring-private-certificates-with-the-agent)
- [Webhooks](#webhooks)
- [Configuration](#configuration)
- [Health checks](#health-checks)
- [Security](#security)
- [Development](#development)
- [Roadmap](#roadmap)

## Quick start

### Docker

```sh
docker run -d --name validthru -p 8080:8080 -v validthru-data:/data \
  -e VALIDTHRU_BASE_URL=http://localhost:8080 \
  ghcr.io/aarondennis07/validthru:latest
```

Open <http://localhost:8080>. On first visit you create the administrator
account. Or use the bundled [`docker-compose.yml`](docker-compose.yml).

### Binary

Download a release for your platform from the
[releases page](https://github.com/AaronDennis07/Validthru/releases), or build
from source (Go 1.26+):

```sh
make build
./bin/validthru -data-dir ./data
```

#### Running as a systemd service

A hardened unit is provided in
[`deploy/systemd/validthru.service`](deploy/systemd/validthru.service). It runs
`/usr/local/bin/validthru` as the `validthru` user and keeps its data in
`/var/lib/validthru` (created automatically by systemd). From the repository
root, after `make build`:

```sh
sudo install -m 0755 bin/validthru /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin validthru
sudo cp deploy/systemd/validthru.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now validthru
systemctl status validthru
```

Environment variables (such as `VALIDTHRU_BASE_URL`) go in
`/etc/validthru/validthru.env`, one `KEY=value` per line. Run
`sudo systemctl restart validthru` after changing it.

### Production checklist

1. Run behind a TLS-terminating reverse proxy (or use `-tls-cert`/`-tls-key`).
2. Set `VALIDTHRU_BASE_URL` to the public `https://` URL. It is used for links
   in notifications and enables `Secure` cookies.
3. Set `VALIDTHRU_TRUST_PROXY_HEADERS=true` only when behind a proxy, so that
   login rate limiting sees real client IPs.
4. Back up the data directory (see [Backups](#backups)).

## How it works

```
                        ┌──────────────────────────── Validthru server ───────────────────────────┐
  public endpoints  ◄───┤ scanner ──► store (SQLite) ◄── alert engine ──► webhook dispatcher ──────┼──► Slack / Teams / HTTP
  (HTTPS, SMTP…)        │                ▲                                                         │
                        │                │ HTTPS (agent token)          dashboard + REST API ◄─────┼─── browser / scripts
                        └────────────────┼─────────────────────────────────────────────────────────┘
                                         │
               ┌─────────────────────────┴──────────────┐
               │ validthru-agent (on each private host) │
               │  • reads certificate files             │
               │  • scans internal TLS endpoints        │
               │  • verifies against private CAs        │
               └────────────────────────────────────────┘
```

- **Monitors** are endpoints the server scans on a schedule (default hourly).
  A failed scan is retried once before being recorded, so transient network
  blips don't page anyone.
- **Agents** send a complete snapshot of what they see on every interval.
  Certificates that disappear from a host disappear from the dashboard.
- Each certificate gets a **status**: `ok`, `warning` (≤ 30 days), `critical`
  (≤ 7 days), `expired`, `invalid` (untrusted chain or hostname mismatch) or
  `error` (could not be retrieved). Thresholds are configurable.
- The **alert engine** evaluates webhook conditions after every observation and
  on a periodic sweep (expiry thresholds are crossed by the passage of time).
  Persistent alert state guarantees each condition is notified **once**, with a
  `recovered` event when it clears.

## Monitoring private certificates with the agent

1. In the dashboard, open **Agents → Add agent**. Copy the token it shows.
2. Install `validthru-agent` on the host and create `/etc/validthru/agent.yaml`:

   ```yaml
   server_url: https://validthru.example.com
   token: vta_...            # or token_file / VALIDTHRU_AGENT_TOKEN
   interval: 1h
   paths:
     - /etc/nginx/ssl                    # directories are scanned recursively
     - /opt/app/certs/*.crt              # globs work
   endpoints:
     - address: 10.0.0.12:8443           # internal services
       server_name: api.internal.lan
   trust:
     ca_files: [/etc/pki/internal-ca.pem]  # verify chains against private CAs
   ```

   The file must be named `agent.yaml` (not `agent.yml`): that is the path the
   systemd unit passes to `-config`.

3. Create the service user and let it read the config:

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin validthru-agent
   sudo chown -R root:validthru-agent /etc/validthru
   sudo chmod 0750 /etc/validthru && sudo chmod 0640 /etc/validthru/*
   ```

4. Check and preview as that user:

   ```sh
   sudo -u validthru-agent validthru-agent -config /etc/validthru/agent.yaml -check
   sudo -u validthru-agent validthru-agent -config /etc/validthru/agent.yaml -dry-run
   ```

5. Install the systemd unit and start it (from the repository root; for a
   release archive see [docs/agent.md](docs/agent.md#installation)):

   ```sh
   sudo cp deploy/systemd/validthru-agent.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now validthru-agent
   systemctl status validthru-agent
   ```

See [`deploy/agent.example.yaml`](deploy/agent.example.yaml) and
[docs/agent.md](docs/agent.md) for every option. The agent only reads files.
Private keys found alongside certificates are skipped and never transmitted.
Use `-once` to run from cron instead of as a daemon.

## Webhooks

Create webhooks under **Webhooks → Add webhook**. Each webhook has its own
conditions:

| Event | Fires when |
| --- | --- |
| `certificate.expiring` | days remaining cross one of the webhook's thresholds (default 30, 14, 7, 1) |
| `certificate.expired` | the certificate's `notAfter` has passed |
| `certificate.invalid` | the chain is untrusted or the hostname does not match |
| `certificate.error` | the endpoint can't be reached or the file can't be read |
| `certificate.renewed` | a different certificate replaced the previous one |
| `certificate.recovered` | a previously notified error/invalid condition cleared |
| `agent.offline` | an agent missed two reporting intervals |
| `agent.recovered` | an offline agent is reporting again |

Filters restrict a webhook to monitors or agents, to certificates carrying
specific labels (e.g. `env=prod`), and/or to names matching glob patterns
(`*.example.com, !*.staging.example.com`).

Formats: **generic JSON**, **Slack**, **Microsoft Teams** (Workflows/Adaptive
Card), **Discord** and **Google Chat**. Generic JSON requests are signed:

```
X-Validthru-Signature: t=1767225600,v1=5d4f...   # HMAC-SHA256(secret, "<t>.<body>")
```

Payload reference and signature verification examples:
[docs/webhooks.md](docs/webhooks.md).

## Configuration

Every option is a flag or a `VALIDTHRU_*` environment variable (flags win).

| Environment variable | Default | Description |
| --- | --- | --- |
| `VALIDTHRU_LISTEN` | `:8080` | listen address |
| `VALIDTHRU_DATA_DIR` | `./data` | data directory (database lives here) |
| `VALIDTHRU_DB` | `<data-dir>/validthru.db` | explicit database path |
| `VALIDTHRU_BASE_URL` | | public URL for links in notifications |
| `VALIDTHRU_TLS_CERT` / `VALIDTHRU_TLS_KEY` | | serve HTTPS directly |
| `VALIDTHRU_ADMIN_USERNAME` / `VALIDTHRU_ADMIN_PASSWORD` | `admin` / | create the first admin at startup (otherwise via the UI) |
| `VALIDTHRU_EXTRA_CA_FILE` | | extra CAs trusted when verifying monitored endpoints |
| `VALIDTHRU_SCAN_CONCURRENCY` | `10` | concurrent endpoint scans |
| `VALIDTHRU_SCAN_TIMEOUT` | `10s` | per-scan timeout |
| `VALIDTHRU_MIN_MONITOR_INTERVAL` | `1m` | smallest allowed monitor interval |
| `VALIDTHRU_WEBHOOK_WORKERS` | `4` | concurrent webhook deliveries |
| `VALIDTHRU_WEBHOOK_BLOCK_PRIVATE` | `false` | refuse webhook targets on private/loopback/link-local addresses |
| `VALIDTHRU_TRUST_PROXY_HEADERS` | `false` | honour `X-Forwarded-For` / `X-Real-IP` |
| `VALIDTHRU_SECURE_COOKIES` | `auto` | `auto` = on when base URL is https or TLS is enabled |
| `VALIDTHRU_SESSION_TTL` | `168h` | dashboard session lifetime |
| `VALIDTHRU_EVENT_RETENTION` | `365d` | certificate history retention |
| `VALIDTHRU_DELIVERY_RETENTION` | `30d` | webhook delivery log retention |
| `VALIDTHRU_SWEEP_INTERVAL` | `5m` | how often time-based conditions are re-evaluated |
| `VALIDTHRU_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `VALIDTHRU_LOG_FORMAT` | `text` | `text` or `json` |

Run `validthru -h` for the authoritative list.

### Commands

```sh
validthru                      # run the server
validthru version
validthru healthcheck          # exit 0 if /readyz is OK (used by Docker HEALTHCHECK)
validthru reset-password -db ./data/validthru.db -username admin   # offline password recovery
```

### Backups

The database is a single SQLite file in WAL mode. Back it up with
`sqlite3 validthru.db ".backup backup.db"` while running, or by copying the
data directory while the server is stopped.

## Health checks

Health endpoints: `/healthz` (liveness) and `/readyz` (database reachable).

## Security

- Passwords are hashed with bcrypt. Agent, API and session tokens are 256-bit
  random values stored only as SHA-256 hashes, and shown once at creation.
- Sessions use `HttpOnly`, `SameSite=Lax` cookies. State-changing requests
  require a custom header (CSRF protection).
- A strict Content-Security-Policy is applied. The dashboard uses no inline
  scripts or styles, and all rendered data is escaped.
- Login attempts are rate limited per client IP.
- Agent-reported data is untrusted: certificates are re-parsed and re-encoded
  server-side, payload sizes are bounded (including gzip bombs), and
  server-side labels override agent-supplied ones.
- `VALIDTHRU_WEBHOOK_BLOCK_PRIVATE=true` adds SSRF protection for webhook
  targets, checked after DNS resolution.

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Development

```sh
make test        # unit + integration tests
make race        # tests with the race detector
make lint        # gofmt, go vet, staticcheck
make run         # run the server locally with debug logging
```

The dashboard is plain HTML/CSS/JS in [`web/`](web/), embedded into the binary
with `go:embed`. No Node.js toolchain is needed. See
[CONTRIBUTING.md](CONTRIBUTING.md) and the [REST API overview](docs/api.md).

## Roadmap

- PostgreSQL storage backend for multi-instance deployments
- Kubernetes Secret discovery in the agent
- Certificate Transparency log watching for owned domains
- Email notifications
- OCSP/CRL revocation checks
- Role-based access control (read-only users)

## License

[MIT](LICENSE)
