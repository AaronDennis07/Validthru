# Agent

`validthru-agent` is a single static binary (about 7 MB, no dependencies) that
discovers certificates where the server can't see them: files on disk, and TLS
endpoints on private networks. It pushes reports to the server over HTTPS, so
only outbound connectivity from the agent is required.

## Installation

```sh
# Linux, from a release archive
tar xzf validthru-agent_*_linux_amd64.tar.gz
sudo install -m 0755 validthru-agent /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin validthru-agent
sudo mkdir -p /etc/validthru
sudo cp deploy/agent.example.yaml /etc/validthru/agent.yaml   # then edit
echo 'vta_...' | sudo tee /etc/validthru/agent.token >/dev/null
sudo chown -R root:validthru-agent /etc/validthru
sudo chmod 0750 /etc/validthru && sudo chmod 0640 /etc/validthru/*
sudo -u validthru-agent validthru-agent -check              # validate the config
sudo cp deploy/systemd/validthru-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now validthru-agent
```

Building from source instead? Run `make build` and use the files from the
repository: `bin/validthru-agent`, `deploy/agent.example.yaml` and
`deploy/systemd/validthru-agent.service`.

The config file must be `/etc/validthru/agent.yaml` (not `.yml`), because that is
the path the unit passes to `-config`. If `systemctl` reports
`Unit validthru-agent.service does not exist`, the unit file hasn't been copied
to `/etc/systemd/system/` yet (or `daemon-reload` wasn't run).

Give the `validthru-agent` user read access to your certificate files (for
example `setfacl -R -m u:validthru-agent:rX /etc/nginx/ssl`). Certificates are
usually world-readable already. Private keys don't need to be readable, because
the agent never uses them.

Docker:

```sh
docker run -d --name validthru-agent --restart unless-stopped \
  -v /etc/validthru/agent.yaml:/etc/validthru/agent.yaml:ro \
  -v /etc/nginx/ssl:/etc/nginx/ssl:ro \
  ghcr.io/aarondennis07/validthru-agent:latest
```

## Command line

| Flag | Description |
| --- | --- |
| `-config PATH` | config file (default `/etc/validthru/agent.yaml`, env `VALIDTHRU_AGENT_CONFIG`) |
| `-check` | validate configuration and exit |
| `-dry-run` | collect and print what would be reported, without sending |
| `-once` | report once and exit (for cron or systemd timers) |
| `-log-level`, `-log-format` | `debug`/`info`/`warn`/`error`; `text`/`json` |
| `-version` | print version |

The environment variables `VALIDTHRU_SERVER_URL` and `VALIDTHRU_AGENT_TOKEN`
override the file, which is convenient in containers.

## Configuration reference

```yaml
server_url: https://validthru.example.com   # required
token: vta_...                              # or token_file, or VALIDTHRU_AGENT_TOKEN
token_file: /etc/validthru/agent.token
interval: 1h                                # >= 1m
scan_timeout: 10s
labels: { env: prod }                       # merged into every certificate

server_tls:                                 # connection to the Validthru server
  ca_file: /etc/validthru/server-ca.pem
  insecure_skip_verify: false

trust:                                      # verification of discovered certificates
  system_roots: true
  ca_files: [/etc/pki/internal-ca.pem]

paths:
  - /etc/ssl/site.pem                       # shorthand: a file, directory or glob
  - path: /etc/nginx/ssl                    # full form
    recursive: true                         # directories only (default true)
    include: ["*.pem", "*.crt"]             # filename globs (default: *.pem *.crt *.cer *.cert *.der)
    exclude: ["*-old.pem"]
    all_certs: false                        # report every cert in a bundle as file#1, file#2, …
    verify: false                           # verify file chains against trust (default false)
    labels: { app: web }

endpoints:
  - 10.0.0.5:8443                           # shorthand: host:port (port defaults to the protocol's)
  - address: ldap.corp.lan:636
    server_name: ldap.corp.lan              # SNI and the hostname to verify
    protocol: tls                           # tls, smtp, imap, pop3, ftp (STARTTLS)
    labels: { app: ldap }
```

Unknown keys are rejected, so typos are caught by `-check`.

### Files

- PEM (including bundles) and DER are supported. The first certificate in a
  file is treated as the leaf and the rest as its chain.
- Inside directories and globs, files that contain no certificate (private
  keys, CSRs) are skipped silently. A file listed explicitly that is missing,
  unreadable or contains no certificate is reported as an **error**, so a
  deleted certificate gets noticed.
- Symlinked files are followed (e.g. `/etc/letsencrypt/live`); symlinked
  directories are not, to avoid loops.
- File chain verification is **off by default**. Many deployments store the
  leaf alone (e.g. certbot's `cert.pem`), which would otherwise be flagged as
  untrusted. Enable `verify: true` where files contain full chains, and add
  your private roots to `trust.ca_files`.

### Endpoints

Endpoint scans verify the chain (system roots plus `trust.ca_files`) and the
hostname (`server_name` or the address host), exactly like server-side
monitors.

## Behaviour

- Each report is a full snapshot. Certificates no longer found are removed from
  the dashboard on the next report.
- The agent reports every `interval` (with a little jitter). Failed reports
  retry with exponential backoff (15s up to the interval). A rejected token is
  logged clearly.
- The server marks an agent **offline** when it misses two intervals plus five
  minutes (at least 15 minutes) and fires `agent.offline`.
- Reports are gzip-compressed. A report may contain up to 5,000 certificates.
