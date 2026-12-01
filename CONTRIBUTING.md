# Contributing to Validthru

Thanks for your interest! Bug reports, fixes, documentation and features are
all welcome.

## Getting started

Requirements: Go 1.26+. Node.js is optional (only used by CI to syntax-check the
dashboard script).

```sh
git clone https://github.com/AaronDennis07/Validthru
cd Validthru
make test
make run      # http://localhost:8080
```

## Project layout

```
cmd/validthru          server entrypoint
cmd/validthru-agent    agent entrypoint
internal/agent         agent: config, file/endpoint collection, reporting
internal/alert         condition evaluation, de-duplication, event payloads
internal/api           agent ↔ server wire types (keep backwards compatible!)
internal/certinfo      certificate parsing and verification (shared)
internal/config        server configuration (flags + env)
internal/monitor       scheduling of server-side scans
internal/server        HTTP API, auth, dashboard hosting
internal/store         SQLite persistence and migrations
internal/tlsscan       TLS / STARTTLS endpoint scanning
internal/webhook       delivery, signing, retry, chat formats
web/                   dashboard (plain HTML/CSS/JS, embedded via go:embed)
```

## Guidelines

- **Keep dependencies minimal.** The project deliberately uses the standard
  library for HTTP and logging. Discuss new dependencies in an issue
  first.
- **Tests:** add or update tests for behaviour changes. `internal/testutil`
  generates throwaway CAs and certificates. Server tests in
  `internal/server/server_test.go` exercise the full HTTP stack, including a real
  agent.
- **Database changes:** add a new numbered file in
  `internal/store/migrations/`. Never edit a released migration.
- **Wire compatibility:** older agents must keep working with newer servers.
  Only add optional fields to `internal/api`.
- **Dashboard:** no build step and no inline scripts or styles (the CSP forbids
  them). Always render data through the `html` tagged template so it is
  escaped.
- Run `make lint` before pushing. CI runs gofmt, vet, staticcheck and the race
  detector.
- Use clear commit messages, e.g. `alert: fire expiring once per threshold`.

## Reporting bugs

Please include the Validthru version (`validthru version`), how you run it
(binary, Docker, systemd), relevant logs (`-log-level debug`) and steps to
reproduce. Security issues go through [SECURITY.md](SECURITY.md), not public
issues.
