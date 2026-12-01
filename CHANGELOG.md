# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-01

### Added

- Validthru server: dashboard, REST API, SQLite storage with migrations.
- Server-side monitors for TLS endpoints, with STARTTLS for SMTP, IMAP, POP3
  and FTP.
- `validthru-agent` for private certificates: file/directory/glob discovery,
  internal endpoint scans, private CA trust, gzip-compressed snapshot reports.
- Independent expiry, chain-of-trust and hostname validation.
- Conditional webhooks (expiring thresholds, expired, invalid, error, renewed,
  recovered, agent offline/recovered), with source/label/name filters,
  HMAC-SHA256 signatures, retries with exponential backoff, and Slack, Teams,
  Discord and Google Chat formats.
- Health/readiness probes, API tokens, multi-user login,
  offline password reset, Docker images and hardened systemd units.

[Unreleased]: https://github.com/AaronDennis07/Validthru/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/AaronDennis07/Validthru/releases/tag/v0.1.0
