# REST API

All endpoints are under `/api/v1` and exchange JSON. Authenticate scripts with
an API token from **Settings → API tokens**:

```sh
curl -H "Authorization: Bearer vtk_..." https://validthru.example.com/api/v1/certificates?status=critical,expired
```

Errors use the shape `{"error": "...", "fields": {"field": "message"}}`.
Validation failures return `422`.

## Certificates

| Method & path | Description |
| --- | --- |
| `GET /certificates` | list. Query: `status` (comma list of `ok,warning,critical,expired,invalid,error`), `source` (`monitor`/`agent`), `source_id`, `label` (`key=value`), `q` (search), `limit` (≤ 1000), `offset` |
| `GET /certificates/{id}` | details, PEM chain and history |
| `GET /certificates/{id}/pem` | download the PEM chain |
| `GET /overview` | dashboard summary |

## Monitors

| Method & path | Description |
| --- | --- |
| `GET /monitors` | list (with the current certificate) |
| `POST /monitors` | create: `{"target": "https://example.com"}` or `{"host", "port", "server_name", "protocol", "interval_seconds", "enabled", "labels"}` |
| `POST /monitors/bulk` | `{"targets": ["a.com", "b.com:8443"], "interval_seconds": 3600, "labels": {}}` |
| `GET/PUT/DELETE /monitors/{id}` | read / replace / delete |
| `POST /monitors/{id}/scan` | scan now; returns the certificate |

## Agents

| Method & path | Description |
| --- | --- |
| `GET /agents` | list |
| `POST /agents` | `{"name", "labels"}`. The response includes the token (shown once) |
| `PUT/DELETE /agents/{id}` | update name/labels / delete with its certificates |
| `POST /agents/{id}/rotate-token` | issue a new token (the old one stops working) |
| `POST /agent/report` | agent ingestion (agent token auth; see `internal/api`) |

## Webhooks

| Method & path | Description |
| --- | --- |
| `GET /webhooks` | list (secrets and header values redacted) |
| `POST /webhooks` | create: `{"name", "url", "format", "secret", "headers", "enabled", "events", "expiry_thresholds", "filter_source", "filter_labels", "filter_match"}`. A secret is generated if omitted |
| `GET/PUT/DELETE /webhooks/{id}` | read (includes secret) / replace / delete. On `PUT`, omit `secret` to keep it |
| `POST /webhooks/{id}/test` | send a test event synchronously |
| `GET /deliveries?webhook_id=&limit=` | delivery log |
| `GET /deliveries/{id}` | delivery including payload |
| `POST /deliveries/{id}/retry` | redeliver |

## Administration

| Method & path | Description |
| --- | --- |
| `GET/PUT /settings` | `{"warning_days": 30, "critical_days": 7}` |
| `GET/POST /users`, `DELETE /users/{id}` | user management |
| `GET/POST /tokens`, `DELETE /tokens/{id}` | API tokens |
| `GET /meta` | version, supported events, formats and protocols |
