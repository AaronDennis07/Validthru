# Webhooks

Validthru sends an HTTP `POST` to each webhook whose conditions match an
event. Each condition is notified **once**. A webhook is told again only after
the condition clears and recurs, or for a new certificate.

## Delivery

| Header | Value |
| --- | --- |
| `Content-Type` | `application/json` |
| `User-Agent` | `Validthru-Webhook/<version>` |
| `X-Validthru-Event` | event type, e.g. `certificate.expiring` |
| `X-Validthru-Delivery` | unique event id (`evt_…`), stable across retries; use it to de-duplicate |
| `X-Validthru-Timestamp` | Unix time the attempt was signed |
| `X-Validthru-Signature` | `t=<timestamp>,v1=<hex HMAC-SHA256>` (when a secret is set) |

- Any `2xx` response is success. Redirects are not followed.
- `408`, `425`, `429` and `5xx` responses and network errors are retried
  after 30s, 2m, 10m, 30m, 1h, 2h and 4h (8 attempts in total). `Retry-After`
  is honoured, up to one hour.
- Other `4xx` responses fail immediately (the request will not succeed by
  retrying).
- Every attempt is recorded in **Webhooks → Delivery log**, where failed
  deliveries can be redelivered.

## Generic JSON payload

```json
{
  "id": "evt_6f1c2b9d0e8a4c7b1a2d3e4f",
  "type": "certificate.expiring",
  "severity": "warning",
  "summary": "Certificate for shop.example.com expires in 13 days (2027-01-11 09:00 UTC)",
  "occurred_at": "2026-12-29T09:00:00Z",
  "certificate": {
    "id": 42,
    "name": "shop.example.com",
    "subject_cn": "shop.example.com",
    "sans": ["shop.example.com", "www.shop.example.com"],
    "issuer": "R11 (Let's Encrypt)",
    "serial": "04:A3:…",
    "fingerprint_sha256": "9f86d08…",
    "not_before": "2026-10-13T09:00:00Z",
    "not_after": "2027-01-11T09:00:00Z",
    "days_remaining": 13,
    "status": "warning",
    "location": "shop.example.com:443",
    "source_kind": "monitor",
    "source_id": 7,
    "source_name": "Shop",
    "labels": { "env": "prod" },
    "url": "https://validthru.example.com/#/certificates/42"
  },
  "data": { "threshold_days": 14 }
}
```

`severity` is one of `info`, `warning`, `critical` or `resolved`, which makes
routing easy (for example, page on `critical` only).

Event-specific `data`:

| Event | `data` fields |
| --- | --- |
| `certificate.expiring` | `threshold_days` |
| `certificate.invalid` | `reason` |
| `certificate.error` | `error` |
| `certificate.renewed` | `previous_fingerprint_sha256`, `previous_not_after` |
| `certificate.recovered` | `resolved` (`error` or `invalid`) |

Agent events (`agent.offline`, `agent.recovered`) carry an `agent` object
(`id`, `name`, `hostname`, `last_seen_at`, `labels`, `url`) instead of
`certificate`.

The **Send test** button delivers an event of type `test`.

## Verifying signatures

Compute `HMAC-SHA256(secret, "<t>.<raw body>")` and compare it in constant
time with `v1`. Reject requests whose timestamp is more than a few minutes old
to prevent replay.

### Go

```go
func verify(r *http.Request, body []byte, secret string) bool {
	var ts, sig string
	for _, part := range strings.Split(r.Header.Get("X-Validthru-Signature"), ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sig = v
		}
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || math.Abs(float64(time.Now().Unix()-t)) > 300 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + string(body)))
	return hmac.Equal([]byte(sig), []byte(hex.EncodeToString(mac.Sum(nil))))
}
```

### Python

```python
import hashlib, hmac, time

def verify(headers, body: bytes, secret: str) -> bool:
    parts = dict(p.split("=", 1) for p in headers["X-Validthru-Signature"].split(","))
    if abs(time.time() - int(parts["t"])) > 300:
        return False
    expected = hmac.new(secret.encode(), f'{parts["t"]}.'.encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts["v1"])
```

### Node.js

```js
import { createHmac, timingSafeEqual } from "node:crypto";

export function verify(headers, rawBody, secret) {
  const parts = Object.fromEntries(headers["x-validthru-signature"].split(",").map((p) => p.split("=", 2)));
  if (Math.abs(Date.now() / 1000 - Number(parts.t)) > 300) return false;
  const expected = createHmac("sha256", secret).update(`${parts.t}.`).update(rawBody).digest("hex");
  return expected.length === parts.v1.length && timingSafeEqual(Buffer.from(expected), Buffer.from(parts.v1));
}
```

## Chat formats

Slack, Discord, Microsoft Teams and Google Chat webhooks receive a formatted
message built from the same event (title, summary, key facts and a link to the
dashboard). Paste the incoming-webhook URL from the respective service:

- **Slack**: *Incoming Webhooks* app → `https://hooks.slack.com/services/…`
- **Microsoft Teams**: *Workflows* → "Post to a channel when a webhook request
  is received" (Adaptive Card payload).
- **Discord**: Channel settings → Integrations → Webhooks.
- **Google Chat**: Space → Apps & integrations → Webhooks.

Signatures are also sent for chat formats when a secret is set. Those services
ignore them.
