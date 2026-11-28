# API Documentation: go-whois-server

This document is the full API reference for the `go-whois-server` service.
It is intended for frontend and backend integrators.

## Base URL

- Local: `http://127.0.0.1:8080`
- Public example: `http://<server-ip>:8080`

## Authentication

- No auth layer is built in by default.
- Access can be restricted using allow-list config (`WHOIS_ALLOW` / `-allow`).

## Content Types

- JSON responses: `application/json; charset=utf-8`
- Raw mode responses: `text/plain; charset=utf-8`

## Global Behavior

0. Target normalisation:
- Pasted URLs are accepted: the scheme (`http://`, `https://`, typos like `http:/`), credentials, port, path, query, fragment, IPv6 brackets and a trailing dot are stripped. `https://example.com/page?x=1` is looked up as `example.com`; the response's `domain` field shows the cleaned value.

1. Timeout handling:
- Upstream WHOIS/RDAP calls use shared timeout (`WHOIS_TIMEOUT`, default `10s`).

2. Caching:
- Successful lookups are cached in-memory by normalized target key.
- Cache TTL controlled by `WHOIS_CACHE_TTL` (default `15m`, often set to `24h`).
- At most `WHOIS_CACHE_MAX_ENTRIES` results are kept (default `10000`).

3. Source field:
- `source` in response is one of:
  - `whois`
  - `rdap`

4. Error model:
- Error body shape is always:
```json
{ "error": "message" }
```
- 429 responses include one extra field:
```json
{ "error": "reload is on cooldown", "retry_after_seconds": 123 }
```
  or, when `WHOIS_RATE_LIMIT` is enabled:
```json
{ "error": "rate limit exceeded", "retry_after_seconds": 9 }
```

## Endpoints

## 1) Health Check

### GET /healthz

Liveness probe endpoint.

### Response: 200
```json
{ "status": "ok" }
```

## 2) Legacy Lookup (auto-dispatch)

### GET /whois?domain=<target>[&format=raw]

Auto-detects target type and dispatches to domain/IP/ASN pipeline.

### Query Params

1. `domain` (required)
- Domain, IPv4/IPv6, or ASN (`15169` or `AS15169`).

2. `format` (optional)
- `raw` to return upstream raw WHOIS text or RDAP JSON as plain text.

### Success: 200 (JSON mode)

Returns one of the same shaped payloads as typed endpoints.

### Success: 200 (raw mode)

Returns plain text raw upstream payload.

### Possible Errors

1. 400
```json
{ "error": "missing required query param: domain" }
```

2. 400
```json
{ "error": "whois: target is empty" }
```

3. 400
```json
{ "error": "whois: target exceeds 253 characters" }
```

4. 400
```json
{ "error": "could not classify target as domain, IP, or ASN" }
```

5. 400 (target contains whitespace or control characters, e.g. `%0D%0A`)
```json
{ "error": "whois: target contains whitespace or control characters" }
```

6. 403
```json
{ "error": "forbidden" }
```

7. 404
```json
{ "error": "not found" }
```

8. 502
```json
{ "error": "upstream lookup failed" }
```

9. 504
```json
{ "error": "upstream lookup timed out" }
```

## 3) Domain Lookup

### GET /whois/domain/{domain}[?format=raw]

Performs domain lookup with WHOIS-first strategy and RDAP fallback.

### Path Params

1. `domain` (required)
- Domain name target.

### Query Params

1. `format` (optional)
- `raw` to return raw upstream response as text/plain.

### Success: 200 (JSON mode)

Example:
```json
{
  "domain": "example.com",
  "source": "whois",
  "cached": false,
  "queried_at": "2026-07-01T05:14:27Z",
  "raw": "...",
  "info": {
    "domain_name": "example.com",
    "host_ip": "172.66.147.243 (57ms)",
    "registrar": "...",
    "service_provider": "...",
    "registered_on": "...",
    "age": "...",
    "expires_on": "...",
    "updated_on": "...",
    "status": ["..."],
    "name_servers": ["..."],
    "site_view": "https://image.thum.io/get/width/300/crop/600/http://example.com"
  },
  "registrant": {
    "name": "...",
    "organization": "...",
    "street": "...",
    "city": "...",
    "state": "...",
    "postal_code": "...",
    "country": "...",
    "phone": "...",
    "email": "..."
  },
  "admin": { "...": "..." },
  "technical": { "...": "..." }
}
```

Notes:
- Fields are omitted when unavailable.
- `raw` is included in JSON response.

### Success: 200 (raw mode)
- Raw WHOIS text or raw RDAP JSON as plain text.

### Errors
- Same error model as legacy endpoint.

## 4) IP Lookup

### GET /whois/ip/{ip}[?format=raw]

IP lookup pipeline: RDAP first, WHOIS fallback.

### Path Params

1. `ip` (required)
- IPv4 or IPv6.

### Success: 200 (JSON mode)

Example:
```json
{
  "domain": "1.1.1.1",
  "source": "rdap",
  "cached": false,
  "queried_at": "2026-07-01T05:14:27Z",
  "raw": "...",
  "info": {
    "ip": "1.1.1.1",
    "decimal": "16843009",
    "hostname": "one.one.one.one.",
    "route": "1.1.1.0/24",
    "asn": "AS13335",
    "isp": "...",
    "organization": "...",
    "country": "AU",
    "address": "..."
  }
}
```

### Success: 200 (raw mode)
- Raw upstream payload text.

### Validation Error: 400
```json
{ "error": "missing ip" }
```
or
```json
{ "error": "invalid IP address" }
```

### Other Errors
- 403, 404, 502, 504 (same semantics as above)

## 5) ASN Lookup

### GET /whois/as/{asn}[?format=raw]

ASN lookup pipeline: RDAP first, WHOIS fallback.

### Path Params

1. `asn` (required)
- Accepts `15169` or `AS15169`.

### Success: 200 (JSON mode)

Example:
```json
{
  "domain": "AS15169",
  "source": "rdap",
  "cached": false,
  "queried_at": "2026-07-01T05:14:27Z",
  "raw": "...",
  "info": {
    "asn": "AS15169",
    "isp": "GOOGLE",
    "country": "US",
    "city": "Mountain View",
    "address": "1600 Amphitheatre Parkway",
    "postal_zip": "94043"
  }
}
```

### Success: 200 (raw mode)
- Raw upstream payload text.

### Validation Error: 400
```json
{ "error": "missing ASN" }
```
or
```json
{ "error": "invalid ASN (expected 15169 or AS15169)" }
```

### Other Errors
- 403, 404, 502, 504

## 6) Cache Reload API

### POST /cache/reload?domain=<name>

Forces fresh upstream fetch for a domain and writes the new value into cache.

### Query Params

1. `domain` (required)
- Domain target.

2. `target` (optional alias)
- Alias accepted when `domain` is omitted.

### Behavior

1. Domain-only:
- Non-domain targets are rejected.

2. Cooldown:
- Per-domain minimum reload interval controlled by `WHOIS_RELOAD_MIN_INTERVAL`.
- Default: `30m`.

3. Rate-limit response:
- If called too soon, returns 429 and `Retry-After` header.
- A reload that fails upstream (4xx/5xx) does not start the cooldown.

### Success: 200
```json
{
  "reloaded": true,
  "result": {
    "domain": "example.com",
    "source": "whois",
    "cached": false,
    "queried_at": "2026-07-01T05:14:27Z",
    "raw": "...",
    "info": {
      "domain_name": "example.com"
    }
  }
}
```

### Validation Error: 400
```json
{ "error": "missing required query param: domain" }
```
or
```json
{ "error": "reload supports domain targets only" }
```

### Cooldown Error: 429
Headers:
- `Retry-After: <seconds>`

Body:
```json
{
  "error": "reload is on cooldown",
  "retry_after_seconds": 1798
}
```

### Other Errors
- 403, 404, 502, 504

## Status Code Matrix

| Code | Meaning |
|---|---|
| 200 | Success |
| 400 | Request validation error |
| 403 | Blocked by allow-list |
| 404 | Upstream confirmed target not found |
| 429 | Reload cooldown active, or per-client rate limit exceeded (if enabled) |
| 502 | Upstream lookup failed |
| 504 | Upstream timeout/cancel |

## Frontend Integration Notes

1. Error handling:
- Always read `error` key for non-2xx.
- For 429, read `retry_after_seconds` and/or `Retry-After` header.

2. Cache awareness:
- `cached` tells whether response came from cache.
- Reload endpoint always returns refreshed result with `cached: false`.

3. Raw mode:
- `format=raw` changes response content-type to plain text.
- Avoid calling `response.json()` in raw mode.

4. Allow-list and proxies:
- By default the server matches `r.RemoteAddr` only and ignores `X-Forwarded-For`.
- Behind a proxy/load balancer, set `WHOIS_TRUSTED_PROXIES` to its address(es) so the
  allow-list sees the real client from `X-Forwarded-For`, or enforce IP restrictions at the proxy.
- If the PHP frontend is the only caller, allow-listing the PHP server's IP is enough;
  no proxy setting is needed.

## Configuration Reference

The server supports both flags and environment variables. It auto-loads local `.env` if present.

| Flag | Env var | Default | Purpose |
|---|---|---|---|
| `-addr` | `WHOIS_ADDR` | `:8080` | Bind address/port |
| `-timeout` | `WHOIS_TIMEOUT` | `10s` | Upstream lookup timeout |
| `-cache-ttl` | `WHOIS_CACHE_TTL` | `15m` | In-memory cache TTL |
| `-reload-min-interval` | `WHOIS_RELOAD_MIN_INTERVAL` | `30m` | Per-domain reload cooldown |
| `-allow` | `WHOIS_ALLOW` | empty | IP/CIDR allow-list for protected routes |
| `-disable-cache` | n/a | `false` | Disable in-memory cache |
| `-cache-max-entries` | `WHOIS_CACHE_MAX_ENTRIES` | `10000` | Max cached results (`0` = unbounded) |
| `-rate-limit` | `WHOIS_RATE_LIMIT` | `0` (off) | Per-client requests/minute; excess gets `429` + `Retry-After` |
| `-rate-burst` | `WHOIS_RATE_BURST` | `10` | Burst size for `-rate-limit` |
| `-trusted-proxies` | `WHOIS_TRUSTED_PROXIES` | empty | Proxies whose `X-Forwarded-For` is trusted for allow-list/rate limit |

### Example .env

```env
WHOIS_ADDR=:8080
WHOIS_TIMEOUT=10s
WHOIS_CACHE_TTL=24h
WHOIS_RELOAD_MIN_INTERVAL=30m
WHOIS_ALLOW=
```

## Quick Test Commands

```bash
# Health
curl -s http://127.0.0.1:8080/healthz

# Domain
curl -s 'http://127.0.0.1:8080/whois/domain/example.com' | jq 'del(.raw)'

# Legacy
curl -s 'http://127.0.0.1:8080/whois?domain=example.com' | jq 'del(.raw)'

# IP
curl -s 'http://127.0.0.1:8080/whois/ip/1.1.1.1' | jq 'del(.raw)'

# ASN
curl -s 'http://127.0.0.1:8080/whois/as/AS15169' | jq 'del(.raw)'

# Reload
curl -s -X POST 'http://127.0.0.1:8080/cache/reload?domain=example.com' | jq
```
