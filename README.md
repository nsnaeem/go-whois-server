# go-whois-server

A small HTTP API server that performs lookups for any TLD, IPv4/IPv6
address, or ASN. It tries WHOIS first and falls back to RDAP for
RDAP-only TLDs (e.g. `.info`, `.app`, `.dev`). Returns the raw upstream
response plus a structured parsed view, with an in-memory TTL cache to
keep upstream servers happy.

Built on top of:

- [github.com/likexian/whois](https://pkg.go.dev/github.com/likexian/whois) — WHOIS transport with referral-based server discovery
- [github.com/likexian/whois-parser](https://pkg.go.dev/github.com/likexian/whois-parser) — WHOIS text → structured fields
- [github.com/openrdap/rdap](https://pkg.go.dev/github.com/openrdap/rdap) — RDAP transport with IANA bootstrap

## Build and run

```bash
go build -o go-whois-server .
./go-whois-server -addr :8080
```

To run it as a systemd service on a VPS, and deploy with GitHub Actions or
`deploy/deploy.sh`, see [deploy/README.md](deploy/README.md).

### Configuration

All settings can be set via flags or matching environment variables.
The server also auto-loads a local `.env` file (if present) before parsing
flags. Existing process environment variables still take precedence.

| Flag | Env var | Default | Description |
|---|---|---|---|
| `-addr` | `WHOIS_ADDR` | `:8080` | HTTP listen address |
| `-timeout` | `WHOIS_TIMEOUT` | `10s` | Upstream timeout (shared by WHOIS and RDAP) |
| `-cache-ttl` | `WHOIS_CACHE_TTL` | `15m` | TTL for cached responses |
| `-reload-min-interval` | `WHOIS_RELOAD_MIN_INTERVAL` | `30m` | Minimum interval between forced reloads per domain |
| `-allow` | `WHOIS_ALLOW` | _(empty)_ | Comma-separated allow-list of IPs / CIDRs for `/whois` (see [Access control](#access-control)) |
| `-disable-cache` | _(flag only)_ | `false` | Disable the in-memory cache |
| `-cache-max-entries` | `WHOIS_CACHE_MAX_ENTRIES` | `10000` | Maximum cached results; one arbitrary entry is evicted when full (`0` = unbounded) |
| `-rate-limit` | `WHOIS_RATE_LIMIT` | `0` (off) | Per-client requests per minute on `/whois*` and `/cache/reload` |
| `-rate-burst` | `WHOIS_RATE_BURST` | `10` | Per-client burst size for `-rate-limit` |
| `-trusted-proxies` | `WHOIS_TRUSTED_PROXIES` | _(empty)_ | IPs / CIDRs of reverse proxies whose `X-Forwarded-For` is trusted |

Example `.env`:

```env
WHOIS_ADDR=:8080
WHOIS_TIMEOUT=10s
WHOIS_CACHE_TTL=24h
WHOIS_RELOAD_MIN_INTERVAL=30m
WHOIS_ALLOW=
```

## API

### `GET /healthz`

Liveness check.

```bash
$ curl -s http://localhost:8080/healthz
{"status":"ok"}
```

### `POST /cache/reload?domain=<name>`

Forces a fresh upstream lookup for a domain and updates the in-memory cache
immediately, instead of waiting for `cache-ttl` expiry.

- Supports domain targets only.
- Enforces a per-domain cooldown using `-reload-min-interval` (default `30m`).
- Returns `429` with `Retry-After` when called too soon for the same domain.
- A reload that fails upstream does not start the cooldown, so it can be retried right away.

```bash
$ curl -s -X POST 'http://localhost:8080/cache/reload?domain=example.com' | jq
{
  "reloaded": true,
  "result": {
    "domain": "example.com",
    "source": "whois",
    "cached": false,
    "queried_at": "2026-07-01T00:00:00Z",
    "raw": "...",
    "info": {
      "domain_name": "example.com"
    }
  }
}
```

### Path-based lookup routes

The service exposes three typed paths. Each returns a curated JSON view
shaped for its target type. Every field is `omitempty` — fields are
absent when the upstream didn't provide them.

| Path | Example | Returns |
|---|---|---|
| `GET /whois/domain/{name}` | `/whois/domain/example.com` | Domain-shaped view (`info`/`registrant`/`admin`/`technical`) |
| `GET /whois/ip/{addr}` | `/whois/ip/1.1.1.1` | IP-shaped view |
| `GET /whois/as/{asn}` | `/whois/as/AS15169` | ASN-shaped view |

All three accept an optional `?format=raw` to return the verbatim
upstream response (WHOIS text or RDAP JSON) as `text/plain`.

The original `GET /whois?domain=<target>` is also still supported for
backward compatibility. The handler auto-detects the target type and
dispatches to the same internal pipeline as the typed routes.

All lookup routes and `/cache/reload` accept pasted URLs: `https://example.com/page?x=1`,
`example.com/`, `http:/example.com` and `[2001:db8::1]:443` are reduced to the bare
domain or IP before the lookup.

#### Example: domain source (`/whois/domain/example.com`)

```bash
$ curl -s 'http://localhost:8080/whois/domain/example.com' | jq 'del(.raw)'
{
  "domain": "example.com",
  "source": "whois",
  "cached": false,
  "queried_at": "2026-07-01T04:45:02.20914099Z",
  "info": {
    "domain_name": "example.com",
    "host_ip": "172.66.147.243 (57ms)",
    "registrar": "RESERVED-Internet Assigned Numbers Authority",
    "registered_on": "1995-08-14T04:00:00Z",
    "age": "30.9 Years",
    "expires_on": "2026-08-13T04:00:00Z",
    "updated_on": "2026-01-16T18:26:50Z",
    "status": [
      "clientDeleteProhibited",
      "clientTransferProhibited",
      "clientUpdateProhibited"
    ],
    "name_servers": [
      "elliott.ns.cloudflare.com",
      "hera.ns.cloudflare.com"
    ],
    "site_view": "https://image.thum.io/get/width/300/crop/600/http://example.com"
  }
```

Field notes:

- **`host_ip`** — derived: the server resolves the domain's A/AAAA record (max 2s, IPv4 preferred when both exist). Empty for IP/ASN targets.
- **`site_view`** — derived: a thumbnail URL composed as `https://image.thum.io/get/width/300/crop/600/http://<domain>`. Empty for IP/ASN targets.
- **`age`** — derived: `time.Since(registered_on)` formatted as `"X.Y Years"`.
- **`service_provider`** — falls back to `registrant.organization` when the upstream WHOIS doesn't break it out separately.
- **`state`** — the WHOIS `Province` field is renamed for the public API.
- **`raw`** — the upstream WHOIS text (or RDAP JSON) verbatim, for callers who want to parse it themselves.

For RDAP sources (used as fallback for RDAP-only TLDs like `.info`,
`.app`, `.dev`), dates come from the domain's `events` array
(`registration` / `expiration` / `last changed`), and `registrant` /
`admin` / `technical` come from `entities` filtered by role.

#### Example: IP source (`/whois/ip/1.1.1.1`)

```bash
$ curl -s 'http://localhost:8080/whois/ip/1.1.1.1' | jq 'del(.raw)'
{
  "domain": "1.1.1.1",
  "source": "rdap",
  "cached": false,
  "queried_at": "2026-06-28T13:37:36Z",
  "info": {
    "ip": "1.1.1.1",
    "decimal": "16843009",
    "hostname": "one.one.one.one.",
    "route": "1.1.1.0/24",
    "asn": "AS13335",
    "isp": "APNICRANDNET Infrastructure Contact",
    "organization": "APNIC Research and Development",
    "country": "AU"
  }
}
```

Field notes:

- **`ip`** — the query target echoed back.
- **`decimal`** — IPv4 only, formatted as a uint32 decimal string (`1.1.1.1` → `16843009`). Empty for IPv6.
- **`hostname`** — derived: reverse-DNS PTR lookup, capped at 2s. Empty when no PTR record exists.
- **`route`** — RDAP `StartAddress`/`EndAddress` collapsed to a CIDR (a single address gets `/32` or `/128`). IPv4 ranges that aren't exactly one CIDR block, and IPv6 ranges that aren't already a CIDR, fall back to the raw `lo - hi` form.
- **`asn`** — extracted from RDAP `remarks[*].description` (some registries put the origin AS in a free-text remark like `"Routed globally by AS13335/Cloudflare"`).
- **`isp`** / **`organization`** — pulled from RDAP entities (`registrant` role → organization, others → ISP).

When RDAP isn't available the handler falls back to a regex parser
(`internal/whoisparse`) over the raw WHOIS text. The parser recognises
the common APNIC/RIPE/ARIN/AFRINIC/LACNIC shapes.

#### Example: ASN source (`/whois/as/AS15169`)

```bash
$ curl -s 'http://localhost:8080/whois/as/AS15169' | jq 'del(.raw)'
{
  "domain": "AS15169",
  "source": "rdap",
  "cached": false,
  "queried_at": "2026-06-28T13:39:56Z",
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

Both `15169` and `AS15169` are accepted; the response normalises to `AS15169`.

For ASN responses that fall back to WHOIS, `city`/`address`/`postal_zip` come from ARIN's `City` / `Address` / `PostalCode` fields; RIPE's `address:` lines fill `address`.

#### Example: raw response

```bash
$ curl -s 'http://localhost:8080/whois?domain=example.com&format=raw'
Domain Name: EXAMPLE.COM
   Registry Domain ID: 2336799_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.iana.org
   ...

$ curl -s 'http://localhost:8080/whois?domain=iana.info&format=raw'
{
  "objectClassName": "domain",
  "ldhName": "iana.info",
  ...
}
```

#### Status codes

| Code | Meaning |
|---|---|
| `200` | OK — body has raw text, parsed view (WHOIS) or rdap object, `source`, `cached`, and `queried_at` |
| `400` | Missing/empty `domain`, target over 253 characters, or target containing whitespace/control characters |
| `403` | Client IP not in the `-allow` list (only when allow-list is configured) |
| `404` | Both WHOIS and RDAP confirm the domain is not registered |
| `429` | Reload request is on cooldown (`POST /cache/reload`), or the per-client rate limit was exceeded (only when `-rate-limit` is set) |
| `502` | Upstream transport failure (network error, no server found, etc.) |
| `504` | Upstream lookup timed out or client disconnected |

#### Caching

Successful lookups are cached in-process for `cache-ttl` (default 15 minutes)
keyed by the trimmed, lowercased target. The response includes a `"cached": true|false`
field so callers can tell when a result was served from cache. RDAP and WHOIS
results share the same cache.

The cache holds at most `-cache-max-entries` results (default 10000); when it is
full, adding a new target evicts one arbitrary entry. Concurrent requests for the
same uncached target share a single upstream lookup.

## Any TLD?

Yes — but the path varies:

- **TLDs with a working WHOIS server** (`.com`, `.net`, `.org`, `.io`, `.uk`, `.de`, `.jp`, …): queried via `likexian/whois`. The parser produces a `whoisparser.WhoisInfo` in the `parsed` field.
- **RDAP-only TLDs** (`.info`, `.app`, `.dev`, `.digital`, plus hundreds of branded gTLDs operated by Identity Digital): the WHOIS query returns `ErrWhoisServerNotFound` (because IANA's `whois:` referral line for these TLDs is empty), and the server transparently retries with RDAP via the IANA bootstrap registry. The response carries the RDAP JSON in the `rdap` field.

```bash
$ for d in example.com example.io example.ai example.uk cloudflare.com iana.info akamai.info; do
    echo "=== $d ==="
    curl -s "http://localhost:8080/whois?domain=$d" | jq -r '"  source=" + .source, "  registrar=" + (.parsed.registrar.name // .rdap.Status[0] // "?")'
  done
=== example.com ===
  source=whois
  registrar=RESERVED-Internet Assigned Numbers Authority
=== example.io ===
  source=whois
  registrar=NameCheap, Inc.
=== example.ai ===
  source=whois
  registrar=GoDaddy.com, LLC
=== example.uk ===
  source=whois
  registrar=No registrar listed.  This domain is registered directly with Nominet.
=== cloudflare.com ===
  source=whois
  registrar=Cloudflare, Inc.
=== iana.info ===
  source=rdap
  registrar=client transfer prohibited
=== akamai.info ===
  source=rdap
  registrar=client transfer prohibited
```

For IPv4/IPv6/ASN targets, RDAP is not attempted (those query types go
straight to WHOIS via the corresponding ARIN/RIPE/APNIC/LACNIC/AFRINIC
servers).

## Access control

`/whois` can be gated by an allow-list of client IPs. `/healthz` is
always reachable so load balancers and uptime monitors can still
probe the server.

```bash
# Single IP
./go-whois-server -allow 203.0.113.42

# IP + CIDR
./go-whois-server -allow "127.0.0.1,10.0.0.0/8,::1"

# IPv6 + mixed
WHOIS_ALLOW="192.168.1.0/24,2001:db8::/32" ./go-whois-server
```

Rules:

- **Empty `-allow`** (the default) leaves the server unrestricted.
- Tokens may be exact IPs (`1.2.3.4`, `::1`) or CIDR blocks (`10.0.0.0/8`, `2001:db8::/32`).
- Whitespace around tokens is trimmed; empty tokens are skipped.
- **Misconfig fails fast**: an invalid IP or CIDR causes the server to exit on startup rather than silently allowing everything.
- By default the source of truth is `r.RemoteAddr`; `X-Forwarded-For` is ignored. Behind nginx/Caddy/Cloudflare, either set `-trusted-proxies` (see [Rate limiting and reverse proxies](#rate-limiting-and-reverse-proxies)) or enforce the allow-list at the proxy.
- IPv4-mapped IPv6 addresses (e.g. `::ffff:127.0.0.1` from a dual-stack listener) are normalised so a plain `127.0.0.1` entry still matches.

A denied request returns `403 Forbidden` with `{"error": "forbidden"}`.


### Rate limiting and reverse proxies

`-rate-limit N` allows each client N requests per minute (bursts up to
`-rate-burst`) on the lookup and reload routes; excess requests get
`429` with a `Retry-After` header. IPv6 clients are grouped by `/64`.
`/healthz` is never limited.

By default the client is the TCP peer address. Behind nginx or another
proxy that means every request appears to come from the proxy, so the
allow-list and rate limiter would treat all users as one client. Set
`-trusted-proxies` to the proxy's address(es); for requests from those
peers the client is taken from `X-Forwarded-For`, read right-to-left,
skipping trusted hops. Entries a client adds itself are ignored.

```bash
./go-whois-server -trusted-proxies 127.0.0.1 -rate-limit 60 -allow 203.0.113.0/24
```

### Outbound connections

Registry records decide where lookups go next: WHOIS referrals
(`Registrar WHOIS Server:`, `ReferralServer:`) and RDAP redirects. To
stop a hostile record from pointing the server at its own network, all
WHOIS, RDAP and bootstrap connections go to public addresses only.
Loopback, private, link-local, CGNAT and reserved ranges are refused,
including cloud metadata at `169.254.169.254`. The check runs on the
resolved address at connect time, so host names that resolve inward are
refused too. A refused referral is skipped and the registry's own record
is still returned. Replies are capped at 1 MB for WHOIS and 4 MB for RDAP.

## Development

```bash
go vet ./...
go test ./... -race -count=1
```

Tests use fake `whoispkg.Looker` and `rdappkg.Looker` so no network access
is required.

## Project layout

```
.
├── go.mod
├── main.go                       # entrypoint
├── cmd/serve.go                  # flags, .env loading, graceful shutdown
├── internal/
│   ├── cache/ttl.go              # generic TTL cache: entry cap, shared concurrent misses
│   ├── whois/client.go           # likexian/whois wrapper with context support
│   ├── netguard/                 # outbound guard: public addresses only, reply size caps
│   ├── rdap/rdap.go              # openrdap/rdap wrapper: domain + IP + ASN queries
│   ├── whoisparse/               # regex fallback for IP/ASN WHOIS text
│   ├── dnslookup/                # forward (A/AAAA) + reverse (PTR) DNS lookups
│   ├── iprange/iprange.go        # -allow / -trusted-proxies parser and matcher
│   ├── view/                     # CachedResult → flat JSON view (domain / IP / ASN)
│   └── server/
│       ├── handlers.go           # HTTP handlers + LookupService (WHOIS↔RDAP fallback)
│       ├── clientip.go           # client address (honours -trusted-proxies)
│       └── ratelimit.go          # optional per-client token bucket (-rate-limit)
├── deploy/                       # systemd unit, server setup + manual deploy scripts
├── .github/workflows/deploy.yml  # CI: test, build, deploy on push to main
└── README.md
```

## Limitations and future work

- **No persistent cache.** Single-instance only. The `cache.Cache` type
  abstracts storage, so a Redis-backed implementation can be a drop-in
  replacement for the in-process one.
- **No auth / API key.** Add before exposing publicly.
- **No rate limiting per upstream.** Some RDAP/WHOIS servers enforce rate
  limits; for production use, add per-server throttling.

## Sources

- [github.com/likexian/whois on pkg.go.dev](https://pkg.go.dev/github.com/likexian/whois)
- [github.com/likexian/whois-parser on pkg.go.dev](https://pkg.go.dev/github.com/likexian/whois-parser)
- [github.com/openrdap/rdap on pkg.go.dev](https://pkg.go.dev/github.com/openrdap/rdap)
- [IANA RDAP bootstrap registry](https://data.iana.org/rdap/dns.json)
- [RFC 3912 — WHOIS Protocol Specification](https://datatracker.ietf.org/doc/html/rfc3912)
- [RFC 7483 — JSON Responses for the Registration Data Access Protocol (RDAP)](https://datatracker.ietf.org/doc/html/rfc7483)


<!-- // Command go-whois-server exposes a small HTTP API for WHOIS lookups across
// any TLD, IP range, or ASN.
//
// Configuration is via flags or matching WHOIS_* environment variables:
//
//	-addr        WHOIS_ADDR        (default ":8080")
//	-timeout     WHOIS_TIMEOUT     (default 10s)
//	-cache-ttl   WHOIS_CACHE_TTL   (default 15m)
//	-allow       WHOIS_ALLOW       (default "" — no restriction)
//	-disable-cache                  (flag only; default false)
//
// Example:
//
//	go run . -addr :8080
//	curl 'http://localhost:8080/whois/domain/example.com'
//	curl 'http://localhost:8080/whois/ip/1.1.1.1'
//	curl 'http://localhost:8080/whois/as/AS15169' -->