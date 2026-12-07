# Security and deployment

[Back to README](../README.md)

dnscacher is a forwarder, not a recursive resolver.  It accepts queries from
clients, forwards cache misses to configured upstreams, and applies local policy.
This document describes the controls that limit abuse and the residual risks
that remain.  It is a deployment guide, not a formal security certification.

## Threat model

The controls below assume:

- Client source addresses are not authenticated.  UDP source addresses can be
  spoofed; DoT/DoQ/DoH clients are authenticated only if your network or TLS
  client authentication provides that.
- An upstream may be compromised, buggy, or return unrelated records.
- The host may be exposed to volumetric floods and to malformed DNS traffic.
- Local configuration, certificate keys and cache snapshots are trusted.  Protect
  their file permissions.

Application-level limits cannot stop a volumetric attack.  Use a firewall,
provider DDoS protection and OS-level connection limits for internet-facing
deployments.

## Client access control

`[server.access]` filters by source address before any protocol work:

```toml
[server.access]
allow = [ "10.0.0.0/8", "2001:db8::/32" ]
deny = [ "10.9.0.0/16" ]
```

- `deny` wins over `allow`.
- A non-empty `allow` list permits only matching addresses.
- An empty `allow` list permits everything not denied.
- Matching is IPv4/IPv6 CIDR, not hostname or TLS identity.

Use this on a LAN resolver that should only serve local networks.  On a public
listener, an allowlist is usually impractical; combine rate limits, firewalls
and monitoring instead.

## Rate limiting and amplification

### Per-client query limit

`[server.rate_limit]` is a token bucket keyed by client IP:

```toml
[server.rate_limit]
qps = 20
burst = 40
max_clients = 65_536
global_qps = 10
global_burst = 20
```

- `qps` is the sustained query rate; `0` disables the limiter.
- `burst` defaults to `qps`.
- Once `max_clients` per-client buckets exist, new addresses share the
  `global_qps`/`global_burst` fallback bucket.  Existing buckets are not cleared
  wholesale, so an attacker cannot reset everyone's allowance by filling the
  table.
- Over-limit UDP queries are dropped; TCP/DoT/DoQ receive REFUSED and
  DoH/DoH3 receive HTTP 429.

The limiter is enabled by default at 50 qps with a burst equal to `qps`.
Tune it for the deployment and keep it enabled on any untrusted listener.

### UDP response rate limiting (RRL)

Reflection attacks abuse a resolver by sending spoofed queries and directing the
large answers at a victim.  RRL limits identical answers:

```toml
[server.rate_limit]
rrl = true
rrl_qps = 20
rrl_burst = 40
```

- Keys are client network (`/24` for IPv4, `/56` for IPv6), query name and query
  type.
- Over-limit UDP replies are truncated (`TC=1`) rather than dropped.  A real
  client retries over TCP and receives the full answer.
- TCP, DoT, DoQ, DoH and DoH3 answers are not RRL-limited.
- `rrl_qps = 0` or `rrl = false` disables it.

When the RRL bucket table is full, idle buckets are removed and a slice of the
remaining buckets is evicted, so new clients keep their own buckets instead of
all sharing one global bucket.  RRL reduces amplification; it does not
eliminate it.  Keep response sizes
reasonable and use network-level filtering against spoofed sources.

### Connection and upstream limits

- `[server] max_connections_per_ip` caps simultaneous TCP/DoT/DoH/DoQ
  connections from one address (default 64; `0` disables).
- Each listener also has a global cap (1024 simultaneous stream connections,
  and 1024 in-flight UDP, DoQ or DoH3 queries).
- `[dns] max_upstream_global` and `max_upstream_per_client` bound concurrent
  upstream resolutions.  Exhaustion returns SERVFAIL instead of queueing
  without bound.
- `[server.doh] max_concurrent_streams` caps HTTP/2 streams per connection
  (`0` uses 100); `[server.doh3]` has the equivalent QUIC stream cap.
- `priority = "all"` queries every configured endpoint on each cache miss (up
  to eight concurrently; at most 32 endpoints; non-zero upstream limits
  required).  It is intended for local networks with trusted clients only; a
  public listener should use `order`, `round-robin` or `random`.

These bounds protect memory, sockets and CPU from a single client.  They do not
make a volumetric flood harmless.

## Message complexity limits

`[server.limits]` bounds the work done for one DNS message:

```toml
[server.limits]
max_queries = 1
max_answers = 1_024
max_authorities = 256
max_additionals = 256
max_records = 2_048
max_rewrite_depth = 8
```

- Only single-question IN queries are accepted for normal resolution.
- Messages exceeding a record or question limit are rejected or dropped.
- `max_rewrite_depth` bounds local CNAME rewrite chains; loops fail with
  SERVFAIL.
- The same limits are applied to upstream answers, DoH/DoH3 bodies and snapshot
  entries before caching.

DNS messages, DoH bodies, cached entries, snapshots, upstream HTTP bodies and
configuration/PEM inputs also have hard byte limits (`[cache] max_entry_bytes`,
the 64 KiB DNS message limit, the snapshot caps and the config/CA caps).
Non-regular files are rejected for configuration, certificate, key and CA
inputs.  DoH/DoH3 response bodies are streamed and rejected once they exceed
the limit, so a hostile server cannot make the process buffer an unbounded
body.

## DNSSEC policy

`[dns] dnssec` selects how much validation is performed:

| Mode | Upstream DO | Local validation | AD to client | Client CD |
|------|-------------|------------------|--------------|-----------|
| `off` | no | no | cleared | ignored |
| `allow` | when client set DO | no | cleared | passed through |
| `enforce` | yes | yes | set only when secure | lets the client opt out |
| `strict` | yes | yes | set only when secure | ignored |

`enforce` and `strict` validate the chain of trust against the ICANN root
anchors built into `hickory-proto`.  Bogus signatures become SERVFAIL.  Unsigned
zones are accepted without AD.

`allow` does not validate locally, so it must not assert the upstream's AD bit.
Clients that set DO receive DNSSEC records and can validate for themselves.
Use `enforce` or `strict` for a public validating resolver.  The server warns
when `allow` is used on a non-loopback listener.

Local validation needs DNSKEY, DS and NSEC records from upstreams.  The
configured resolvers do not have to validate themselves, but they must return
signed data rather than stripping it.

The validator also needs the zone's `NS` RRset to locate the closest zone cut.
Some validating providers' encrypted endpoints answer those `NS` queries with an
empty `NOERROR` response.  A local validation failure is retried with the next
configured transport, so a working plain endpoint in the same table can still be
used.  If every candidate fails validation, `enforce` and `strict` return
SERVFAIL; in that case either trust the provider with `dnssec = "allow"` or give
the table a plain UDP/TCP endpoint that answers the chain lookups.

## Upstream health monitoring

Each upstream table tracks successes, failures and consecutive failures.  After
three consecutive failures dnscacher logs a warning and marks the table
unhealthy; the first subsequent success logs `upstream recovered`.  This is
observability only: it does not disable an upstream or change selection.

## Cache poisoning defenses

- **Response matching.**  A response must match the query ID, opcode and
  question.  Mismatched or spoofed responses are rejected and not cached.
- **Bailiwick filtering.**  Answer, authority and additional records outside
  the query's bailiwick are removed before caching.  SOA/NS/DS/DNSKEY records
  are kept only for the queried names and their ancestors.  NSEC/NSEC3/RRSIG
  records are additionally kept for sibling names inside the inferred zone apex
  or for wildcard ancestors, but not for unrelated zones.
- **Fallback cache suppression.**  In `priority = "order"`, answers from a
  non-primary table are served but not cached unless
  `cache_fallback_answers = true`.  A compromised fallback therefore cannot
  poison the shared cache.  See [upstreams.md](upstreams.md).
- **Fixed TTL trade-off.**  `[cache] ttl` and `[cache] nx` are deliberate fixed
  lifetimes.  A bad or stale entry is served for the full configured lifetime.
  Use the smallest values your environment tolerates, and purge after changing
  rewrite rules or hosts entries.
- **Null-address policy.**  Upstream answers made up entirely of `0.0.0.0`/`::`
  are rewritten according to `[dns] deny` before caching.

## Rebinding protection

`rebinding = true` (the default) turns a public name that answers with any
IANA special-purpose address into NXDOMAIN: private, loopback, link-local,
shared, documentation, benchmark, multicast, reserved and transition ranges.
IPv4 addresses embedded in IPv4-mapped, 6to4, Teredo and NAT64 forms are
classified through the embedded address so they cannot bypass the check.

`rebinding_exceptions` lists zones (and their subdomains) that may return
private addresses.  While rebinding protection is enabled, an upstream null
answer is not rewritten to a private or loopback `deny` target; this prevents an
upstream-controlled name from being mapped to localhost or a LAN address.  Use
`rebinding = false` explicitly if you really want that sinkhole behavior.

```toml
[dns]
rebinding = true
rebinding_exceptions = [ "home.arpa", "local", "localhost", "lan" ]
```

Add a zone only if private answers are intentional.  A wildcard entry such as
`*.internal.example` requires at least one extra label, matching the `domains`
pattern rules.

The check runs on upstream answers, including rewrite targets resolved upstream.
Direct hosts answers and locally synthesized rewrite answers do not pass through
the upstream response path, so they are not blocked by it.

## Query logging privacy

`[server.query_log]` controls per-query lines and is disabled by default:

```toml
[server.query_log]
enabled = true
client_ips = true
query_names = true
client_prefix_v4 = 24   # log 192.0.2.0 instead of 192.0.2.42
client_prefix_v6 = 56
```

- `enabled = false` is the default and suppresses per-query lines entirely.
- `client_ips = false` replaces the client address with `<redacted>`.
- `query_names = false` replaces the query name with `<redacted>`.
- `client_prefix_v4`/`client_prefix_v6` mask the logged client address to the
  chosen network prefix.  The port is omitted when either prefix is set.

Warnings, errors and startup messages are not affected.  If query names or
client addresses are sensitive, disable or redact them before shipping logs to
a central collector.

## Control socket

`[server] control` creates a Unix socket used by `--purge-cache` and
`--purge-cache-all`.

- The socket is created under a temporary name with mode `0600` and renamed
  into place atomically.
- Access is controlled by filesystem permissions, not a password or token.
- Anyone who can write to the socket can purge cache entries.  Run the service
  under a dedicated account and keep the socket directory private.
- If the socket is not configured, purge commands only rewrite the snapshot
  files and cannot affect a running server's in-memory cache.

## Cache snapshots

Persistent and temporary snapshots are postcard-encoded files.

- Reads refuse symlinks for the snapshot file itself and are performed relative
  to a pinned directory descriptor with `O_NOFOLLOW` and `openat`-style
  operations.  Parent directories may be symlinks (systemd's `StateDirectory`
  exposes `/var/lib/dnscacher` that way); they are resolved once and the
  resolved path is pinned.
- Writes use a `0600` temporary file and `renameat`.
- Snapshot size, entry count and per-entry message size are bounded before
  decoding.
- Entries are checked against `[server.limits]` before insertion.
- A missing snapshot is treated as an empty cache, not an error.

Snapshots are trusted local data.  Protect the cache directory so another local
user cannot replace them.  Loaded entries are re-checked against the current
`rebinding` policy; changes to `deny` or rewrite rules still require a purge.

## Encrypted listener and upstream details

- DoT and DoQ require TLS 1.2/1.3 (QUIC uses TLS 1.3); DoH prefers HTTP/2 and
  DoH3 uses HTTP/3 over QUIC.
- DoQ requires the `doq` ALPN token; DoH3 requires `h3`.
- DoH and DoH3 servers answer only their configured path and accept only
  `application/dns-message` request bodies with a 65535-byte cap.
- DoH/DoH3 upstream URLs must use `https`, redirects are disabled, and responses
  must be `application/dns-message`.
- Upstream certificates are verified against the public webpki roots by
  default.  `[dns] tls_ca_file` adds private CAs.
- 0-RTT is not enabled, so QUIC early data cannot be replayed against the
  resolver.
- TLS private keys must be readable by the service account.  With systemd
  `DynamicUser=yes`, use `LoadCredential=` or a suitable group/mode; see
  [dot-doh.md](dot-doh.md).

## Startup warnings

dnscacher warns when:

- rate limiting is disabled on a non-loopback listener;
- no `[server.access]` allow/deny filter is configured on a non-loopback
  listener;
- `dnssec = "allow"` is used on a non-loopback listener;
- `priority = "all"` is configured (trusted local networks only);
- rebinding protection is enabled together with a private/loopback `deny`
  target (upstream null answers will not be rewritten to it).

It also warns for each encrypted upstream hostname without `ipv4`/`ipv6` hints,
because that hostname will be resolved through the system resolver.  Treat
these warnings as deployment review items.

## Hardening checklist

- Run under a dedicated account, not root.  Use systemd `DynamicUser=yes` or
  equivalent privilege separation.
- Bind only the addresses you need.  Prefer loopback plus LAN addresses over a
  wildcard public bind.
- Keep `[server.rate_limit]` enabled and tuned, and keep RRL enabled on public
  listeners.
- Configure `[server.access]` on a LAN-only resolver.
- Use `dnssec = "enforce"` or `"strict"` for a public validating resolver.
- Keep `cache_fallback_answers = false` unless fallback answers are trusted.
- Use the smallest tolerable `[cache] ttl` and `nx` values.
- Protect TLS keys, the control socket and the cache directory.  dnscacher warns
  when a TLS private key is world-readable.
- Keep per-query logging disabled unless needed, or enable it with client/name
  redaction and client prefixes.
- Point encrypted upstreams at explicit `ipv4`/`ipv6` hints to avoid a bootstrap
  loop.
- Keep the `h3` crate and all dependencies updated; DoH3 uses pre-1.0 code.
- Monitor logs for repeated `upstream attempt failed`, rate-limit and
  oversized-message warnings.

## Known limitations

- No QNAME minimization; full query names go to the configured upstreams.
- No certificate or SPKI pinning.  Private CAs are supported, but a certificate
  that chains to a trusted CA for the hostname is accepted.
- `h3` is pre-1.0.  Treat DoH3 as newer code than the DoT/DoQ paths.
- Non-systemd service units may run as root; check the unit you install.
- DoH3 request timeouts reset the HTTP/3 stream rather than sending `408`.
- There is no configuration hot-reload or metrics endpoint.
- Per-client limits key on source IP, which is spoofable over UDP.  They are
  abuse controls, not authentication.
