# Upstream selection and cache policy

[Back to README](../README.md)

This document describes how dnscacher chooses an upstream for a query, how
failover works, and which answers enter the shared cache.  The short version:
routing is by query name, not by table number, and only answers from the
primary upstream of a name are cached by default.

## Tables, endpoints and domains

Every `[dns.N]` table is a group of endpoints.  A table can contain plain IPv4,
plain IPv6, DoT, DoQ, DoH and DoH3 endpoints at the same time.

```toml
[dns.1]
ipv4 = [ "95.217.77.181" ]
domains = [ "nintendowifi.net" ]

[dns.2]
ipv4 = [ "1.1.1.1", "1.0.0.1" ]
ipv6 = [ "2606:4700:4700::1111" ]
dot = "cloudflare-dns.com"
doh = "https://cloudflare-dns.com/dns-query"
```

`domains` restricts a table to those names and their subdomains.  A leading
`*.` requires at least one extra label: `*.example.com` matches
`a.example.com` but not `example.com`.

For each query dnscacher builds the candidate list like this:

1. If at least one table with `domains` matches the query name, use only those
   matching domain-specific tables.
2. Otherwise use only tables without `domains`.
3. Inside a table, use the transports in the table's `order` (default
   `doq`, `doh3`, `dot`, `doh`, `ipv6`, `ipv4`).

Tables are sorted numerically (`[dns.1]`, `[dns.2]`, `[dns.10]`) and then
lexically for non-numeric names.  The table number is therefore the first
tie-breaker in `priority = "order"` mode, but a table number alone does not make
a table primary: primary means first in the candidate list for that query name.

### The two-table example

With the configuration above:

| Query | Candidates | Primary | Cached? |
|-------|------------|---------|---------|
| `nintendowifi.net` | `[dns.1]` | `[dns.1]` | yes |
| `account.nintendowifi.net` | `[dns.1]` | `[dns.1]` | yes |
| `example.com` | `[dns.2]` | `[dns.2]` | yes |
| `example.com` with `[dns.2]` unreachable | `[dns.2]` only | none | no answer, SERVFAIL |

A domain-specific table does **not** act as a global fallback.  If a name is
outside its `domains`, the table is not tried at all.  Likewise, a general
table is not tried for a name that matches a domain-specific table, even if the
domain-specific table has no usable endpoint.  To make a general resolver a
fallback for a specific domain, add a second table that also lists that domain:

```toml
[dns.1]
ipv4 = [ "192.0.2.10" ]
domains = [ "example.com" ]

[dns.2]
ipv4 = [ "1.1.1.1" ]
domains = [ "example.com" ]
```

Now `example.com` uses `[dns.1]` first and `[dns.2]` if `[dns.1]` fails.

## Transports and ports

Plain endpoints use port 53, DoT and DoQ use 853, and DoH/DoH3 use 443 by
default.  A table-level `port` changes the default for every transport in that
table, including encrypted ones.  Set the port on the individual transport when
they differ.

```toml
[dns.1]
ipv4 = { addresses = [ "94.140.14.14" ], port = 5353 }
dot = { host = "dns.adguard-dns.com", port = 8853 }
doq = { host = "dns.adguard-dns.com", port = 8853 }
doh = { url = "https://dns.adguard-dns.com/dns-query", port = 8443 }
doh3 = "https://dns.google/dns-query"
```

The simple string forms are:

```toml
ipv4 = [ "94.140.14.14" ]
ipv6 = [ "2a10:50c0::ad1:ff" ]
dot = "dns.adguard-dns.com"
doq = "dns.adguard-dns.com"
doh = "https://dns.adguard-dns.com/dns-query"
doh3 = "https://dns.google/dns-query"
```

DoH and DoH3 URLs must use `https`.  Plain HTTP is rejected during config
validation.

### Choosing the transport order

The default is:

```toml
order = [ "doq", "doh3", "dot", "doh", "ipv6", "ipv4" ]
```

Override it per table.  Transports configured but missing from `order` are
appended in the default order; duplicates and an empty list are rejected.

```toml
[dns.2]
ipv4 = [ "1.1.1.1" ]
dot = "cloudflare-dns.com"
doh = "https://cloudflare-dns.com/dns-query"
order = [ "ipv4", "dot", "doh" ]
```

When the first endpoint of the first candidate table fails, the next endpoint
in the same table is tried before moving to the next table.  A table can
therefore mix encrypted and plain transports for automatic failover.

DoQ and DoH3 remember the address that last worked and try it first.  An address
whose connection attempt failed (commonly an unreachable IPv6 route) is skipped
for 30 seconds, so one dead address does not add a timeout to every DNSKEY, DS
and NSEC lookup in a DNSSEC validation chain.  If all addresses are cooling
down, they are probed again in the configured order.

## Hostname resolution and bootstrap

DoT, DoQ, DoH and DoH3 hostnames are first resolved against the plain
`ipv4`/`ipv6` addresses of the same table.  This is a connection hint, not a
certificate substitution: TLS still verifies the hostname in the URL or `host`
field.

```toml
[dns.2]
ipv4 = [ "1.1.1.1", "1.0.0.1" ]
ipv6 = [ "2606:4700:4700::1111", "2606:4700:4700::1001" ]
dot = "cloudflare-dns.com"
doh = "https://cloudflare-dns.com/dns-query"
```

`cloudflare-dns.com` is tried at all four hinted addresses.  If those
addresses fail or the certificate does not match, the system resolver is used
as a fallback.  A hostname that is already an IP literal is used directly.

If an encrypted upstream has no `ipv4`/`ipv6` hints and is not an IP literal,
the system resolver is required.  dnscacher logs a warning at startup in that
case:

```text
WARN encrypted upstream has no ipv4/ipv6 hints; using the system resolver host=...
```

Use hints when `/etc/resolv.conf` points at dnscacher itself, for example on a
host that is its own resolver.  Otherwise bootstrap resolution can loop or fail
before the encrypted transport is available.

## Priority strategies

`[dns] priority` controls how the candidate endpoints are used.

### `order` (default)

Try candidates in order: table number first, then the table's transport order.
The first non-retryable response wins.  If every endpoint fails, the last
retryable response (SERVFAIL, REFUSED, FORMERR or NOTIMP) is returned if one
was received; otherwise the query fails with SERVFAIL.  When local DNSSEC
validation is enabled, a candidate whose answer fails validation is skipped and
the next candidate is tried; the last-retryable-response fallback is not used
there, and SERVFAIL is returned once every candidate is bogus or unreachable.

```text
[dns.1] doq -> doh3 -> dot -> doh -> ipv6 -> ipv4
[dns.2] doq -> doh3 -> dot -> doh -> ipv6 -> ipv4
```

### `round-robin`

Rotate the starting candidate for every query, then try sequentially.  This
spreads load across endpoints that are considered equally trusted.

### `random`

Shuffle the candidate list for every query, then try sequentially.

### `all`

Query every matching endpoint, up to eight concurrently, and use the first good
answer.  SERVFAIL, REFUSED, FORMERR and NOTIMP do not count as success; the
remaining tasks are cancelled when a good answer arrives.  With local DNSSEC
validation, every endpoint gets its own validation attempt and the first
candidate that produces a valid chain wins.  This gives low latency but still
sends every cache miss to every matching resolver.  The mode accepts at most 32
configured endpoints and requires non-zero
`max_upstream_global`/`max_upstream_per_client`.

> **Warning:** `priority = "all"` multiplies outbound traffic and TLS/QUIC work
> by the number of configured endpoints (capped at eight concurrent attempts).  Use it only on local networks with
> trusted clients, not on a public or untrusted listener.  dnscacher logs a
> startup warning when this mode is enabled.

## Failover and cache policy

`cache_fallback_answers` defaults to `false`.  Its meaning depends on the
priority strategy.

### `priority = "order"`

The **primary** upstream is the first candidate table for the query name.  Any
answer from a later table is a fallback answer:

- It is returned to the client normally.
- It is **not** inserted into the cache by default.
- Set `cache_fallback_answers = true` to cache it as well.

This prevents a compromised or misbehaving secondary resolver from poisoning
the shared cache for names that should be answered by the primary.

Transport failover inside one table is not fallback caching.  If `[dns.2]`
tries DoQ, then DoT, then plain IPv4, an answer from any of those endpoints is
from table `2` and is cached normally.  The check compares the table that
produced the answer, not the individual transport.

```toml
[dns]
priority = "order"
cache_fallback_answers = false
```

### `round-robin`, `random` and `all`

All configured candidates are treated as equally trusted, so their answers are
cached normally.  There is no meaningful "fallback" upstream in these modes.
If one upstream is less trusted, give it a separate domain-specific table or
use `order` mode.

### Which responses are retryable

The following response codes cause dnscacher to try the next candidate:

- SERVFAIL
- REFUSED
- FORMERR
- NOTIMP

A NOERROR, NXDOMAIN or NODATA response is a valid answer and stops the search.

## Cache behavior

The cache is shared by UDP, TCP, DoT, DoQ, DoH and DoH3 listeners.

- The cache key is the query name, type, class, DNSSEC-OK bit and client CD
  bit for a single-question query.  A DO and non-DO query therefore use
  separate entries, and a CD response is not served to a non-CD client.
  Queries with other classes are answered with NOTIMP and are not cached.
- Positive answers use `[cache] ttl`, negative answers (NXDOMAIN or NODATA)
  use `[cache] nx`.  These are fixed lifetimes, not TTL caps; see the TTL note
  in the README.
- TTL 0 answers, SERVFAIL/REFUSED answers and truncated answers are not cached.
- Answers that exceed `[cache] max_entry_bytes` are returned but not cached.
- Answers from a non-primary upstream are not cached when
  `cache_fallback_answers = false` and `priority = "order"`.  Secure DNSSEC
  answers whose origin could not be tracked may still be cached, because local
  validation makes them safe.
- Bailiwick filtering runs before insertion, so unrelated records injected by
  an upstream are not stored.
- DNSSEC-signed responses keep an upstream-derived TTL (still capped by
  `ttl`/`nx`) so signatures do not outlive their validity.
- Rewritten and hosts answers are cached like upstream answers, subject to the
  same fixed lifetimes.  Purge the affected name after changing a rewrite.

`[dns.1]` being domain-specific does not prevent `[dns.2]` answers from being
cached.  For any name outside `[dns.1] domains`, `[dns.1]` is not a candidate,
so `[dns.2]` is the primary and its answers are cached normally.

## Private upstream CAs

`[dns] tls_ca_file` adds a PEM CA bundle for DoT, DoQ, DoH and DoH3 upstreams.
Without it, only the public webpki roots are trusted.  The file can contain one
or more certificates and is useful for a local encrypted resolver:

```toml
[dns]
tls_ca_file = "/etc/dnscacher/upstream-ca.pem"
```

This is CA-based validation, not certificate pinning.  A certificate that
chains to a public CA for the configured hostname is still accepted.

## Upstream health monitoring

Each table tracks successes, failures and consecutive failures.  After three
consecutive failures dnscacher logs `upstream marked unhealthy`; the next
success logs `upstream recovered`.  This is observability only and does not
change selection or disable the table.

## Debugging upstream selection

Run with debug logging:

```sh
DNSCACHER_LOG='dnscacher=debug,warn' \
  ./target/release/dnscacher --config /etc/dnscacher.toml
```

Each cache miss logs the winning table and transport, plus failed attempts:

```text
DEBUG upstream attempt failed upstream=1 transport=Udp { address: 192.0.2.1:53 } error=upstream attempt timed out
DEBUG not caching a fallback upstream answer peer=127.0.0.1:59938 name=example.com. upstream_table="2"
DEBUG upstream response peer=127.0.0.1:59938 name=example.com. query_type=A upstream_table="2" transport=Udp { address: 1.1.1.1:53 } rcode=NoError ttl=0 cached=false
```

With `cache_fallback_answers = false`, a fallback answer shows `ttl=0` and
`cached=false` even though the client receives the answer.  A cache hit logs
`cache hit` and does not contain an `upstream_table` field.

## Common problems

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Domain-specific names fail, everything else works | The `domains` pattern does not match, or the table has no endpoint | Check `domains` and the endpoint; add a second matching table for fallback |
| Every query goes to a fallback table | The intended primary table has no matching endpoint or is down | Check the primary table's transport and port; inspect `upstream attempt failed` logs |
| Fallback answers are not cached | Expected with `cache_fallback_answers = false` in `order` mode | Set it to `true`, or fix the primary so fallback is not needed |
| Encrypted upstream works only while the system resolver works | No `ipv4`/`ipv6` hints | Add hints to the same table |
| DoH/DoH3 config rejected | URL is not `https` | Use an `https://` URL |
| DoQ fails but DoT works | UDP 853 is blocked or the hostname has no usable hint | Allow UDP 853 or configure a reachable hint; DoT remains the fallback |
| A signed name fails only through an encrypted provider | The provider's encrypted endpoint returns empty NS/DNSKEY answers, so the chain cannot be validated | Add a plain `ipv4`/`ipv6` endpoint in the same table; dnscacher retries it after the validation failure |
| A name resolves to a private address and is blocked | Rebinding protection | Add the zone to `rebinding_exceptions` only if it is intentional |
