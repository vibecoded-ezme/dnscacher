# dnscacher

A powerful caching DNS forwarder written in Rust.  It serves ordinary DNS over UDP
and TCP as well as DNS over TLS (DoT), DNS over QUIC (DoQ) and DNS over HTTPS
(DoH), forwards cache misses to plain DNS, DoT, DoQ or DoH upstreams, and
persists its cache across restarts.

## Features

- UDP and TCP server on any number of IPv4/IPv6 addresses.
- Optional DoT (RFC 7858), DoQ (RFC 9250), DoH (RFC 8484) and DoH3 (HTTP/3)
  listeners that share the cache, hosts files, rewrite rules and upstream
  selection.
- Plain DNS upstreams (UDP with automatic TCP retry on truncation), DoT and DoQ
  via rustls/QUIC, DoH (RFC 8484 POST) and DoH3 over HTTP/3, with per-table
  transport ordering.
- Per-domain upstream routing, including subdomains.
- Fixed-lifetime positive and negative caching with TTL adjustment on every hit.
- Persistent cache snapshots and live purging by domain or in full.
- `/etc/hosts` records, reverse (`PTR`) lookups, deny lists, and policy
  rewriting of upstream `0.0.0.0`/`::` answers.
- AdGuard-style `$dnsrewrite` rules for CNAME redirects, address overrides and
  response-code overrides.
- DNSSEC modes: `off`, `allow`, `enforce` and `strict`.  `enforce` and
  `strict` validate the answer locally from the built-in root trust anchors and
  return SERVFAIL for bogus signatures; unsigned zones are still accepted.
  `strict` ignores a client's CD bit so it cannot skip validation.
- Client IP allowlists and denylists with IPv4/IPv6 CIDR matching.
- Per-client-IP token-bucket rate limiting with a shared global fallback when
  the per-client table is full, UDP response rate limiting (RRL), and global
  and per-client upstream limits.
- IANA special-purpose address classification for DNS rebinding protection,
  with configurable private-zone exceptions.
- Fallback upstream answers are not cached by default, preventing cache
  poisoning from a compromised secondary resolver.
- Upstream health transition logging after repeated failures and recovery.
- Per-query logging disabled by default, with independent client/name
  redaction and client-network prefix anonymization.
- Configurable DNS complexity limits.
- EDNS(0) with a 1232-byte upstream payload and UDP truncation for plain clients.
- Query/response matching to reject spoofed or mismatched upstream answers.
- systemd, OpenRC, dinit, runit and s6 service definitions, plus packages for
  Arch Linux, Alpine, Debian/Ubuntu and Fedora/CentOS/RHEL.

## Quick start

```sh
cargo build --release
sudo ./target/release/dnscacher --config example-config.toml
dog example.com @127.0.0.1
```

Port 53 needs root or `CAP_NET_BIND_SERVICE`.  For an unprivileged test on port
5353:

```sh
cargo run -- --config example-config.toml --port 5353
dog example.com @127.0.0.1:5353
```

Copy `example-config.toml` to `/etc/dnscacher.toml` for a system-wide setup.

## Documentation

| Document | Contents |
|----------|----------|
| [doc/build.md](doc/build.md) | building, static musl, CLI options, cache purging |
| [doc/checks.md](doc/checks.md) | formatting, clippy, tests, audits, dependency policy, fuzzing and stress tests |
| [doc/dot-doh.md](doc/dot-doh.md) | DoT/DoQ/DoH listeners, TLS certificates, client examples |
| [doc/upstreams.md](doc/upstreams.md) | upstream routing, failover, cache policy, bootstrap |
| [doc/security.md](doc/security.md) | ACLs, rate limiting, DNSSEC, rebinding, hardening |
| [doc/distros.md](doc/distros.md) | systemd, OpenRC, dinit, runit and s6 services; distro packages |
| [doc/release.md](doc/release.md) | reproducible builds, Sigstore signing and release verification |
| [example-config.toml](example-config.toml) | complete annotated configuration |

## Configuration

See `example-config.toml` for a complete file.

### Server and cache

```toml
[cache]
ttl = 86_400   # fixed seconds for a positive answer (overrides upstream TTL)
nx = 3_600     # fixed seconds for NXDOMAIN / NODATA (overrides SOA MINIMUM)
persistent = '/var/lib/dnscacher/cache.bin'
temporary = '/var/lib/dnscacher/cache.tmp'
max_bytes = 268_435_456     # approximate total cache size
max_entry_bytes = 65_535    # largest single cached DNS message

[server]
address = [ "127.0.0.1", "::1" ]
port = 53
control = "/run/dnscacher/control.sock" # optional; enables live cache purging
max_connections_per_ip = 64            # simultaneous TCP/DoT/DoH/DoQ; 0 disables

# Optional client address filter.  deny wins; an empty allow list permits all.
[server.access]
allow = [ "10.0.0.0/8", "2001:db8::/32" ]
deny = [ "10.9.0.0/16" ]

# Per-client-IP rate limit.  Enabled by default at 50 qps (burst = qps);
# qps = 0 disables it.  When max_clients buckets are active, new clients share
# the global fallback bucket instead of resetting everyone's allowance.
[server.rate_limit]
qps = 20
burst = 40
max_clients = 65_536
global_qps = 10       # defaults to qps
global_burst = 20     # defaults to global_qps
rrl = true            # UDP response rate limiting
rrl_qps = 20
rrl_burst = 40

# Bounds on queries, records and rewrite-chain depth per message.
[server.limits]
max_queries = 1
max_answers = 1_024
max_authorities = 256
max_additionals = 256
max_records = 2_048
max_rewrite_depth = 8

# Privacy controls for query log lines.  Disabled by default; enable only when
# needed and consider redaction or a client network prefix.
[server.query_log]
enabled = true
client_ips = true
query_names = true
# client_prefix_v4 = 24
# client_prefix_v6 = 56

# Optional DoT, DoQ, DoH and DoH3 listeners are configured as [server.dot],
# [server.doq], [server.doh] and [server.doh3]; see doc/dot-doh.md.

[dns]
priority = "order" # order, round-robin, random, all
dnssec = "enforce" # off, allow, enforce, strict
hosts = [ '/etc/hosts', '/etc/hosts.deny' ]
rules = [ '/etc/dnscacher.rules' ] # optional AdGuard-style $dnsrewrite rules
deny = "nx"        # nx/nxdomain, zero, loopback/loop, ip, or { ip = { ... } }
timeout = 5        # optional, seconds per upstream attempt
max_upstream_global = 1_024      # simultaneous resolutions, all clients; 0 disables
max_upstream_per_client = 64     # simultaneous resolutions per client; 0 disables
cache_fallback_answers = false   # do not cache non-primary fallback answers
rebinding = true                 # block public names that answer with private IPs
rebinding_exceptions = [ "home.arpa", "local", "localhost" ]
tls_ca_file = "/etc/dnscacher/upstream-ca.pem" # optional private upstream CA
```

- `persistent` is loaded at startup, written every five minutes and on clean
  shutdown.  `temporary` is written every 15 seconds and removed on clean
  shutdown; it exists so a crash does not throw the cache away.  Both are
  postcard-encoded snapshots and may be omitted.  Snapshots are written atomically
  through a `0600` temporary file, refuse symlinks on read, and are bounded in
  size before decoding.
- `control` is a Unix socket (created with mode `0600`) that accepts purge
  commands from the same binary.  See [Purging the cache](doc/build.md#purging-the-cache).
- `[server.rate_limit]` is a token bucket keyed by client IP.  It is enabled
  by default at 50 qps with `burst = qps`; `qps` is the sustained query rate and
  `burst` the maximum short-term burst.  When a client exceeds it, UDP queries
  are dropped, TCP/DoT/DoQ queries receive REFUSED, and DoH/DoH3 requests
  receive HTTP 429.  Set `qps = 0` to disable limiting.
- `max_connections_per_ip` caps simultaneous TCP, DoT, DoH, DoQ and DoH3
  connections from one address (default 64).  Set it to 0 to disable the cap.
  This keeps a single client from occupying every connection slot.
- `dnssec` defaults to `enforce`.  `enforce` sets DO and CD on upstream queries and validates the
  chain of trust locally against the ICANN root anchors compiled into
  `hickory-proto`.  Secure answers get the AD bit; insecure (unsigned) zones
  are accepted with AD clear; bogus answers are rejected with SERVFAIL.  A
  client that sets CD is trusted to validate by itself and bypasses local
  checking.  `strict` is the same but ignores CD, so clients cannot opt out.
  `allow` only requests DNSSEC records when the client sets DO, forwards the
  records, and clears the untrusted AD bit; `off` strips them.
- `[server.access]` filters clients by IPv4/IPv6 CIDR before any protocol
  handshake.  `deny` takes precedence; when `allow` is non-empty only matching
  addresses are served.
- `[server.rate_limit]` uses a bucket per client IP.  Once `max_clients`
  buckets are active, new addresses use a shared global fallback bucket; active
  buckets are never cleared wholesale.
- UDP response rate limiting (`rrl`, enabled by default) groups identical
  answers by client network and question.  Over-limit UDP replies are truncated
  so clients retry over TCP, which limits spoofed-source amplification.  When
  the RRL bucket table is full, idle buckets are removed and a slice of the
  remaining buckets is evicted to keep new clients on their own buckets.
- `max_upstream_global` and `max_upstream_per_client` bound concurrent upstream
  resolutions.  Exhaustion returns SERVFAIL rather than queueing without limit.
- With `priority = "order"`, answers identified as coming from a fallback
  upstream are served but not cached unless `cache_fallback_answers = true`.
  Secure DNSSEC answers whose origin cannot be tracked may still be cached,
  because local validation makes them safe.  This stops a compromised fallback
  from poisoning the shared cache.
- `rebinding = true` turns upstream answers that map a public name to a
  non-global address into NXDOMAIN.  The check follows the IANA special-purpose
  IPv4 and IPv6 registries, including private, loopback, link-local, shared,
  documentation, benchmark, multicast, reserved and transition ranges
  (6to4/Teredo/NAT64, with embedded IPv4 classification).
  `rebinding_exceptions` lists private DNS zones (and their subdomains) that may
  return private addresses.  While rebinding protection is enabled, upstream
  null answers are not rewritten to a private/loopback `deny` target (such as
  `deny = "loopback"`); the null answer is served unchanged instead.  Hosts
  deny entries still use the configured policy.
- `[server.limits]` bounds question, answer, authority, additional and total
  record counts before a message is processed or cached.  `max_rewrite_depth`
  bounds local CNAME rewrite chains.
- Upstream answers are filtered to the query's bailiwick before caching, so an
  upstream cannot inject unrelated answer or additional records.  DNSSEC proof
  records (NSEC/NSEC3/RRSIG) are kept only for the answer's zone(s) or wildcard
  ancestors, not for arbitrary sibling zones.
- `[dns] tls_ca_file` adds a PEM CA bundle for private DoT/DoQ/DoH/DoH3
  upstreams.  Without it, only the public webpki roots are trusted.
- `[server.query_log]` controls per-query log lines.  It is disabled by default;
  set `enabled = true` to emit them.  `client_ips = false` and
  `query_names = false` redact those fields independently, and
  `client_prefix_v4`/`client_prefix_v6` log a masked client network instead of
  the full address.
- `cache.ttl` and `cache.nx` are fixed lifetimes: a positive answer is cached
  for `ttl` seconds and a negative one for `nx` seconds, regardless of the TTL
  returned by the upstream.  This is deliberate but security-relevant: a
  poisoned or stale answer is served for the full configured lifetime, so use
  the smallest TTL your environment tolerates.  Stored record TTLs are rewritten to that value and
  count down from it, so clients see the override.  This intentionally lets a
  5-minute upstream TTL be served for 24 hours; choose values accordingly.
  Responses containing DNSSEC signatures keep an upstream-derived TTL (still
  capped by `ttl`/`nx`) so signatures are not served past their validity.
  TTL 0 answers (and negatives whose SOA `MINIMUM` is 0) are still not cached,
  and neither are SERVFAIL/REFUSED responses or truncated answers.
- `max_bytes` is an approximate total-size budget for cached messages, and
  `max_entry_bytes` rejects oversized individual answers.  Both are enforced
  before insertion and on snapshot load.  Snapshot files are additionally
  bounded in total size, entry count and per-entry message size.

### Upstreams

Each numbered table is a group of endpoints.  A group can contain several
transports; every produced endpoint participates in the priority strategy.
See [doc/upstreams.md](doc/upstreams.md) for routing, failover and cache
behavior in detail.

```toml
[dns.1]
ipv4 = [ "95.217.77.181" ]
domains = [ "nintendowifi.net" ]

[dns.2.ipv4]
addresses = [ "1.1.1.1", "1.0.0.1" ]
port = 53

[dns.2.ipv6]
addresses = [ "2606:4700:4700::1111" ]

[dns.2.dot]
host = "cloudflare-dns.com"  # "host:853" also works
port = 853

[dns.2.doh]
url = "https://cloudflare-dns.com/dns-query"
port = 443

[dns.2]
# Optional: order the transports of this table.  Default is
# [ "doq", "doh3", "dot", "doh", "ipv6", "ipv4" ]; unlisted transports are
# appended.
order = [ "doq", "doh3", "dot", "doh", "ipv6", "ipv4" ]

# A table that uses DoQ.  The plain address is used as a connection hint, so
# the DoQ hostname does not need the system resolver.
[dns.3]
ipv4 = [ "94.140.14.14" ]
doq = "dns.adguard-dns.com"
```

The simple forms are also accepted:

```toml
ipv4 = [ "94.140.14.14" ]
ipv6 = [ "2a10:50c0::ad1:ff" ]
dot = "dns.adguard-dns.com"                  # port 853
doq = "dns.adguard-dns.com"                  # port 853/UDP
doh = "https://dns.adguard-dns.com/dns-query"  # port 443
```

For a non-default port, either use the nested table shown above or an inline
table:

```toml
ipv4 = { addresses = [ "94.140.14.14" ], port = 5353 }
dot = { host = "dns.adguard-dns.com", port = 8853 }
doq = { host = "dns.adguard-dns.com", port = 8853 }
doh = { url = "https://dns.adguard-dns.com/dns-query", port = 8443 }
```

A table-level `port = 53` provides the default for every transport in that
table, including DoT, DoQ and DoH.  Set the port on the individual transport
when they differ.

Every table tries its transports in the order `doq`, `doh3`, `dot`, `doh`,
`ipv6`, `ipv4`, so encrypted transports win when the priority strategy reaches a
table.  Override that per table:

```toml
[dns.2]
order = [ "ipv4", "dot", "doq", "doh3" ]
```

Transports that are configured but missing from `order` are appended in the
default order, and duplicates or an empty list are rejected.

DoT, DoQ, DoH and DoH3 hostnames are resolved to the plain `ipv4`/`ipv6`
addresses of the same table before the system resolver is consulted, so this
works even when `/etc/resolv.conf` points at dnscacher itself:

```toml
[dns.2]
ipv4 = [ "1.1.1.1", "1.0.0.1" ]
ipv6 = [ "2606:4700:4700::1111", "2606:4700:4700::1001" ]
dot = "cloudflare-dns.com"
doh = "https://cloudflare-dns.com/dns-query"
```

Here `cloudflare-dns.com` is tried at all four addresses (in the table's
ipv6/ipv4 order), and TLS still verifies the certificate against the hostname.
If those addresses do not answer or the certificate does not match, the system
resolver is used as a fallback, so a table that pairs, say, Cloudflare plain
DNS with `cloudflare-dns.com` still works.  When the table has no plain addresses, the
hostname is resolved normally.  A `dot`/`doq`/`doh` value that is already an IP
literal is used directly.

`domains` restricts a group to those names and their subdomains.  When a
query matches at least one domain-specific group, only those groups are used;
otherwise only groups without `domains` are used.  A leading `*.` requires an
extra label (`*.example.com` matches `a.example.com` but not `example.com`).

Priority strategies:

- `order` — try endpoints by table number, and within each table by its
  transport order (default `doq`, `doh3`, `dot`, `doh`, `ipv6`, `ipv4`).
- `round-robin` — rotate the starting endpoint for every query.
- `random` — shuffle endpoints for every query.
- `all` — query every matching endpoint (up to eight concurrently) and use the
  first good answer.  SERVFAIL/REFUSED/FORMERR/NOTIMP responses do not count as
  success.  This still multiplies every cache miss across the configured
  endpoints, so use it only on local networks with trusted clients.  It is
  limited to 32 configured endpoints and requires non-zero
  `max_upstream_global`/`max_upstream_per_client`.

### Checking which upstream answered

Upstream selection is logged at debug level.  Either pass the filter:

```sh
./target/release/dnscacher --config example-config.toml --log-level 'dnscacher=debug'
```

or set `DNSCACHER_LOG` (`RUST_LOG` takes precedence when both are set):

```sh
DNSCACHER_LOG='dnscacher=debug' ./target/release/dnscacher --config example-config.toml
```

Every cache miss logs the table that produced the answer, plus failed attempts
along the way:

```text
DEBUG upstream attempt failed upstream=1 transport=Udp { address: 192.0.2.1:53 } error=upstream attempt timed out
DEBUG upstream response peer=127.0.0.1:43630 name=example.org. query_type=A upstream_table=2 transport=Udp { address: 1.1.1.1:53 } rcode=NoError ttl=300 cached=true
```

`upstream_table` is the `[dns.N]` table from the config and `transport` is the
exact endpoint that answered.  A cache hit logs `cache hit` instead, because no
upstream was contacted.

Upstream health transitions are logged too: after three consecutive failures a
table is marked unhealthy, and the first success logs `upstream recovered`.

For service-specific log settings, see [doc/distros.md](doc/distros.md).

### DNSSEC

- `off` — do not set the DO bit upstream and strip DNSSEC records from client
  responses.
- `allow` — request DNSSEC when the client set DO and pass the records through,
  but never assert the upstream's AD bit because no local validation was done.
- `enforce` — query upstreams with DO and CD set, validate the chain of trust
  locally against the built-in ICANN root anchors, and set AD only when every
  answer and authority RRset is secure.  Unsigned zones are accepted without
  AD; bogus signatures are replaced with SERVFAIL.  Clients that set CD opt out
  of local validation and receive the raw response.
- `strict` — like `enforce`, but the client CD bit is ignored.  Every answer is
  validated locally, including answers for clients that request checking
  disabled.

Local validation queries DNSKEY, DS and NSEC records through the normal upstream
selection, so the configured resolvers only need to return signed data.  They
do not have to validate themselves.

### Hosts, deny lists and null-address filtering

Every file in `[dns] hosts` is parsed like `/etc/hosts`:

- `192.0.2.10 host.example` adds local A/AAAA records (TTL 60) and a reverse
  PTR record.
- `0.0.0.0 ads.example` and `:: ads.example` are deny entries.
- A line containing only a domain (or a list of domains) is a deny entry.
  `daemon: client` forms from `hosts.deny` are accepted; only client tokens
  that look like domain names are used.

Deny entries answer according to `deny`:

| `deny`                                      | Answer                                                   |
|---------------------------------------------|----------------------------------------------------------|
| `nx` / `nxdomain`                           | NXDOMAIN with a synthesized SOA                          |
| `zero`                                      | `0.0.0.0` / `::`                                         |
| `loopback` / `loop`                         | `127.0.0.1` / `::1`                                      |
| `{ ip = { ipv4 = "...", ipv6 = "..." } }`   | the configured address for the queried family, else NODATA |
| `ip`                                        | the address on the deny entry, else `0.0.0.0` / `::`     |

For example:

```toml
deny = { ip = { ipv4 = "192.0.2.5" } }   # A gets this, AAAA gets NODATA
```

The same policy rewrites upstream answers that resolve only to `0.0.0.0` or
`::`, so a blocklist-style upstream can return null addresses and let dnscacher
apply the local policy:

- An A or AAAA answer made up entirely of `0.0.0.0`/`::` is rewritten.
- Mixed answers (`0.0.0.0` plus a real address) and concrete answers pass
  through unchanged.
- A CNAME chain ending in a null address is rewritten; the policy answer is
  attached to the queried name and the CNAME is dropped.
- An existing upstream NXDOMAIN is left alone; no second transformation.
- With `{ ip = ... }`, a queried family without a configured address gets
  NODATA, not `0.0.0.0`/`::`.
- The rewrite happens before the cache insert, so cache hits return exactly the
  same transformed response.
- Synthesized responses have the authenticated-data flag cleared.

Hosts files are reloaded every 60 seconds.  If a configured file exists but
cannot be read at startup, dnscacher refuses to start; a reload error keeps the
previous entries.  Lines with a real address such as
`127.0.0.1 localhost` stay local records; a `127.0.0.1`-style block list
therefore does not follow the `deny` policy.  Use `0.0.0.0` or `::` in block
lists if you want `deny` to apply.

### Redirecting domains (rewrite rules)

`[dns] rules` points at one or more AdGuard-style rule files.  Only rules with
the `$dnsrewrite` modifier are used; blocking rules and other modifiers are
left alone, so an existing blocklist can be referenced safely.

```toml
[dns]
rules = [ '/etc/dnscacher.rules' ]
```

```text
# Redirect gamespy.com and all of its subdomains to openspy.net.
||gamespy.com^$dnsrewrite=openspy.net

# The equivalent explicit form.
||example.com^$dnsrewrite=NOERROR;CNAME;example.net

# Local address overrides.
||v4.example^$dnsrewrite=192.0.2.10
||v6.example^$dnsrewrite=2001:db8::10

# Answer NXDOMAIN, REFUSED, or an empty NOERROR (NODATA).
||blocked.example^$dnsrewrite=NXDOMAIN
```

A CNAME rewrite is followed and the target is resolved through the normal
upstream selection, so a query returns `gamespy.com CNAME openspy.net` followed
by `openspy.net`'s address records.  Local rewrite chains are followed up to
eight hops and loops fail with SERVFAIL.  Synthesized records start at a
60-second TTL and clear the authenticated-data flag; the cache then applies its
configured fixed lifetime like it does for upstream records.

Also supported:

- `|example.com^` or a plain `example.com` (no `^`) matches that name only;
  `||example.com^` includes subdomains.
- `*` wildcards in the domain pattern.
- `dnstype=A|AAAA` limits a rule to specific query types.
- `@@||safe.example.com^$dnsrewrite` exempts a name from all rewrites.
- `badfilter` disables an identical rule; `important` is accepted but has no
  effect because rewrites already take priority.
- Shorthand `$dnsrewrite=1.2.3.4` / `2001:db8::1`, and the full
  `NOERROR;A;...`, `NOERROR;AAAA;...`, `NOERROR;CNAME;...` and
  `NOERROR;PTR;...` forms.
- Rules with any other modifier are ignored, matching AdGuard's rule syntax.
- Rule files are reloaded every 60 seconds, like hosts files.  If a configured
  rule file exists but cannot be read at startup, dnscacher refuses to start; a
  reload error keeps the previous rules.  If you change a CNAME target or remove
  a rule, run `--purge-cache-all` (or purge the affected domain) so cached
  rewritten answers are not served until they expire.

Rewrite rules outrank hosts deny entries but not local hosts records.  A
local hosts address or PTR record always wins.
## Behavior notes

- Queries for a name found in a hosts file are answered locally and are not
  forwarded.  Unsupported record types for that name get NODATA.
- Only single-question IN-class queries are cached.  CHAOS and other classes
  get NOTIMP.
- Every plain UDP attempt gets a fresh socket and a random message ID.  DoQ
  queries use the RFC 9250 message ID of zero and are multiplexed over pooled
  QUIC connections.
- When a DoT or DoQ hostname resolves to several addresses, each address gets a
  share of the configured timeout.  An unreachable IPv6 address therefore
  cannot consume the whole budget and block failover to IPv4.
- Responses are accepted only when the ID, opcode and question match.  A
  mismatched or spoofed upstream response is rejected instead of cached.
- Answer and additional records outside the query's bailiwick are removed
  before caching.  This blocks injected unrelated records at the cost of
  dropping optional out-of-bailiwick glue/additional data.
- HTTP/1 header reads, complete HTTP requests and DoH connection lifetimes are
  bounded, and `[server.doh] max_concurrent_streams` caps HTTP/2 streams
  (`0` uses the default of 100).
- Upstream DoH and DoH3 requests always use POST with
  `Content-Type: application/dns-message`.
- DoH and DoH3 upstream responses are streamed and rejected as soon as they
  exceed the 64 KiB DNS message limit, so a hostile server cannot make the
  process buffer an unbounded body.
- DoH3 uses QUIC with TLS 1.3 and the `h3` ALPN token.  Connections are pooled
  and multiplexed like DoQ.
- The server advertises a 1232-byte EDNS payload upstream and truncates UDP
  responses to the client's advertised size (512 bytes without EDNS).  DoT, DoQ
  and DoH responses are never truncated.

### Resource limits and DoS

See [doc/security.md](doc/security.md) for the full threat model and hardening
checklist.

- UDP, DoQ and DoH3 processing each have a global in-flight cap of 1024
  queries, and each stream-oriented listener accepts at most 1024 simultaneous
  connections.
- `max_connections_per_ip` (default 64) stops one address from occupying every
  TCP/DoT/DoH/DoQ slot.  Set it to 0 to disable the cap.
- `[server.rate_limit]` is the per-client query token bucket.  It is disabled by
  default; enable it on any untrusted or public-facing listener.
- DNS messages, DoH bodies, cached entries, snapshots and upstream DoH bodies
  all have hard size limits.  TCP, DoT, DoH, DoQ and upstream attempts have
  timeouts.  `[server.limits]` also bounds record counts per message.
- Snapshot writes and reads are performed relative to a pinned directory
  descriptor with `O_NOFOLLOW`, `O_EXCL` and `renameat`, so a symlink or a
  directory swap cannot redirect the operation.
- These bounds protect memory and CPU, but no application-level limit can stop
  a volumetric flood.  For an internet-facing resolver also use a firewall,
  provider DDoS protection, and OS-level connection/rate limits.
- Per-client ACLs and rate limits key on the source IP.  UDP source addresses
  can be spoofed, so they are not an authentication boundary; use network
  filtering/BCP 38 as well.
- `[server.rate_limit]` is enabled by default at 50 qps.  Tune it for the
  deployment and keep it enabled on any public listener.
- UDP response rate limiting is enabled by default (`rrl = true`).  It limits
  repeated identical answers per client network and question, truncating
  over-limit UDP replies so clients retry over TCP.  Tune `rrl_qps`/`rrl_burst`
  or disable it only when an upstream or firewall already handles reflection.
  See [doc/security.md](doc/security.md).
- Upstream hostnames are resolved through the system resolver unless the table
  supplies `ipv4`/`ipv6` hints.  If the system resolver points at dnscacher
  itself, configure hints or a separate bootstrap resolver to avoid a loop.
- QNAME minimization is not implemented; full query names are forwarded to the
  configured upstreams.
- DoH3 uses the pre-1.0 `h3` crate; keep it updated and treat it as newer code
  than the DoT/DoQ paths.
- There is no configuration hot-reload or metrics endpoint.  Restart to apply
  changes and monitor through the service manager/log pipeline.
- Privilege separation depends on the service definition: the systemd unit
  uses `DynamicUser`, while the s6/OpenRC/dinit/runit units may run as root.
  Prefer a dedicated user and a restrictive capability set.

## Maintainer

ez-me <66479626+ez-me@users.noreply.github.com>

## License

MIT.  See [LICENSE](LICENSE).
