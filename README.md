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
| [doc/configuration.md](doc/configuration.md) | complete configuration reference and behavior notes |
| [doc/dot-doh.md](doc/dot-doh.md) | DoT/DoQ/DoH listeners, TLS certificates, client examples |
| [doc/upstreams.md](doc/upstreams.md) | upstream routing, failover, cache policy, bootstrap |
| [doc/security.md](doc/security.md) | ACLs, rate limiting, DNSSEC, rebinding, hardening |
| [doc/distros.md](doc/distros.md) | systemd, OpenRC, dinit, runit and s6 services; distro packages |
| [doc/release.md](doc/release.md) | reproducible builds, Sigstore signing and release verification |
| [example-config.toml](example-config.toml) | complete annotated configuration |

## Maintainer

ez-me <66479626+ez-me@users.noreply.github.com>

## License

MIT.  See [LICENSE](LICENSE).
