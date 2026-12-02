# DNS over TLS, DNS over QUIC, DNS over HTTPS and DNS over HTTPS/3

[Back to README](../README.md)

## Serving DoT, DoQ, DoH and DoH3

The DoT, DoQ, DoH and DoH3 listeners are optional and disabled by default.  They
share the cache, hosts files, rewrite rules, DNSSEC policy and upstreams with the
plain server, so a name cached over UDP is also served over TLS, QUIC and HTTPS
(HTTP/2 or HTTP/3).

```toml
[server]
address = [ "127.0.0.1", "::1" ]
port = 53

# DNS over TLS (RFC 7858).
[server.dot]
port = 853                    # default 853
# address = [ "127.0.0.1" ]  # optional; defaults to [server] address
cert = "/etc/dnscacher/tls/cert.pem"
key = "/etc/dnscacher/tls/key.pem"

# DNS over QUIC (RFC 9250).  This is UDP port 853, so it can share the port
# number with DoT.
[server.doq]
port = 853                    # default 853
# address = [ "127.0.0.1" ]  # optional; defaults to [server] address
cert = "/etc/dnscacher/tls/cert.pem"
key = "/etc/dnscacher/tls/key.pem"

# DNS over HTTPS (RFC 8484).
[server.doh]
port = 443                    # default 443
path = "/dns-query"           # default /dns-query
cert = "/etc/dnscacher/tls/cert.pem"
key = "/etc/dnscacher/tls/key.pem"
max_concurrent_streams = 100  # HTTP/2 streams per connection; 0 = 100
request_timeout = 10          # seconds for one request, including its body
connection_timeout = 300      # maximum lifetime of one DoH connection

# DNS over HTTPS/3 (HTTP/3 over QUIC).  This is UDP port 443, so it can share
# the port number with DoH.
[server.doh3]
port = 443                    # default 443
path = "/dns-query"           # default /dns-query
cert = "/etc/dnscacher/tls/cert.pem"
key = "/etc/dnscacher/tls/key.pem"
max_concurrent_streams = 100  # QUIC bidirectional streams per connection
request_timeout = 10          # seconds for one HTTP/3 request
connection_timeout = 300      # maximum lifetime of one HTTP/3 connection
```

- `cert` is a PEM certificate chain, leaf certificate first.  `key` may be a
  PKCS#8, PKCS#1 (RSA) or SEC1 (EC) PEM private key.
- DoQ uses QUIC with TLS 1.3 and the `doq` ALPN token.  Each query is carried on
  its own bidirectional stream with the two-byte DNS length prefix.  Clients
  that do not negotiate `doq` are rejected.  The listener needs UDP port 853.
- DoH answers only the configured path.  It accepts `POST` with
  `Content-Type: application/dns-message` and `GET` with a base64url `?dns=`
  parameter (padding optional), over HTTP/2 or HTTP/1.1; `h2` is preferred via
  ALPN.  Request bodies are limited to 65535 bytes.  HTTP/1 header reads and
  complete requests are bounded by `request_timeout`, a connection lives at
  most `connection_timeout` seconds, and `max_concurrent_streams` caps HTTP/2
  streams per connection.
- DoH3 is HTTP/3 over QUIC with the `h3` ALPN token.  It accepts POST with
  `Content-Type: application/dns-message` and GET with a base64url `?dns=`
  parameter, on the configured path.  Bodies are limited to 65535 bytes and
  each HTTP/3 stream carries exactly one request.  Connections are pooled by
  upstream clients.
- DoT speaks standard two-byte length-prefixed DNS over TLS 1.2/1.3.  Idle
  DoT connections close after five minutes; plain TCP closes after 30 seconds.
  DoQ connections use a 300-second idle timeout and each stream has a 30-second
  query timeout.
- A missing, unreadable or mismatched certificate/key pair is an error at
  startup, and `--check` validates it before the service starts.
- Ports below 1024 need `CAP_NET_BIND_SERVICE`; the packaged unit already has
  that capability.  High ports work for unprivileged testing.

### Test certificate

For a local deployment, a self-signed certificate with the right subject
alternative names is enough:

```sh
sudo install -d -m 0755 /etc/dnscacher/tls
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout /etc/dnscacher/tls/key.pem \
  -out /etc/dnscacher/tls/cert.pem \
  -subj '/CN=dnscacher' \
  -addext 'subjectAltName=DNS:dnscacher,DNS:localhost,IP:127.0.0.1'
```

Clients must trust that certificate.  `dog` uses OpenSSL's trust store, so for a
self-signed certificate point `SSL_CERT_FILE` at it; `curl --cacert` and
`kdig +tls-ca` take the file directly.  With systemd's `DynamicUser=yes`, the
private key must be readable by the service account.  Make it readable only by
that account (`0600`, or `0640` with a service group), or pass it as a systemd
credential and point `key` at
`/run/credentials/dnscacher.service/tls-key`; see the commented
`LoadCredential=` lines in `deploy/dnscacher.service`.  The Artix OpenRC, dinit,
runit and s6 services run as root, so the key only needs to be readable by root
there.  The Alpine OpenRC package runs as the `dnscacher` user; make the key
readable by that account, for example with group `dnscacher` and mode `0640`.

### Querying the listeners

`dog` speaks plain DNS, DoT and DoH, and is the simplest client:

```sh
# DoT.  Leave out SSL_CERT_FILE when the certificate is trusted system-wide.
SSL_CERT_FILE=/etc/dnscacher/tls/cert.pem \
  dog -S example.com @127.0.0.1:853

# DoH (the URL is the nameserver; -H selects HTTPS).
SSL_CERT_FILE=/etc/dnscacher/tls/cert.pem \
  dog -H example.com @https://dns.example.com/dns-query

# JSON output, handy for scripts.
SSL_CERT_FILE=/etc/dnscacher/tls/cert.pem \
  dog -H -J example.com @https://dns.example.com/dns-query
```

`dog` 0.1.0 always connects to port 443 for DoH and cannot select another port,
so a listener on 8443 needs `curl` or `kdig`.  `dig` has no DoH support; use
`dog -H`, `kdig +https`, or a browser with a custom DoH URL.

`dog` does not speak DoQ or DoH3.  Use a DoQ-capable client such as `kdig`,
`curl --http3-only` for DoH3, or point another dnscacher instance at this
server:

```sh
# kdig from Knot DNS supports DoQ.
SSL_CERT_FILE=/etc/dnscacher/tls/cert.pem \
  kdig +quic @127.0.0.1 -p 8853 example.com
```

```toml
# Using this server as a DoQ upstream from another dnscacher.
[dns.1]
doq = "dns.example.com"

# Or point at a local DoQ listener on a non-default port.
[dns.2]
doq = { host = "localhost", port = 8853 }

# DoH3 upstream.  The URL must use https; the default port is 443.
[dns.3]
doh3 = "https://dns.example.com/dns-query"
```

DoQ uses UDP 853 by default, as required by RFC 9250.  A few providers
advertise a non-standard port such as 8853; specify it explicitly, for example
`doq = "dns.nextdns.io:8853"`.  When a hostname resolves to several addresses,
each address gets a share of the configured timeout, so an unreachable IPv6
address does not prevent failover to IPv4.

For a non-default port, or to check the HTTP details directly:

```sh
# DoH POST, where query.bin is a raw DNS query
curl --http2 --cacert /etc/dnscacher/tls/cert.pem \
  -H 'content-type: application/dns-message' \
  --data-binary @query.bin https://127.0.0.1:8443/dns-query

# DoH GET (base64url-encoded query without padding)
curl --http2 --cacert /etc/dnscacher/tls/cert.pem \
  'https://127.0.0.1:8443/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB'

# DoH3 POST over HTTP/3.  curl needs an HTTP/3-enabled build.
curl --http3-only --cacert /etc/dnscacher/tls/cert.pem \
  -H 'content-type: application/dns-message' \
  --data-binary @query.bin https://127.0.0.1:8443/dns-query
```
