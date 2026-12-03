#!/usr/bin/env bash
# Concurrent DoQ and DoH3 smoke/stress test against a running dnscacher.
#
# Usage:
#   scripts/stress-quic.sh [host] [doq-port] [doh3-port] [count] [parallel]
#
# Set CERT=/path/to/cert.pem when testing with a private CA.  Requires kdig
# (Knot DNS) for DoQ and a curl build with HTTP/3 for DoH3.
set -euo pipefail

HOST=${1:-127.0.0.1}
DOQ_PORT=${2:-8853}
DOH3_PORT=${3:-8443}
COUNT=${4:-200}
PARALLEL=${5:-20}
CERT=${CERT:-}

for tool in kdig curl python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool is required" >&2
        exit 1
    fi
done

if ! curl --version 2>/dev/null | grep -q 'HTTP3'; then
    echo "warning: this curl build does not advertise HTTP/3; DoH3 requests will fail" >&2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 - "$tmp/query.bin" <<'PY'
import struct, sys
name = "example.com"
question = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
query += question + struct.pack(">HH", 1, 1)
with open(sys.argv[1], "wb") as handle:
    handle.write(query)
PY

cat > "$tmp/one.sh" <<'SH'
#!/bin/sh
set -eu
mode=$1
case "$mode" in
doq)
    if [ -n "${CERT:-}" ]; then
        kdig +quic +time=2 +tries=1 +tls-ca="$CERT" "@$HOST" -p "$DOQ_PORT" example.com A >/dev/null
    else
        kdig +quic +time=2 +tries=1 "@$HOST" -p "$DOQ_PORT" example.com A >/dev/null
    fi
    ;;
doh3)
    if [ -n "${CERT:-}" ]; then
        curl --http3-only --silent --show-error --fail --cacert "$CERT" \
            -H 'content-type: application/dns-message' \
            --data-binary "@$QUERY" "https://$HOST:$DOH3_PORT/dns-query" >/dev/null
    else
        curl --http3-only --silent --show-error --fail \
            -H 'content-type: application/dns-message' \
            --data-binary "@$QUERY" "https://$HOST:$DOH3_PORT/dns-query" >/dev/null
    fi
    ;;
*)
    echo "unknown mode $mode" >&2
    exit 2
    ;;
esac
SH
chmod +x "$tmp/one.sh"

export HOST DOQ_PORT DOH3_PORT CERT QUERY="$tmp/query.bin"
run_mode() {
    local mode=$1
    echo "running $COUNT $mode requests with parallelism $PARALLEL"
    if seq "$COUNT" | xargs -P "$PARALLEL" -I{} "$tmp/one.sh" "$mode"; then
        echo "$mode: ok"
    else
        echo "$mode: FAILED" >&2
        return 1
    fi
}

run_mode doq
run_mode doh3
