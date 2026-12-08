#!/usr/bin/env bash
# Fetch a transaction's raw bytes from a lightwalletd of your choice (gRPC GetTransaction) and write
# them as hex, for `zescrow-frost verify-disclosure --tx`. Needs only curl (with HTTP/2) and python3.
#
#   scripts/fetch-raw-tx.sh <txid> <out.hex> [host:port]     (default zec.rocks:443, mainnet)
#
# Prints the mined height to stderr. The verifier checks the txid of these bytes itself, so the
# server cannot substitute another transaction; use any lightwalletd (or explorer) you like.
set -euo pipefail
txid="${1:?txid}"; out="${2:?output hex file}"; host="${3:-zec.rocks:443}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
# TxFilter { bytes hash = 3 }, txid in internal byte order, inside one gRPC frame.
python3 -I -c '
import struct, sys
t = bytes.fromhex(sys.argv[1])[::-1]
assert len(t) == 32, "txid must be 32 bytes of hex"
m = b"\x1a\x20" + t
sys.stdout.buffer.write(b"\x00" + struct.pack(">I", len(m)) + m)' "$txid" > "$tmp/req"
curl -sS --fail --http2 -m 60 -H 'content-type: application/grpc' -H 'te: trailers' \
  --data-binary @"$tmp/req" "https://$host/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTransaction" -o "$tmp/resp"
# RawTransaction { bytes data = 1; uint64 height = 2 }
python3 -I -c '
import struct, sys
b = open(sys.argv[1], "rb").read()
if len(b) < 5: sys.exit("empty gRPC response (transaction not found?)")
n = struct.unpack(">I", b[1:5])[0]; m = b[5:5 + n]
def varint(i):
    v = s = 0
    while True:
        c = m[i]; i += 1; v |= (c & 0x7f) << s; s += 7
        if c < 0x80: return v, i
i, data, height = 0, None, None
while i < len(m):
    key, i = varint(i)
    if key == 0x0a: l, i = varint(i); data = m[i:i + l]; i += l
    elif key == 0x10: height, i = varint(i)
    elif key & 7 == 2: l, i = varint(i); i += l
    elif key & 7 == 0: _, i = varint(i)
    else: sys.exit("unexpected protobuf field")
if not data: sys.exit("no transaction data in response")
open(sys.argv[2], "w").write(data.hex() + "\n")
print(f"wrote {len(data)} bytes; height {height}", file=sys.stderr)' "$tmp/resp" "$out"
