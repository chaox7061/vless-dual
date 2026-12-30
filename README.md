# vless-ws-server

Pure C11 VLESS server over **WebSocket** and **XHTTP** (plaintext origin),
implemented from the wire-format definitions in Xray-core.

Designed deployment: **CDN (TLS to client) → origin (plain HTTP + VLESS, this
server)**. TLS is terminated at the CDN; the origin leg is plaintext
("CDN 明文回源"). Both transports are auto-detected on the same port.

## Protocol references (read from source)

- Xray-core `proxy/vless/encoding/encoding.go` — VLESS request/response header codec
- Xray-core `proxy/vless/encoding/addons.go` — header addons (length-prefixed protobuf)
- Xray-core `common/protocol/headers.go` — command values (TCP=0x01, UDP=0x02, Mux=0x03, Rvs=0x04)
- Xray-core `common/protocol/payload.go` — address types (IPv4=0x01, Domain=0x02, IPv6=0x03)
- Xray-core `common/protocol/address.go` — port-first address serialization
- Xray-core `transport/internet/splithttp/hub.go` — XHTTP server request handling
- Xray-core `transport/internet/splithttp/config.go` — paths, meta placement, padding
- Xray-core `transport/internet/splithttp/dialer.go` / `client.go` — client modes
- RFC 6455 — WebSocket framing / opening handshake

### VLESS request header (after transport unwrap)

| Offset | Size | Field |
|--------|------|-------|
| 0      | 1    | Version = `0x00` |
| 1      | 16   | UUID (user ID, must match a configured UUID) |
| 17     | 1    | Addons length `N` (0 for plain VLESS) |
| 18     | N    | Addons protobuf (skipped) |
| 18+N   | 1    | Command: `0x01` TCP, `0x02` UDP |
| 19+N   | 2    | Destination port, big-endian (**port first**) |
| 21+N   | 1    | Address type: `0x01` IPv4, `0x02` domain, `0x03` IPv6 |
| 22+N   | …    | Address: 4 bytes / 1-byte length + domain / 16 bytes |

Response header (server → client): `0x00 0x00` (version + zero addons length),
then raw stream. For UDP, each datagram is prefixed with a 2-byte big-endian
length in both directions.

## WebSocket transport

- Server-side RFC 6455 upgrade; `Sec-WebSocket-Accept = base64(SHA1(key + GUID))`.
- Client frames must be masked (enforced); server frames are unmasked.
- Data frames (text/binary/continuation) are treated as one byte stream, so VLESS
  header parsing works across frame boundaries.
- Ping → pong, close handshake, protocol errors → close 1002.
- Early data may be carried in `Sec-WebSocket-Protocol` (base64, standard or
  URL-safe alphabet, padding optional).
- Request path must equal `-w` exactly.

## XHTTP transport (packet-up mode, CDN compatible)

Implements Xray-core's XHTTP (`transport/internet/splithttp`) **packet-up** mode,
which is the CDN-compatible mode and matches the Xray client's default `auto`
mode. Uplink and downlink are split into separate requests (plain HTTP/1.1):

- **Uplink**: `POST /path/<session>/<seq>` — body = one packet (Content-Length or
  chunked), answered with an immediate `200`. Packets are reordered by `seq`
  (client seq starts at 0); out-of-order arrivals are buffered.
- **Downlink**: `GET /path/<session>` — one long-lived chunked response carrying
  the downstream byte stream (SSE-style, flushed per chunk). Only one GET per
  session (duplicates → 403).

Request handling follows Xray-core defaults:

- Path prefix must match `-w`; the remainder is `<session>[/<seq>]`.
  Note Xray clients normalize the configured path with a trailing slash, so
  with `-w /ws` requests look like `/ws/<session>/<seq>`.
- `x_padding` is mandatory by default (like Xray): taken from the `Referer`
  query (preferred) or the request URL query, length 100–1000. Violations → 400.
  Disable with `-X off` for clients that do not send padding.
- Responses mirror Xray: `Access-Control-Allow-Origin`, random `X-Padding`
  (downlink), `X-Accel-Buffering: no`, `Cache-Control: no-store`,
  `Content-Type: text/event-stream` (downlink).
- CORS preflight (`OPTIONS` + `Access-Control-Request-Method`) is answered.
- Sessions are reaped 30 s after creation if no GET ever binds; packets are
  capped at 1 MB each and 128 buffered packets per session.
- Plain HTTP/1.1 only (no HTTP/2 or HTTP/3).

**Not supported** (rejected with 400): stream-one and stream-up — they need
full-duplex or streaming-upload requests that CDNs do not forward.

Xray client example (outbound):

```json
{
  "protocol": "vless",
  "settings": { "vnext": [{ "address": "example.com", "port": 443,
    "users": [{ "id": "12345678-1234-5678-9abc-def012345678" }] }] },
  "streamSettings": {
    "network": "xhttp",
    "xhttpSettings": { "path": "/ws/", "mode": "packet-up", "host": "example.com" }
  }
}
```

## Build & test

```sh
make          # gcc -O2 -Wall -Wextra -std=c11, pthread
make test     # end-to-end tests (Python 3 client, no dependencies)
```

Tests cover both transports: TCP over IPv4 and domain targets, header split
across frames/chunks/packets, out-of-order packet reordering, UDP
length-prefixed datagrams, ping/pong, early data, wrong-UUID rejection,
unmasked-frame rejection, path 404, XHTTP padding validation, duplicate-GET
rejection, stream-one/stream-up rejection, CORS preflight, and large-transfer
integrity checks.

## Run

```sh
./vless-ws-server -l 0.0.0.0:8080 -u 12345678-1234-5678-9abc-def012345678 -w /ws
```

- `-l host:port` listen address (repeat `-u` for multiple UUIDs)
- `-w /path` URL path for both transports (default `/ws`)
- `-m ws|xhttp|both` enabled transports (default `both`, auto-detected per request)
- `-X on|off` XHTTP x_padding validation (default `on`)
- `-t seconds` idle timeout (default 300)

Thread-per-connection, `select()`-based relay, no external dependencies beyond
libc/pthread. SHA-1, Base64 and HTTP parsing are implemented in-tree.
Upstream EOF half-closes the target and drains the downlink before closing.

## Limitations

- No TLS at the origin (by design — CDN terminates it). Do not expose this
  port directly to untrusted networks without TLS in front.
- VLESS `flow = xtls-rprx-vision` (encrypted body addons) is not implemented;
  only plain VLESS bodies. Mux (`0x03`) and Rvs (`0x04`) commands are rejected.
- XHTTP supports **packet-up only** (plus the GET downlink). stream-one,
  stream-up and HTTP/2 / HTTP/3 are not implemented.
- UDP works for a single connected destination per connection (connected UDP
  socket), matching the VLESS/UDP model.
