# vless-ws-server

Pure C11 VLESS-over-WebSocket server (plaintext origin), written from the
wire-format definitions in Xray-core and sing-box.

Designed deployment: **CDN (TLS to client) → origin (plain HTTP + WebSocket +
VLESS, this server)**. TLS is terminated at the CDN; the origin leg is plaintext
("CDN 明文回源").

## Protocol references (read from source)

- Xray-core `proxy/vless/encoding/encoding.go` — request/response header codec
- Xray-core `proxy/vless/encoding/addons.go` — header addons (length-prefixed protobuf)
- Xray-core `common/protocol/headers.go` — command values (TCP=0x01, UDP=0x02, Mux=0x03, Rvs=0x04)
- Xray-core `common/protocol/payload.go` — address types (IPv4=0x01, Domain=0x02, IPv6=0x03)
- Xray-core `common/protocol/address.go` — port-first address serialization
- sing-box `protocol/vless/inbound.go` — delegates to the same v2ray transport stack
- RFC 6455 — WebSocket framing / opening handshake

### VLESS request header (after WebSocket unwrap)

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

### WebSocket layer

- Server-side RFC 6455 upgrade; `Sec-WebSocket-Accept = base64(SHA1(key + GUID))`.
- Client frames must be masked (enforced); server frames are unmasked.
- Data frames (text/binary/continuation) are treated as one byte stream, so VLESS
  header parsing works across frame boundaries.
- Ping → pong, close handshake, protocol errors → close 1002.
- Early data may be carried in `Sec-WebSocket-Protocol` (base64, standard or
  URL-safe alphabet, padding optional).
- Configurable URL path; mismatch → HTTP 404.

## Build & test

```sh
make          # gcc -O2 -Wall -Wextra -std=c11, pthread
make test     # end-to-end tests (Python 3 client, no dependencies)
```

Tests cover: TCP over IPv4 and domain targets, header split across frames,
UDP length-prefixed datagrams, ping/pong, early data, wrong-UUID rejection,
unmasked-frame rejection, path 404, and a 200 KB single-frame integrity check.

## Run

```sh
./vless-ws-server -l 0.0.0.0:8080 -u 12345678-1234-5678-9abc-def012345678 -w /ws
```

- `-l host:port` listen address (repeat `-u` for multiple UUIDs)
- `-w /path` WebSocket path (default `/ws`)
- `-t seconds` idle timeout (default 300)

Thread-per-connection, `select()`-based relay, no external dependencies beyond
libc/pthread. SHA-1 and Base64 are implemented in-tree.

## Limitations

- No TLS at the origin (by design — CDN terminates it). Do not expose this
  port directly to untrusted networks without TLS in front.
- VLESS `flow = xtls-rprx-vision` (encrypted body addons) is not implemented;
  only plain VLESS bodies. Mux (`0x03`) and Rvs (`0x04`) commands are rejected.
- UDP works for a single connected destination per connection (connected UDP
  socket), matching the VLESS/UDP model.
