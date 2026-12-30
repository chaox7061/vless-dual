#!/usr/bin/env python3
"""End-to-end tests for vless-ws-server.

Acts as a VLESS-over-WebSocket client (same wire format as Xray-core /
sing-box clients) and checks TCP, UDP, handshake errors and frame handling.
"""

import base64
import hashlib
import os
import socket
import struct
import subprocess
import sys
import threading
import time

HOST = "127.0.0.1"
LISTEN_PORT = 18080
TCP_ECHO_PORT = 19091
UDP_ECHO_PORT = 19092
WS_PATH = "/ws"
UUID_STR = "12345678-1234-5678-9abc-def012345678"
UUID_BYTES = bytes.fromhex(UUID_STR.replace("-", ""))
WRONG_UUID = bytes.fromhex("00000000000000000000000000000000")

SERVER_BIN = os.path.join(os.path.dirname(__file__), "..", "vless-ws-server")


# ---------------------------------------------------------------------------
# Echo destinations
# ---------------------------------------------------------------------------

def tcp_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, TCP_ECHO_PORT))
    srv.listen(16)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=lambda c: echo_loop(c), args=(conn,), daemon=True).start()

    def echo_loop(conn):
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)

    threading.Thread(target=loop, daemon=True).start()


def udp_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind((HOST, UDP_ECHO_PORT))

    def loop():
        while True:
            try:
                data, addr = srv.recvfrom(65535)
                srv.sendto(data, addr)
            except OSError:
                return

    threading.Thread(target=loop, daemon=True).start()


# ---------------------------------------------------------------------------
# WebSocket client helpers
# ---------------------------------------------------------------------------

_leftover = {}


def recv_exact(sock, n):
    # Bytes that arrived together with the handshake response (the server may
    # send the first data frame immediately, e.g. with early data).
    buf = _leftover.pop(sock, b"")
    while len(buf) < n:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    if len(buf) > n:
        _leftover[sock] = buf[n:]
    return buf[:n]


def ws_handshake(sock, path=WS_PATH, early=None):
    key = base64.b64encode(os.urandom(16)).decode()
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {HOST}:{LISTEN_PORT}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
    )
    if early is not None:
        request += f"Sec-WebSocket-Protocol: {base64.b64encode(early).decode()}\r\n"
    request += "\r\n"
    sock.sendall(request.encode())

    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("closed during handshake")
        response += chunk
    head, rest = response.split(b"\r\n\r\n", 1)
    if rest:
        _leftover[sock] = rest

    lines = head.decode().split("\r\n")
    status = lines[0]
    headers = {}
    for line in lines[1:]:
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()

    expected_accept = base64.b64encode(
        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    ).decode()
    return status, headers, expected_accept


def ws_send_frame(sock, payload, opcode=0x2, masked=True, fin=True):
    b0 = (0x80 if fin else 0) | opcode
    mask_bit = 0x80 if masked else 0
    n = len(payload)
    if n < 126:
        header = bytes([b0, mask_bit | n])
    elif n <= 0xFFFF:
        header = bytes([b0, mask_bit | 126]) + struct.pack(">H", n)
    else:
        header = bytes([b0, mask_bit | 127]) + struct.pack(">Q", n)
    if masked:
        mask = os.urandom(4)
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        header += mask
    sock.sendall(header + payload)


def ws_recv_frame(sock):
    b0, b1 = recv_exact(sock, 2)
    opcode = b0 & 0x0F
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack(">H", recv_exact(sock, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", recv_exact(sock, 8))[0]
    if b1 & 0x80:
        mask = recv_exact(sock, 4)
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(recv_exact(sock, n)))
    else:
        payload = recv_exact(sock, n)
    return opcode, payload


def ws_recv_stream(sock, timeout=5.0):
    """Collect a full response: VLESS response header + payload, until close/timeout."""
    sock.settimeout(timeout)
    data = b""
    try:
        while True:
            opcode, payload = ws_recv_frame(sock)
            if opcode == 0x8:
                break
            if opcode in (0x0, 0x1, 0x2):
                data += payload
    except (socket.timeout, ConnectionError):
        pass
    return data


# ---------------------------------------------------------------------------
# VLESS header builder (wire format from Xray-core proxy/vless/encoding)
# ---------------------------------------------------------------------------

def vless_header(uuid, command, port, addr_type, addr):
    h = bytes([0]) + uuid + bytes([0]) + bytes([command]) + struct.pack(">H", port) + bytes([addr_type])
    if addr_type == 0x01:
        h += socket.inet_aton(addr)
    elif addr_type == 0x02:
        h += bytes([len(addr)]) + addr.encode()
    elif addr_type == 0x03:
        h += socket.inet_pton(socket.AF_INET6, addr)
    return h


def connect():
    sock = socket.create_connection((HOST, LISTEN_PORT), timeout=5)
    return sock


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_tcp_ipv4_split_frames():
    sock = connect()
    status, headers, expected_accept = ws_handshake(sock)
    assert status == "HTTP/1.1 101 Switching Protocols", status
    assert headers["sec-websocket-accept"] == expected_accept

    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x01, HOST)
    # Split the header across two frames to prove stream reassembly.
    ws_send_frame(sock, header[:10])
    ws_send_frame(sock, header[10:])
    ws_send_frame(sock, b"hello-vless-tcp")

    data = ws_recv_stream(sock)
    assert data.startswith(b"\x00\x00"), f"bad VLESS response header: {data[:8]!r}"
    assert b"hello-vless-tcp" in data, data
    sock.close()
    print("ok - tcp ipv4, header split across frames")


def test_tcp_domain():
    sock = connect()
    ws_handshake(sock)
    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x02, "localhost")
    ws_send_frame(sock, header + b"ping-domain")
    data = ws_recv_stream(sock)
    assert data.startswith(b"\x00\x00")
    assert b"ping-domain" in data, data
    sock.close()
    print("ok - tcp domain")


def test_udp():
    sock = connect()
    ws_handshake(sock)
    header = vless_header(UUID_BYTES, 0x02, UDP_ECHO_PORT, 0x01, HOST)
    payload = b"ping-udp"
    ws_send_frame(sock, header + struct.pack(">H", len(payload)) + payload)
    data = ws_recv_stream(sock)
    assert data.startswith(b"\x00\x00"), data[:8]
    body = data[2:]
    assert body[:2] == struct.pack(">H", len(payload)), body[:8]
    assert body[2:2 + len(payload)] == payload, body
    sock.close()
    print("ok - udp length-prefixed datagrams")


def test_ping_pong():
    sock = connect()
    ws_handshake(sock)
    ws_send_frame(sock, b"hb", opcode=0x9)
    opcode, payload = ws_recv_frame(sock)
    assert opcode == 0xA and payload == b"hb", (opcode, payload)
    sock.close()
    print("ok - ping/pong")


def test_early_data():
    sock = connect()
    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x01, HOST)
    status, _, _ = ws_handshake(sock, early=header + b"early-bird")
    assert status == "HTTP/1.1 101 Switching Protocols", status
    data = ws_recv_stream(sock)
    assert data.startswith(b"\x00\x00"), data[:8]
    assert b"early-bird" in data, data
    sock.close()
    print("ok - early data in Sec-WebSocket-Protocol")


def test_wrong_uuid_rejected():
    sock = connect()
    ws_handshake(sock)
    header = vless_header(WRONG_UUID, 0x01, TCP_ECHO_PORT, 0x01, HOST)
    ws_send_frame(sock, header)
    sock.settimeout(5)
    try:
        opcode, _ = ws_recv_frame(sock)
        assert opcode == 0x8, f"expected close frame, got opcode {opcode}"
    except ConnectionError:
        pass
    sock.close()
    print("ok - wrong uuid rejected")


def test_unmasked_frame_rejected():
    sock = connect()
    ws_handshake(sock)
    ws_send_frame(sock, b"x", masked=False)
    sock.settimeout(5)
    try:
        opcode, _ = ws_recv_frame(sock)
        assert opcode == 0x8, f"expected close frame, got opcode {opcode}"
    except ConnectionError:
        pass
    sock.close()
    print("ok - unmasked client frame rejected")


def test_wrong_path_404():
    sock = connect()
    status, _, _ = ws_handshake(sock, path="/other")
    assert "404" in status, status
    sock.close()
    print("ok - wrong path returns 404")


def test_large_transfer():
    sock = connect()
    ws_handshake(sock)
    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x01, HOST)
    payload = os.urandom(200 * 1024)
    ws_send_frame(sock, header + payload)  # single frame with 64-bit length
    sock.settimeout(15)
    data = b""
    while len(data) < 2 + len(payload):
        opcode, chunk = ws_recv_frame(sock)
        if opcode == 0x8:
            break
        if opcode in (0x0, 0x1, 0x2):
            data += chunk
    assert data[:2] == b"\x00\x00"
    assert data[2:] == payload, f"payload mismatch: got {len(data) - 2} bytes"
    sock.close()
    print("ok - 200KB single-frame transfer integrity")


# ---------------------------------------------------------------------------
# XHTTP packet-up client helpers (CDN-compatible mode)
# ---------------------------------------------------------------------------

def xhttp_head(sock, method, path, padding=True, body_len=None, chunked=False, extra=None):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {HOST}:{LISTEN_PORT}"]
    if padding:
        lines.append(f"Referer: http://localhost/ws/?x_padding={'X' * 200}")
    if extra:
        lines += extra
    if chunked:
        lines.append("Transfer-Encoding: chunked")
    elif body_len is not None:
        lines.append(f"Content-Length: {body_len}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())


def xhttp_read_response(sock):
    f = sock.makefile("rb")
    status = f.readline().decode().strip()
    headers = {}
    while True:
        line = f.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        k, v = line.decode().split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return f, status, headers


def xhttp_read_chunk(f):
    size_line = f.readline().strip()
    if not size_line:
        return b"", "eof"
    size = int(size_line.split(b";")[0], 16)
    if size == 0:
        while True:
            t = f.readline()
            if t in (b"\r\n", b"\n", b""):
                break
        return b"", "done"
    data = f.read(size)
    f.read(2)
    return data, "data"


def packetup_open(session):
    """Opens the downlink GET and validates the response head."""
    get_sock = connect()
    xhttp_head(get_sock, "GET", f"/ws/{session}", padding=True)
    f, status, headers = xhttp_read_response(get_sock)
    assert status.startswith("HTTP/1.1 200"), status
    assert headers.get("x-accel-buffering") == "no", headers
    assert headers.get("content-type") == "text/event-stream", headers
    assert headers.get("transfer-encoding") == "chunked", headers
    return get_sock, f


def packetup_post(seq, body, session, padding=True, chunked=False):
    """Uploads one packet and expects an immediate 200."""
    sock = connect()
    if chunked:
        xhttp_head(sock, "POST", f"/ws/{session}/{seq}", padding=padding, chunked=True)
        xhttp_send_chunk(sock, body)
        sock.sendall(b"0\r\n\r\n")
    else:
        xhttp_head(sock, "POST", f"/ws/{session}/{seq}", padding=padding, body_len=len(body))
        sock.sendall(body)
    _, status, _ = xhttp_read_response(sock)
    assert status.startswith("HTTP/1.1 200"), status
    sock.close()


def xhttp_send_chunk(sock, data):
    sock.sendall(b"%x\r\n" % len(data) + data + b"\r\n")


def packetup_recv_until(f, sock, marker, timeout=5.0):
    sock.settimeout(timeout)
    data = b""
    while marker not in data:
        chunk, state = xhttp_read_chunk(f)
        assert state == "data", state
        data += chunk
    return data


def test_packetup_tcp():
    session = "sess-tcp"
    get_sock, f = packetup_open(session)
    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x01, HOST)
    payload = b"hello-packetup"
    packetup_post(0, header + payload, session)
    data = packetup_recv_until(f, get_sock, payload)
    assert data.startswith(b"\x00\x00"), data[:8]
    get_sock.close()
    print("ok - packet-up tcp")


def test_packetup_split_header():
    session = "sess-split"
    get_sock, f = packetup_open(session)
    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x01, HOST)
    payload = b"split-across-packets"
    packetup_post(0, header[:10], session)
    packetup_post(1, header[10:] + payload, session)
    data = packetup_recv_until(f, get_sock, payload)
    assert data.startswith(b"\x00\x00"), data[:8]
    get_sock.close()
    print("ok - packet-up header split across packets")


def test_packetup_out_of_order():
    session = "sess-ooo"
    get_sock, f = packetup_open(session)
    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x01, HOST)
    payload = b"out-of-order-delivery"
    # seq 1 arrives before seq 0; the server must reorder.
    packetup_post(1, header[10:] + payload, session)
    packetup_post(0, header[:10], session)
    data = packetup_recv_until(f, get_sock, payload)
    assert data.startswith(b"\x00\x00"), data[:8]
    get_sock.close()
    print("ok - packet-up out-of-order reordering")


def test_packetup_chunked_upload():
    session = "sess-chunked"
    get_sock, f = packetup_open(session)
    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x02, "localhost")
    payload = b"chunked-upload-body"
    packetup_post(0, header + payload, session, chunked=True)
    data = packetup_recv_until(f, get_sock, payload)
    assert data.startswith(b"\x00\x00"), data[:8]
    get_sock.close()
    print("ok - packet-up chunked request body")


def test_packetup_udp():
    session = "sess-udp"
    get_sock, f = packetup_open(session)
    header = vless_header(UUID_BYTES, 0x02, UDP_ECHO_PORT, 0x01, HOST)
    payload = b"ping-packetup-udp"
    packetup_post(0, header + struct.pack(">H", len(payload)) + payload, session)
    get_sock.settimeout(5)
    data = b""
    while len(data) < 2 + 2 + len(payload):
        chunk, state = xhttp_read_chunk(f)
        assert state == "data", state
        data += chunk
    assert data.startswith(b"\x00\x00"), data[:8]
    out = data[2:]
    assert out[:2] == struct.pack(">H", len(payload)), out[:8]
    assert out[2:2 + len(payload)] == payload, out
    get_sock.close()
    print("ok - packet-up udp")


def test_packetup_large_transfer():
    session = "sess-large"
    get_sock, f = packetup_open(session)
    header = vless_header(UUID_BYTES, 0x01, TCP_ECHO_PORT, 0x01, HOST)
    payload = os.urandom(32 * 1024)
    packetup_post(0, header, session)
    for i in range(8):
        packetup_post(1 + i, payload[i * 4096:(i + 1) * 4096], session)
    get_sock.settimeout(15)
    data = b""
    while len(data) < 2 + len(payload):
        chunk, state = xhttp_read_chunk(f)
        assert state == "data", state
        data += chunk
    assert data[:2] == b"\x00\x00"
    assert data[2:] == payload, f"payload mismatch: got {len(data) - 2} bytes"
    get_sock.close()
    print("ok - packet-up 32KB multi-packet transfer integrity")


def test_packetup_padding_missing():
    sock = connect()
    xhttp_head(sock, "POST", "/ws/sess-nopad/0", padding=False, body_len=4)
    sock.sendall(b"test")
    _, status, _ = xhttp_read_response(sock)
    assert "400" in status, status
    sock.close()
    print("ok - packet-up missing padding rejected")


def test_packetup_duplicate_get():
    get_sock, _ = packetup_open("sess-dup")
    sock2 = connect()
    xhttp_head(sock2, "GET", "/ws/sess-dup", padding=True)
    _, status, _ = xhttp_read_response(sock2)
    assert "403" in status, status
    get_sock.close()
    sock2.close()
    print("ok - packet-up duplicate GET rejected")


def test_xhttp_streamone_rejected():
    sock = connect()
    xhttp_head(sock, "POST", "/ws/", padding=True, body_len=4)
    sock.sendall(b"test")
    _, status, _ = xhttp_read_response(sock)
    assert "400" in status, status
    sock.close()
    print("ok - xhttp stream-one rejected")


def test_xhttp_streamup_rejected():
    sock = connect()
    xhttp_head(sock, "POST", "/ws/sess-up", padding=True, body_len=4)
    sock.sendall(b"test")
    _, status, _ = xhttp_read_response(sock)
    assert "400" in status, status
    sock.close()
    print("ok - xhttp stream-up rejected")


def test_xhttp_wrong_path():
    sock = connect()
    xhttp_head(sock, "POST", "/other", padding=True, body_len=4)
    sock.sendall(b"test")
    _, status, _ = xhttp_read_response(sock)
    assert "404" in status, status
    sock.close()
    print("ok - xhttp wrong path returns 404")


def test_xhttp_preflight():
    sock = connect()
    xhttp_head(sock, "OPTIONS", "/ws/", padding=False,
               extra=["Access-Control-Request-Method: POST",
                      "Access-Control-Request-Headers: X-Test"])
    _, status, headers = xhttp_read_response(sock)
    assert status.startswith("HTTP/1.1 200"), status
    assert headers.get("access-control-allow-methods") == "POST", headers
    assert headers.get("access-control-allow-headers") == "X-Test", headers
    sock.close()
    print("ok - xhttp cors preflight")


def main():
    tcp_echo_server()
    udp_echo_server()

    proc = subprocess.Popen(
        [SERVER_BIN, "-l", f"{HOST}:{LISTEN_PORT}", "-u", UUID_STR, "-w", WS_PATH],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(50):
            try:
                probe = socket.create_connection((HOST, LISTEN_PORT), timeout=0.2)
                probe.close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("server did not start")

        test_tcp_ipv4_split_frames()
        test_tcp_domain()
        test_udp()
        test_ping_pong()
        test_early_data()
        test_wrong_uuid_rejected()
        test_unmasked_frame_rejected()
        test_wrong_path_404()
        test_large_transfer()
        test_packetup_tcp()
        test_packetup_split_header()
        test_packetup_out_of_order()
        test_packetup_chunked_upload()
        test_packetup_udp()
        test_packetup_large_transfer()
        test_packetup_padding_missing()
        test_packetup_duplicate_get()
        test_xhttp_streamone_rejected()
        test_xhttp_streamup_rejected()
        test_xhttp_wrong_path()
        test_xhttp_preflight()
        print("\nAll tests passed.")
    finally:
        proc.terminate()
        proc.wait()


if __name__ == "__main__":
    main()
