#include "ws.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <sys/socket.h>

#include "base64.h"
#include "sha1.h"

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

#define OP_CONT 0x0
#define OP_TEXT 0x1
#define OP_BINARY 0x2
#define OP_CLOSE 0x8
#define OP_PING 0x9
#define OP_PONG 0xA

void ws_conn_init(ws_conn *w, http_reader *hr)
{
    memset(w, 0, sizeof(*w));
    w->hr = hr;
}

void ws_conn_destroy(ws_conn *w)
{
    free(w->early);
    w->early = NULL;
}

static void websocket_accept(const char *key, char out[29])
{
    sha1_ctx c;
    unsigned char digest[20];
    sha1_init(&c);
    sha1_update(&c, key, strlen(key));
    sha1_update(&c, WS_GUID, strlen(WS_GUID));
    sha1_final(&c, digest);
    base64_encode(digest, sizeof(digest), out);
}

int ws_server_handshake(ws_conn *w, const http_request *req, const char *path,
                        const char **err)
{
    const char *status = NULL;
    if (strcmp(req->method, "GET") != 0) {
        *err = "upgrade must use GET";
        status = "400 Bad Request";
    } else if (!req->version13) {
        *err = "unsupported WebSocket version";
        status = "426 Upgrade Required";
    } else if (strcmp(req->path, path) != 0) {
        *err = "unknown path";
        status = "404 Not Found";
    }
    if (status) {
        http_send_status(w->hr->fd, status);
        return -1;
    }

    /* Early data is decoded before the 101 so bad input is simply refused.
     * A value that is not base64 is treated as an ordinary subprotocol. */
    size_t plen = strlen(req->ws_protocol);
    if (plen) {
        w->early = malloc(plen + 3);
        if (!w->early) {
            *err = "out of memory";
            return -1;
        }
        int n = base64_decode(req->ws_protocol, plen, w->early, plen + 3);
        w->early_len = n > 0 ? (size_t)n : 0;
    }

    char accept[29];
    websocket_accept(req->ws_key, accept);
    /* Echo the protocol like Xray-core does; strict clients/CDNs expect it. */
    if (http_sendf(w->hr->fd,
                   "HTTP/1.1 101 Switching Protocols\r\n"
                   "Upgrade: websocket\r\n"
                   "Connection: Upgrade\r\n"
                   "Sec-WebSocket-Accept: %s\r\n%s%s%s\r\n",
                   accept, plen ? "Sec-WebSocket-Protocol: " : "",
                   req->ws_protocol, plen ? "\r\n" : "") < 0) {
        *err = "failed to send handshake response";
        return -1;
    }
    return 0;
}

static int send_frame(ws_conn *w, unsigned opcode, const void *data, size_t len)
{
    unsigned char h[10];
    size_t n = 0;
    h[n++] = (unsigned char)(0x80 | opcode);
    if (len < 126) {
        h[n++] = (unsigned char)len;
    } else if (len <= 0xFFFF) {
        h[n++] = 126;
        h[n++] = (unsigned char)(len >> 8);
        h[n++] = (unsigned char)len;
    } else {
        h[n++] = 127;
        for (int i = 7; i >= 0; i--)
            h[n++] = (unsigned char)((uint64_t)len >> (i * 8));
    }
    struct iovec v[2] = {{h, n}, {(void *)data, len}};
    return http_send_vec(w->hr->fd, v, len ? 2 : 1);
}

int ws_send_close(ws_conn *w, unsigned short code)
{
    if (w->close_sent)
        return 0;
    w->close_sent = 1;
    unsigned char p[2] = {(unsigned char)(code >> 8), (unsigned char)code};
    return send_frame(w, OP_CLOSE, p, sizeof(p));
}

static int protocol_error(ws_conn *w)
{
    ws_send_close(w, 1002);
    w->dead = 1;
    return -1;
}

static void unmask(ws_conn *w, unsigned char *p, size_t n)
{
    unsigned char k[8];
    for (int i = 0; i < 8; i++)
        k[i] = w->mask[(w->mask_pos + i) & 3];
    uint64_t key, v;
    memcpy(&key, k, 8);
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        memcpy(&v, p + i, 8);
        v ^= key;
        memcpy(p + i, &v, 8);
    }
    for (; i < n; i++)
        p[i] ^= k[i & 7];
    w->mask_pos = (w->mask_pos + n) & 3;
}

/* Reads one frame header; control frames are consumed entirely.
 * 1 = handled, 0 = close, -1 = error. */
static int next_frame(ws_conn *w)
{
    unsigned char h[2], e[8];
    if (http_read_full(w->hr, h, 2) < 0)
        return -1;
    unsigned opcode = h[0] & 0x0F;
    uint64_t len = h[1] & 0x7F;
    if (h[0] & 0x70)
        return protocol_error(w);
    if (len >= 126) {
        int bytes = len == 126 ? 2 : 8;
        if (http_read_full(w->hr, e, (size_t)bytes) < 0)
            return -1;
        len = 0;
        for (int i = 0; i < bytes; i++)
            len = (len << 8) | e[i];
    }
    int control = opcode & 0x8;
    if ((control && (!(h[0] & 0x80) || len > 125)) || !(h[1] & 0x80) || len > WS_MAX_FRAME)
        return protocol_error(w);
    if (http_read_full(w->hr, w->mask, 4) < 0)
        return -1;
    w->mask_pos = 0;

    if (!control) {
        if (opcode > OP_BINARY)
            return protocol_error(w);
        w->left = len;
        return 1;
    }
    unsigned char p[125];
    if (len && http_read_full(w->hr, p, (size_t)len) < 0)
        return -1;
    unmask(w, p, (size_t)len);
    if (opcode == OP_CLOSE) {
        ws_send_close(w, 1000);
        return 0;
    }
    if (opcode == OP_PING)
        return send_frame(w, OP_PONG, p, (size_t)len) < 0 ? -1 : 1;
    return opcode == OP_PONG ? 1 : protocol_error(w);
}

static ssize_t ws_s_read(xstream *st, void *buf, size_t len)
{
    ws_conn *w = st->ctx;
    if (w->dead)
        return -1;
    if (w->early_pos < w->early_len) {
        size_t n = w->early_len - w->early_pos;
        if (n > len)
            n = len;
        memcpy(buf, w->early + w->early_pos, n);
        w->early_pos += n;
        return (ssize_t)n;
    }
    if (w->left == 0) {
        int r = next_frame(w);
        if (r <= 0)
            return r;
        /* Never block here after a ping/pong: that would stall the downlink. */
        if (w->left == 0 || !http_buffered(w->hr))
            return XS_AGAIN;
    }
    size_t want = w->left < len ? (size_t)w->left : len;
    ssize_t n = http_read_some(w->hr, buf, want);
    if (n <= 0)
        return -1;
    unmask(w, buf, (size_t)n);
    w->left -= (uint64_t)n;
    return n;
}

static int ws_s_pending(xstream *st)
{
    ws_conn *w = st->ctx;
    return w->early_pos < w->early_len || http_buffered(w->hr) > 0;
}

static int ws_s_write(xstream *st, const void *data, size_t len)
{
    ws_conn *w = st->ctx;
    if (w->dead || w->close_sent) /* no data frames after close */
        return -1;
    return send_frame(w, OP_BINARY, data, len);
}

static void ws_s_shutdown(xstream *st)
{
    ws_send_close(st->ctx, 1000);
}

void ws_stream_init(xstream *st, ws_conn *w)
{
    st->fd = st->wait_fd = w->hr->fd;
    st->ctx = w;
    st->read = ws_s_read;
    st->pending = ws_s_pending;
    st->write = ws_s_write;
    st->shutdown = ws_s_shutdown;
}
