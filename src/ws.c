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
    w->fd = hr->fd;
    w->hr = *hr;
}

void ws_conn_destroy(ws_conn *w)
{
    free(w->early);
    free(w->frame);
    w->early = NULL;
    w->frame = NULL;
}

/* ------------------------------------------------------------------ */
/* Handshake (request already parsed by http_read_request)             */
/* ------------------------------------------------------------------ */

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

int ws_server_handshake(ws_conn *w, const http_request *req, const char *expect_path,
                        char *err, size_t errlen)
{
    const char *http_err = NULL;
    char status[64] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    if (!req->has_upgrade || !req->has_connection || req->ws_key[0] == '\0') {
        http_err = "not a WebSocket upgrade request";
    } else if (req->version13 == 0) {
        http_err = "unsupported WebSocket version";
        strcpy(status, "HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\n\r\n");
    } else if (expect_path) {
        if (strcmp(req->path, expect_path) != 0) {
            http_err = "unknown path";
            strcpy(status, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    }
    if (http_err) {
        snprintf(err, errlen, "%s", http_err);
        http_send_all(w->fd, status, strlen(status));
        return -1;
    }

    char accept[29];
    websocket_accept(req->ws_key, accept);

    char response[512];
    int n = snprintf(response, sizeof(response),
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n"
                     "\r\n",
                     accept);
    if (http_send_all(w->fd, response, (size_t)n) < 0) {
        snprintf(err, errlen, "failed to send handshake response");
        return -1;
    }

    /* Early data: base64 payload carried in Sec-WebSocket-Protocol. */
    if (req->ws_protocol[0] != '\0') {
        size_t cap = strlen(req->ws_protocol) / 4 * 3 + 3;
        unsigned char *early = malloc(cap ? cap : 1);
        if (!early) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        int dlen = base64_decode(req->ws_protocol, strlen(req->ws_protocol), early, cap);
        if (dlen < 0) {
            free(early);
            snprintf(err, errlen, "invalid early data encoding");
            return -1;
        }
        w->early = early;
        w->early_len = (size_t)dlen;
        w->early_pos = 0;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Frame layer                                                         */
/* ------------------------------------------------------------------ */

static int send_frame(ws_conn *w, unsigned opcode, const void *data, size_t len)
{
    unsigned char header[14];
    size_t hlen = 0;

    header[hlen++] = (unsigned char)(0x80 | opcode);
    if (len < 126) {
        header[hlen++] = (unsigned char)len;
    } else if (len <= 0xFFFF) {
        header[hlen++] = 126;
        header[hlen++] = (unsigned char)(len >> 8);
        header[hlen++] = (unsigned char)len;
    } else {
        header[hlen++] = 127;
        for (int i = 7; i >= 0; i--)
            header[hlen++] = (unsigned char)((uint64_t)len >> (i * 8));
    }

    if (http_send_all(w->fd, header, hlen) < 0)
        return -1;
    if (len > 0 && http_send_all(w->fd, data, len) < 0)
        return -1;
    return 0;
}

int ws_write_frame(ws_conn *w, const void *data, size_t len)
{
    if (w->dead)
        return -1;
    return send_frame(w, OP_BINARY, data, len);
}

int ws_send_close(ws_conn *w, unsigned short code)
{
    if (w->close_sent)
        return 0;
    w->close_sent = 1;
    unsigned char payload[2] = {(unsigned char)(code >> 8), (unsigned char)code};
    return send_frame(w, OP_CLOSE, payload, sizeof(payload));
}

static int protocol_error(ws_conn *w)
{
    ws_send_close(w, 1002);
    w->dead = 1;
    return -1;
}

/* Read the next frame from the socket. On data frames the payload is stored in
 * w->frame and 1 is returned. Returns 0 on close, -1 on error. */
static int next_frame(ws_conn *w)
{
    for (;;) {
        unsigned char h[2];
        if (http_read_full(&w->hr, h, 2) < 0)
            return -1;

        int fin = (h[0] & 0x80) != 0;
        unsigned opcode = h[0] & 0x0F;
        int masked = (h[1] & 0x80) != 0;
        uint64_t len = h[1] & 0x7F;

        if ((h[0] & 0x70) != 0)
            return protocol_error(w); /* RSV bits */

        if (len == 126) {
            unsigned char e[2];
            if (http_read_full(&w->hr, e, 2) < 0)
                return -1;
            len = ((uint64_t)e[0] << 8) | e[1];
        } else if (len == 127) {
            unsigned char e[8];
            if (http_read_full(&w->hr, e, 8) < 0)
                return -1;
            len = 0;
            for (int i = 0; i < 8; i++)
                len = (len << 8) | e[i];
            if (len >> 63)
                return protocol_error(w);
        }

        int control = (opcode & 0x8) != 0;
        if (control && (!fin || len > 125))
            return protocol_error(w);
        if (!masked)
            return protocol_error(w); /* client frames must be masked */
        if (len > WS_MAX_FRAME)
            return protocol_error(w);

        unsigned char mask[4];
        if (http_read_full(&w->hr, mask, 4) < 0)
            return -1;

        unsigned char *payload = malloc(len ? (size_t)len : 1);
        if (!payload)
            return -1;
        if (len > 0 && http_read_full(&w->hr, payload, (size_t)len) < 0) {
            free(payload);
            return -1;
        }
        for (uint64_t i = 0; i < len; i++)
            payload[i] ^= mask[i % 4];

        switch (opcode) {
        case OP_CLOSE:
            free(payload);
            ws_send_close(w, 1000);
            return 0;
        case OP_PING:
            if (send_frame(w, OP_PONG, payload, (size_t)len) < 0) {
                free(payload);
                return -1;
            }
            free(payload);
            continue;
        case OP_PONG:
            free(payload);
            continue;
        case OP_CONT:
        case OP_TEXT:
        case OP_BINARY:
            free(w->frame);
            w->frame = payload;
            w->frame_len = (size_t)len;
            w->frame_pos = 0;
            return 1;
        default:
            free(payload);
            return protocol_error(w);
        }
    }
}

int ws_pending(const ws_conn *w)
{
    return (w->early_pos < w->early_len) || (w->frame_pos < w->frame_len) || w->hr.raw_len > 0;
}

ssize_t ws_read(ws_conn *w, void *buf, size_t len)
{
    if (w->dead)
        return -1;

    if (w->early_pos < w->early_len) {
        size_t avail = w->early_len - w->early_pos;
        size_t n = avail < len ? avail : len;
        memcpy(buf, w->early + w->early_pos, n);
        w->early_pos += n;
        return (ssize_t)n;
    }

    if (w->frame_pos >= w->frame_len) {
        free(w->frame);
        w->frame = NULL;
        w->frame_len = 0;
        w->frame_pos = 0;
        int r = next_frame(w);
        if (r <= 0)
            return r == 0 ? 0 : -1;
    }

    size_t avail = w->frame_len - w->frame_pos;
    size_t n = avail < len ? avail : len;
    memcpy(buf, w->frame + w->frame_pos, n);
    w->frame_pos += n;
    return (ssize_t)n;
}

int ws_read_full(ws_conn *w, void *buf, size_t len)
{
    unsigned char *p = buf;
    while (len > 0) {
        ssize_t n = ws_read(w, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* xstream adapter                                                     */
/* ------------------------------------------------------------------ */

static ssize_t ws_s_read(xstream *st, void *buf, size_t len)
{
    return ws_read(st->ctx, buf, len);
}

static int ws_s_pending(xstream *st)
{
    return ws_pending(st->ctx);
}

static int ws_s_write(xstream *st, const void *data, size_t len)
{
    return ws_write_frame(st->ctx, data, len);
}

static void ws_s_shutdown(xstream *st)
{
    ws_send_close(st->ctx, 1000);
}

void ws_stream_init(xstream *st, ws_conn *w)
{
    st->fd = w->fd;
    st->wait_fd = w->fd;
    st->ctx = w;
    st->read = ws_s_read;
    st->pending = ws_s_pending;
    st->write = ws_s_write;
    st->shutdown = ws_s_shutdown;
}
