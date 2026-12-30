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
#define WS_MAX_HTTP_HEADER 16384

#define OP_CONT 0x0
#define OP_TEXT 0x1
#define OP_BINARY 0x2
#define OP_CLOSE 0x8
#define OP_PING 0x9
#define OP_PONG 0xA

static int send_all(int fd, const void *data, size_t len)
{
    const unsigned char *p = data;
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

void ws_conn_init(ws_conn *w, int fd)
{
    memset(w, 0, sizeof(*w));
    w->fd = fd;
}

void ws_conn_destroy(ws_conn *w)
{
    free(w->early);
    free(w->frame);
    w->early = NULL;
    w->frame = NULL;
}

/* ------------------------------------------------------------------ */
/* Raw socket buffered reading                                         */
/* ------------------------------------------------------------------ */

static ssize_t raw_read(ws_conn *w, void *buf, size_t len)
{
    if (w->raw_len > 0) {
        size_t n = w->raw_len < len ? w->raw_len : len;
        memcpy(buf, w->raw, n);
        memmove(w->raw, w->raw + n, w->raw_len - n);
        w->raw_len -= n;
        return (ssize_t)n;
    }
    for (;;) {
        ssize_t n = recv(w->fd, buf, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        return n;
    }
}

static int raw_read_full(ws_conn *w, void *buf, size_t len)
{
    unsigned char *p = buf;
    while (len > 0) {
        ssize_t n = raw_read(w, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* HTTP Upgrade handshake                                              */
/* ------------------------------------------------------------------ */

struct http_request {
    char path[1024];
    char ws_key[256];
    char ws_protocol[2048];
    int has_upgrade;
    int has_connection;
    int version13;
};

static void header_value_copy(char *dst, size_t dstlen, const char *src)
{
    while (*src == ' ' || *src == '\t')
        src++;
    size_t n = strlen(src);
    while (n > 0 && (src[n - 1] == ' ' || src[n - 1] == '\t' || src[n - 1] == '\r'))
        n--;
    if (n >= dstlen)
        n = dstlen - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* Case-insensitive token search in a header value (e.g. "keep-alive, Upgrade"). */
static int value_has_token(const char *value, const char *token)
{
    size_t tl = strlen(token);
    const char *p = value;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        const char *end = p;
        while (*end && *end != ',')
            end++;
        const char *vend = end;
        while (vend > p && (vend[-1] == ' ' || vend[-1] == '\t'))
            vend--;
        if ((size_t)(vend - p) == tl && strncasecmp(p, token, tl) == 0)
            return 1;
        p = *end ? end + 1 : end;
    }
    return 0;
}

static int parse_http_request(char *text, struct http_request *req)
{
    memset(req, 0, sizeof(*req));
    req->version13 = -1;

    char *line = text;
    char *next = strstr(line, "\r\n");
    if (!next)
        return -1;
    *next = '\0';
    next += 2;

    /* Request line: GET <path> HTTP/1.1 */
    char *method_end = strchr(line, ' ');
    if (!method_end || (size_t)(method_end - line) != 3 || strncasecmp(line, "GET", 3) != 0)
        return -1;
    char *path = method_end + 1;
    char *path_end = strchr(path, ' ');
    if (!path_end)
        return -1;
    *path_end = '\0';
    size_t plen = strlen(path);
    if (plen == 0 || plen >= sizeof(req->path))
        return -1;
    memcpy(req->path, path, plen + 1);

    for (line = next; *line; ) {
        next = strstr(line, "\r\n");
        if (!next || next == line)
            break;
        *next = '\0';
        next += 2;

        char *colon = strchr(line, ':');
        if (!colon) {
            line = next;
            continue;
        }
        *colon = '\0';
        const char *name = line;
        const char *value = colon + 1;

        if (strcasecmp(name, "Upgrade") == 0) {
            if (value_has_token(value, "websocket"))
                req->has_upgrade = 1;
        } else if (strcasecmp(name, "Connection") == 0) {
            if (value_has_token(value, "upgrade"))
                req->has_connection = 1;
        } else if (strcasecmp(name, "Sec-WebSocket-Key") == 0) {
            header_value_copy(req->ws_key, sizeof(req->ws_key), value);
        } else if (strcasecmp(name, "Sec-WebSocket-Protocol") == 0) {
            header_value_copy(req->ws_protocol, sizeof(req->ws_protocol), value);
        } else if (strcasecmp(name, "Sec-WebSocket-Version") == 0) {
            char v[32];
            header_value_copy(v, sizeof(v), value);
            req->version13 = strcmp(v, "13") == 0 ? 1 : 0;
        }
        line = next;
    }
    return 0;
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

int ws_server_handshake(ws_conn *w, const char *expect_path, char *err, size_t errlen)
{
    static char buf[WS_MAX_HTTP_HEADER + 1];
    size_t used = 0;
    char *header_end = NULL;

    for (;;) {
        if (used == WS_MAX_HTTP_HEADER) {
            snprintf(err, errlen, "HTTP header too large");
            return -1;
        }
        ssize_t n = recv(w->fd, buf + used, WS_MAX_HTTP_HEADER - used, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            snprintf(err, errlen, "recv failed: %s", strerror(errno));
            return -1;
        }
        if (n == 0) {
            snprintf(err, errlen, "connection closed during handshake");
            return -1;
        }
        used += (size_t)n;
        buf[used] = '\0';
        header_end = strstr(buf, "\r\n\r\n");
        if (header_end)
            break;
    }

    size_t header_len = (size_t)(header_end - buf) + 4;
    size_t leftover = used - header_len;
    if (leftover > 0) {
        if (leftover > sizeof(w->raw)) {
            snprintf(err, errlen, "too many bytes after HTTP header");
            return -1;
        }
        memcpy(w->raw, header_end + 4, leftover);
        w->raw_len = leftover;
    }
    buf[header_len] = '\0';

    struct http_request req;
    if (parse_http_request(buf, &req) < 0) {
        snprintf(err, errlen, "malformed HTTP request");
        send_all(w->fd, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", 39);
        return -1;
    }

    const char *http_err = NULL;
    char status[64] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    if (!req.has_upgrade || !req.has_connection || req.ws_key[0] == '\0') {
        http_err = "not a WebSocket upgrade request";
    } else if (req.version13 == 0) {
        http_err = "unsupported WebSocket version";
        strcpy(status, "HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\n\r\n");
    } else if (expect_path) {
        char *q = strchr(req.path, '?');
        if (q)
            *q = '\0';
        if (strcmp(req.path, expect_path) != 0) {
            http_err = "unknown path";
            strcpy(status, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    }
    if (http_err) {
        snprintf(err, errlen, "%s", http_err);
        send_all(w->fd, status, strlen(status));
        return -1;
    }

    char accept[29];
    websocket_accept(req.ws_key, accept);

    char response[512];
    int n = snprintf(response, sizeof(response),
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n"
                     "\r\n",
                     accept);
    if (send_all(w->fd, response, (size_t)n) < 0) {
        snprintf(err, errlen, "failed to send handshake response");
        return -1;
    }

    /* Early data: base64 payload carried in Sec-WebSocket-Protocol. */
    if (req.ws_protocol[0] != '\0') {
        size_t cap = strlen(req.ws_protocol) / 4 * 3 + 3;
        unsigned char *early = malloc(cap ? cap : 1);
        if (!early) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        int dlen = base64_decode(req.ws_protocol, strlen(req.ws_protocol), early, cap);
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

    if (send_all(w->fd, header, hlen) < 0)
        return -1;
    if (len > 0 && send_all(w->fd, data, len) < 0)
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
        if (raw_read_full(w, h, 2) < 0)
            return -1;

        int fin = (h[0] & 0x80) != 0;
        unsigned opcode = h[0] & 0x0F;
        int masked = (h[1] & 0x80) != 0;
        uint64_t len = h[1] & 0x7F;

        if ((h[0] & 0x70) != 0)
            return protocol_error(w); /* RSV bits */

        if (len == 126) {
            unsigned char e[2];
            if (raw_read_full(w, e, 2) < 0)
                return -1;
            len = ((uint64_t)e[0] << 8) | e[1];
        } else if (len == 127) {
            unsigned char e[8];
            if (raw_read_full(w, e, 8) < 0)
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
        if (raw_read_full(w, mask, 4) < 0)
            return -1;

        unsigned char *payload = malloc(len ? (size_t)len : 1);
        if (!payload)
            return -1;
        if (len > 0 && raw_read_full(w, payload, (size_t)len) < 0) {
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
    return (w->early_pos < w->early_len) || (w->frame_pos < w->frame_len);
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
