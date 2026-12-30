#include "http.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

void http_reader_init(http_reader *r, int fd)
{
    r->fd = fd;
    r->pos = r->len = 0;
}

static ssize_t recv_eintr(int fd, void *buf, size_t len)
{
    ssize_t n;
    do {
        n = recv(fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

ssize_t http_read_some(http_reader *r, void *buf, size_t len)
{
    if (r->pos == r->len) {
        if (len >= sizeof(r->raw))
            return recv_eintr(r->fd, buf, len); /* large read: skip the copy */
        ssize_t n = recv_eintr(r->fd, r->raw, sizeof(r->raw));
        if (n <= 0)
            return n;
        r->pos = 0;
        r->len = (size_t)n;
    }
    size_t n = r->len - r->pos < len ? r->len - r->pos : len;
    memcpy(buf, r->raw + r->pos, n);
    r->pos += n;
    return (ssize_t)n;
}

int http_read_full(http_reader *r, void *buf, size_t len)
{
    unsigned char *p = buf;
    while (len > 0) {
        ssize_t n = http_read_some(r, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int http_send_vec(int fd, struct iovec *iov, int cnt)
{
    while (cnt > 0) {
        struct msghdr m = {0};
        m.msg_iov = iov;
        m.msg_iovlen = (size_t)cnt;
        ssize_t n = sendmsg(fd, &m, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        while (cnt > 0 && (size_t)n >= iov->iov_len) {
            n -= (ssize_t)iov->iov_len;
            iov++;
            cnt--;
        }
        if (cnt > 0) {
            iov->iov_base = (char *)iov->iov_base + n;
            iov->iov_len -= (size_t)n;
        }
    }
    return 0;
}

int http_send_all(int fd, const void *data, size_t len)
{
    struct iovec v = {(void *)data, len};
    return len ? http_send_vec(fd, &v, 1) : 0;
}

int http_sendf(int fd, const char *fmt, ...)
{
    char out[HTTP_MAX_HEADER * 2];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, sizeof(out), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(out))
        return -1;
    return http_send_all(fd, out, (size_t)n);
}

void http_send_status(int fd, const char *status)
{
    http_sendf(fd, "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status);
}

const char *http_header_get(const http_request *req, const char *name)
{
    for (int i = 0; i < req->nheaders; i++)
        if (strcasecmp(req->names[i], name) == 0)
            return req->values[i];
    return NULL;
}

/* Case-insensitive token search, e.g. "keep-alive, Upgrade". */
static int has_token(const char *p, const char *token)
{
    size_t tl = strlen(token);
    while (*p) {
        p += strspn(p, " \t,");
        size_t n = strcspn(p, ",");
        const char *next = p + n;
        while (n > 0 && (p[n - 1] == ' ' || p[n - 1] == '\t'))
            n--;
        if (n == tl && strncasecmp(p, token, tl) == 0)
            return 1;
        p = next;
    }
    return 0;
}

static int parse_length(const char *s, long long *out)
{
    size_t n = strspn(s, "0123456789");
    if (n == 0 || n > 18 || s[n] != '\0')
        return -1;
    *out = atoll(s);
    return 0;
}

static int parse_request(http_request *req)
{
    req->nheaders = 0;
    req->content_length = -1;
    req->chunked = 0;
    req->query = req->ws_key = req->ws_protocol = "";

    char *line = req->buf;
    char *next = strstr(line, "\r\n");
    *next = '\0';
    next += 2;

    char *path = strchr(line, ' ');
    if (!path || path == line)
        return -1;
    *path++ = '\0';
    char *ver = strchr(path, ' ');
    if (!ver || path[0] != '/')
        return -1;
    *ver++ = '\0';
    req->method = line;
    req->path = path;
    req->keep_alive = strcmp(ver, "HTTP/1.1") == 0;
    char *q = strchr(path, '?');
    if (q) {
        *q = '\0';
        req->query = q + 1;
    }

    int upgrade = 0, connection = 0;
    req->version13 = 0;
    for (line = next; (next = strstr(line, "\r\n")) && next != line; line = next) {
        *next = '\0';
        next += 2;
        char *value = strchr(line, ':');
        if (!value)
            return -1;
        *value++ = '\0';
        value += strspn(value, " \t");
        size_t n = strlen(value);
        while (n > 0 && (value[n - 1] == ' ' || value[n - 1] == '\t'))
            value[--n] = '\0';
        /* Some values are echoed back: refuse bare CR/LF and other controls. */
        for (size_t i = 0; i < n; i++)
            if ((unsigned char)value[i] < 0x20 && value[i] != '\t')
                return -1;

        if (req->nheaders < HTTP_MAX_HEADERS) {
            req->names[req->nheaders] = line;
            req->values[req->nheaders++] = value;
        }
        if (strcasecmp(line, "Content-Length") == 0) {
            if (parse_length(value, &req->content_length) < 0)
                return -1;
        } else if (strcasecmp(line, "Transfer-Encoding") == 0) {
            req->chunked |= has_token(value, "chunked");
        } else if (strcasecmp(line, "Upgrade") == 0) {
            upgrade |= has_token(value, "websocket");
        } else if (strcasecmp(line, "Connection") == 0) {
            connection |= has_token(value, "upgrade");
            if (has_token(value, "close"))
                req->keep_alive = 0;
        } else if (strcasecmp(line, "Sec-WebSocket-Key") == 0) {
            req->ws_key = value;
        } else if (strcasecmp(line, "Sec-WebSocket-Protocol") == 0) {
            req->ws_protocol = value;
        } else if (strcasecmp(line, "Sec-WebSocket-Version") == 0) {
            req->version13 = strcmp(value, "13") == 0;
        }
    }
    req->is_websocket = upgrade && connection && req->ws_key[0] != '\0';
    return 0;
}

int http_read_request(http_reader *r, http_request *req, const char **err)
{
    size_t used = 0;
    for (;;) {
        /* Byte-wise from the buffer so body/pipelined bytes stay in the reader. */
        if (used == HTTP_MAX_HEADER) {
            *err = "HTTP header too large";
            return -1;
        }
        if (http_read_some(r, req->buf + used, 1) != 1) {
            *err = "connection closed or timed out during request";
            return used ? -1 : 1;
        }
        if (req->buf[used] == '\0') {
            *err = "NUL byte in request";
            return -1;
        }
        used++;
        if (used >= 4 && memcmp(req->buf + used - 4, "\r\n\r\n", 4) == 0)
            break;
    }
    req->buf[used] = '\0';
    if (parse_request(req) < 0) {
        *err = "malformed HTTP request";
        return -1;
    }
    return 0;
}
