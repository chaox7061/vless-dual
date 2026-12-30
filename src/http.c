#include "http.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <sys/socket.h>

void http_reader_init(http_reader *r, int fd)
{
    r->fd = fd;
    r->raw_len = 0;
}

ssize_t http_read_some(http_reader *r, void *buf, size_t len)
{
    if (r->raw_len > 0) {
        size_t n = r->raw_len < len ? r->raw_len : len;
        memcpy(buf, r->raw, n);
        memmove(r->raw, r->raw + n, r->raw_len - n);
        r->raw_len -= n;
        return (ssize_t)n;
    }
    for (;;) {
        ssize_t n = recv(r->fd, buf, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        return n;
    }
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

int http_send_all(int fd, const void *data, size_t len)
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

const char *http_header_get(const http_request *req, const char *name)
{
    for (int i = 0; i < req->nheaders; i++) {
        if (strcasecmp(req->names[i], name) == 0)
            return req->values[i];
    }
    return NULL;
}

int http_value_has_token(const char *value, const char *token)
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

static int parse_request(char *text, http_request *req)
{
    memset(req, 0, sizeof(*req));
    req->content_length = -1;
    req->version13 = -1;

    char *line = text;
    char *next = strstr(line, "\r\n");
    if (!next)
        return -1;
    *next = '\0';
    next += 2;

    /* Request line: <method> <path> HTTP/1.1 */
    char *method_end = strchr(line, ' ');
    if (!method_end)
        return -1;
    size_t mlen = (size_t)(method_end - line);
    if (mlen == 0 || mlen >= sizeof(req->method))
        return -1;
    memcpy(req->method, line, mlen);
    req->method[mlen] = '\0';

    char *path = method_end + 1;
    char *path_end = strchr(path, ' ');
    if (!path_end)
        return -1;
    *path_end = '\0';
    if (path[0] != '/')
        return -1;

    char *q = strchr(path, '?');
    if (q) {
        *q = '\0';
        if (strlen(q + 1) >= sizeof(req->query))
            return -1;
        strcpy(req->query, q + 1);
    }
    if (strlen(path) >= sizeof(req->path))
        return -1;
    strcpy(req->path, path);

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

        if (req->nheaders < HTTP_MAX_HEADERS && strlen(name) < 64) {
            int i = req->nheaders++;
            strcpy(req->names[i], name);
            header_value_copy(req->values[i], sizeof(req->values[i]), value);
        }

        if (strcasecmp(name, "Content-Length") == 0) {
            char v[32];
            header_value_copy(v, sizeof(v), value);
            req->content_length = strtoll(v, NULL, 10);
        } else if (strcasecmp(name, "Transfer-Encoding") == 0) {
            if (http_value_has_token(value, "chunked"))
                req->chunked = 1;
        } else if (strcasecmp(name, "Upgrade") == 0) {
            if (http_value_has_token(value, "websocket"))
                req->has_upgrade = 1;
        } else if (strcasecmp(name, "Connection") == 0) {
            if (http_value_has_token(value, "upgrade"))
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

    req->is_websocket = req->has_upgrade && req->has_connection && req->ws_key[0] != '\0';
    return 0;
}

int http_read_request(http_reader *r, http_request *req, char *err, size_t errlen)
{
    static char buf[HTTP_MAX_HEADER + 1];
    size_t used = 0;
    char *header_end = NULL;

    for (;;) {
        if (used == HTTP_MAX_HEADER) {
            snprintf(err, errlen, "HTTP header too large");
            return -1;
        }
        ssize_t n = recv(r->fd, buf + used, HTTP_MAX_HEADER - used, 0);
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
        if (leftover > sizeof(r->raw)) {
            snprintf(err, errlen, "too many bytes after HTTP header");
            return -1;
        }
        memcpy(r->raw, header_end + 4, leftover);
        r->raw_len = leftover;
    }
    buf[header_len] = '\0';

    if (parse_request(buf, req) < 0) {
        snprintf(err, errlen, "malformed HTTP request");
        return -1;
    }
    return 0;
}
