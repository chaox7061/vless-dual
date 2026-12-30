#include "xhttp.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <sys/socket.h>

void xhttp_conn_init(xhttp_conn *x, http_reader *hr)
{
    memset(x, 0, sizeof(*x));
    x->fd = hr->fd;
    x->hr = *hr;
    x->remaining = -1;
}

/* Extracts a query parameter value (no percent-decoding; sufficient for the
 * padding alphabet). Returns length or -1 when absent. */
static int query_get(const char *query, const char *key, char *out, size_t outcap)
{
    if (!query)
        return -1;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        const char *end = strchr(p, '&');
        if (!end)
            end = p + strlen(p);
        if ((size_t)(end - p) > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t n = (size_t)(end - p) - klen - 1;
            if (n >= outcap)
                n = outcap - 1;
            memcpy(out, p + klen + 1, n);
            out[n] = '\0';
            return (int)n;
        }
        p = *end ? end + 1 : end;
    }
    return -1;
}

static void send_error(xhttp_conn *x, const char *status, char *err, size_t errlen,
                       const char *message)
{
    char response[128];
    int n = snprintf(response, sizeof(response),
                     "HTTP/1.1 %s\r\nContent-Length: 0\r\n\r\n", status);
    http_send_all(x->fd, response, (size_t)n);
    snprintf(err, errlen, "%s", message);
}

static void random_padding(char *out, size_t outcap)
{
    static int seeded;
    if (!seeded) {
        srand((unsigned)(time(NULL) ^ getpid()));
        seeded = 1;
    }
    int len = XHTTP_PADDING_MIN + rand() % (XHTTP_PADDING_MAX - XHTTP_PADDING_MIN + 1);
    if ((size_t)len >= outcap)
        len = (int)outcap - 1;
    memset(out, 'X', (size_t)len);
    out[len] = '\0';
}

int xhttp_server_handshake(xhttp_conn *x, const http_request *req,
                           const char *expect_path, int padding_check,
                           char *err, size_t errlen)
{
    const char *origin = http_header_get(req, "Origin");

    /* CORS preflight: answered and forgotten. */
    if (strcmp(req->method, "OPTIONS") == 0 &&
        http_header_get(req, "Access-Control-Request-Method") != NULL) {
        const char *req_method = http_header_get(req, "Access-Control-Request-Method");
        const char *req_headers = http_header_get(req, "Access-Control-Request-Headers");
        char response[1024];
        int n = snprintf(response, sizeof(response),
                         "HTTP/1.1 200 OK\r\n"
                         "Access-Control-Allow-Origin: %s\r\n"
                         "Access-Control-Allow-Methods: %s\r\n"
                         "Access-Control-Allow-Headers: %s\r\n"
                         "Content-Length: 0\r\n\r\n",
                         origin ? origin : "*",
                         req_method ? req_method : "*",
                         req_headers ? req_headers : "*");
        if (http_send_all(x->fd, response, (size_t)n) < 0) {
            snprintf(err, errlen, "failed to send preflight response");
            return -1;
        }
        x->resp_done = 1;
        return 1;
    }

    if (strcmp(req->method, "GET") == 0) {
        send_error(x, "400 Bad Request", err, errlen,
                   "GET without session is not supported (stream-one requires a body)");
        return -1;
    }

    /* Path prefix check; anything beyond the configured path would be a
     * session id, which only stream-up/packet-up modes use. */
    size_t plen = strlen(expect_path);
    if (strncmp(req->path, expect_path, plen) != 0) {
        send_error(x, "404 Not Found", err, errlen, "unknown path");
        return -1;
    }
    const char *rest = req->path + plen;
    if (*rest != '\0' && strcmp(rest, "/") != 0) {
        send_error(x, "400 Bad Request", err, errlen,
                   "session modes (stream-up/packet-up/stream-down) are not supported");
        return -1;
    }

    if (padding_check) {
        char padding[2048];
        int plen_pad = -1;
        const char *referer = http_header_get(req, "Referer");
        if (referer && *referer) {
            const char *q = strchr(referer, '?');
            if (q)
                plen_pad = query_get(q + 1, "x_padding", padding, sizeof(padding));
        } else {
            plen_pad = query_get(req->query, "x_padding", padding, sizeof(padding));
        }
        if (plen_pad < XHTTP_PADDING_MIN || plen_pad > XHTTP_PADDING_MAX) {
            send_error(x, "400 Bad Request", err, errlen, "invalid or missing x_padding");
            return -1;
        }
    }

    x->chunked = req->chunked;
    x->remaining = req->chunked ? -1 : req->content_length;

    char pad[XHTTP_PADDING_MAX + 1];
    random_padding(pad, sizeof(pad));

    char response[1024 + XHTTP_PADDING_MAX];
    int n = snprintf(response, sizeof(response),
                     "HTTP/1.1 200 OK\r\n"
                     "Access-Control-Allow-Origin: %s\r\n"
                     "X-Padding: %s\r\n"
                     "X-Accel-Buffering: no\r\n"
                     "Cache-Control: no-store\r\n"
                     "Content-Type: text/event-stream\r\n"
                     "Transfer-Encoding: chunked\r\n"
                     "\r\n",
                     origin ? origin : "*", pad);
    if (http_send_all(x->fd, response, (size_t)n) < 0) {
        snprintf(err, errlen, "failed to send response head");
        return -1;
    }
    x->resp_started = 1;
    return 0;
}

/* Reads one CRLF-terminated line (without the terminator). Returns length. */
static int read_line(xhttp_conn *x, char *out, size_t outcap)
{
    size_t n = 0;
    for (;;) {
        unsigned char c;
        if (http_read_full(&x->hr, &c, 1) < 0)
            return -1;
        if (c == '\n')
            break;
        if (c != '\r') {
            if (n + 1 >= outcap)
                return -1;
            out[n++] = (char)c;
        }
    }
    out[n] = '\0';
    return (int)n;
}

ssize_t xhttp_read(xhttp_conn *x, void *buf, size_t len)
{
    if (x->body_done)
        return 0;

    if (x->chunked) {
        if (x->chunk_left == 0) {
            char line[64];
            if (read_line(x, line, sizeof(line)) < 0)
                return -1;
            char *end = NULL;
            unsigned long long size = strtoull(line, &end, 16);
            if (end == line)
                return -1;
            if (size == 0) {
                /* Trailers: read lines until an empty one. */
                for (;;) {
                    if (read_line(x, line, sizeof(line)) < 0)
                        return -1;
                    if (line[0] == '\0')
                        break;
                }
                x->body_done = 1;
                return 0;
            }
            x->chunk_left = size;
        }

        size_t want = len;
        if ((unsigned long long)want > x->chunk_left)
            want = (size_t)x->chunk_left;
        ssize_t n = http_read_some(&x->hr, buf, want);
        if (n <= 0)
            return -1;
        x->chunk_left -= (unsigned long long)n;
        if (x->chunk_left == 0) {
            unsigned char crlf[2];
            if (http_read_full(&x->hr, crlf, 2) < 0)
                return -1;
        }
        return n;
    }

    if (x->remaining == 0) {
        x->body_done = 1;
        return 0;
    }

    size_t want = len;
    if (x->remaining > 0 && (unsigned long long)want > (unsigned long long)x->remaining)
        want = (size_t)x->remaining;
    ssize_t n = http_read_some(&x->hr, buf, want);
    if (n <= 0) {
        x->body_done = 1;
        return n == 0 ? 0 : -1;
    }
    if (x->remaining > 0) {
        x->remaining -= n;
        if (x->remaining == 0)
            x->body_done = 1;
    }
    return n;
}

int xhttp_pending(const xhttp_conn *x)
{
    return x->hr.raw_len > 0;
}

int xhttp_write(xhttp_conn *x, const void *data, size_t len)
{
    if (!x->resp_started || x->resp_done || len == 0)
        return len == 0 ? 0 : -1;

    char header[24];
    int n = snprintf(header, sizeof(header), "%llx\r\n", (unsigned long long)len);
    if (http_send_all(x->fd, header, (size_t)n) < 0)
        return -1;
    if (http_send_all(x->fd, data, len) < 0)
        return -1;
    if (http_send_all(x->fd, "\r\n", 2) < 0)
        return -1;
    return 0;
}

void xhttp_finish(xhttp_conn *x)
{
    if (x->resp_started && !x->resp_done) {
        http_send_all(x->fd, "0\r\n\r\n", 5);
        x->resp_done = 1;
    }
}

/* ------------------------------------------------------------------ */
/* xstream adapter                                                     */
/* ------------------------------------------------------------------ */

static ssize_t xh_s_read(xstream *st, void *buf, size_t len)
{
    return xhttp_read(st->ctx, buf, len);
}

static int xh_s_pending(xstream *st)
{
    return xhttp_pending(st->ctx);
}

static int xh_s_write(xstream *st, const void *data, size_t len)
{
    return xhttp_write(st->ctx, data, len);
}

static void xh_s_shutdown(xstream *st)
{
    xhttp_finish(st->ctx);
}

void xhttp_stream_init(xstream *st, xhttp_conn *x)
{
    st->fd = x->fd;
    st->ctx = x;
    st->read = xh_s_read;
    st->pending = xh_s_pending;
    st->write = xh_s_write;
    st->shutdown = xh_s_shutdown;
}
