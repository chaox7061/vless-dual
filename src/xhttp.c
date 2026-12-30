#include "xhttp.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <sys/socket.h>

#include "proxy.h"
#include "vless.h"

void xhttp_conn_init(xhttp_conn *x, http_reader *hr)
{
    memset(x, 0, sizeof(*x));
    x->fd = hr->fd;
    x->hr = *hr;
    x->remaining = -1;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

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

/* Xray-compatible x_padding validation: Referer query preferred, then the
 * request URL query; length must be within XHTTP_PADDING_MIN..MAX. */
static int check_padding(xhttp_conn *x, const http_request *req,
                         char *err, size_t errlen)
{
    char padding[2048];
    int plen = -1;
    const char *referer = http_header_get(req, "Referer");
    if (referer && *referer) {
        const char *q = strchr(referer, '?');
        if (q)
            plen = query_get(q + 1, "x_padding", padding, sizeof(padding));
    } else {
        plen = query_get(req->query, "x_padding", padding, sizeof(padding));
    }
    if (plen < XHTTP_PADDING_MIN || plen > XHTTP_PADDING_MAX) {
        send_error(x, "400 Bad Request", err, errlen, "invalid or missing x_padding");
        return -1;
    }
    return 0;
}

/* 200 response head for a downlink GET (SSE-style stream, chunked). */
static int send_ok_head(xhttp_conn *x, const http_request *req)
{
    const char *origin = http_header_get(req, "Origin");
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
    if (http_send_all(x->fd, response, (size_t)n) < 0)
        return -1;
    x->resp_started = 1;
    return 0;
}

static void send_packet_ok(xhttp_conn *x, const http_request *req)
{
    const char *origin = http_header_get(req, "Origin");
    char response[512];
    int n = snprintf(response, sizeof(response),
                     "HTTP/1.1 200 OK\r\n"
                     "Access-Control-Allow-Origin: %s\r\n"
                     "Cache-Control: no-store\r\n"
                     "Content-Length: 0\r\n\r\n",
                     origin ? origin : "*");
    http_send_all(x->fd, response, (size_t)n);
}

/* ------------------------------------------------------------------ */
/* Request body reading (packet-up uploads)                            */
/* ------------------------------------------------------------------ */

/* Reads one CRLF-terminated line (without the terminator). */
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
/* Sessions (packet-up uplink + GET downlink)                          */
/* ------------------------------------------------------------------ */

typedef struct xhttp_packet {
    uint64_t seq;
    unsigned char *data;
    size_t len;
    struct xhttp_packet *next;
} xhttp_packet;

typedef struct xhttp_session {
    char id[128];
    int refs; /* includes the registry reference while linked */
    pthread_mutex_t mu;
    pthread_cond_t cond;

    xhttp_packet *heap; /* ascending by seq; head is the next expected packet */
    size_t heap_len;
    uint64_t next_seq;

    int closed;
    int get_bound;
    xhttp_conn *down; /* GET response writer */

    int wake_r, wake_w; /* pipe signalled by packet uploaders */
    time_t created;
    struct xhttp_session *next;
} xhttp_session;

#define SESSION_MAX_BUFFERED 128
#define SESSION_IDLE_REAP_SECS 30

static pthread_mutex_t g_sessions_mu = PTHREAD_MUTEX_INITIALIZER;
static xhttp_session *g_sessions;

static void session_free(xhttp_session *s)
{
    xhttp_packet *p = s->heap;
    while (p) {
        xhttp_packet *n = p->next;
        free(p->data);
        free(p);
        p = n;
    }
    if (s->wake_r >= 0)
        close(s->wake_r);
    if (s->wake_w >= 0)
        close(s->wake_w);
    pthread_cond_destroy(&s->cond);
    pthread_mutex_destroy(&s->mu);
    free(s);
}

static void session_put(xhttp_session *s)
{
    pthread_mutex_lock(&g_sessions_mu);
    s->refs--;
    int free_it = (s->refs == 0);
    pthread_mutex_unlock(&g_sessions_mu);
    if (free_it)
        session_free(s);
}

static void sessions_reap_locked(time_t now)
{
    xhttp_session **pp = &g_sessions;
    while (*pp) {
        xhttp_session *s = *pp;
        if (!s->get_bound && !s->closed && now - s->created > SESSION_IDLE_REAP_SECS) {
            *pp = s->next; /* unlink */
            pthread_mutex_lock(&s->mu);
            s->closed = 1;
            pthread_cond_broadcast(&s->cond);
            pthread_mutex_unlock(&s->mu);
            s->refs--; /* registry reference */
            if (s->refs == 0)
                session_free(s);
        } else {
            pp = &(*pp)->next;
        }
    }
}

static xhttp_session *session_get(const char *id)
{
    time_t now = time(NULL);
    pthread_mutex_lock(&g_sessions_mu);
    sessions_reap_locked(now);
    for (xhttp_session *s = g_sessions; s; s = s->next) {
        if (strcmp(s->id, id) == 0) {
            s->refs++;
            pthread_mutex_unlock(&g_sessions_mu);
            return s;
        }
    }

    xhttp_session *s = calloc(1, sizeof(*s));
    if (!s) {
        pthread_mutex_unlock(&g_sessions_mu);
        return NULL;
    }
    strcpy(s->id, id);
    s->refs = 2; /* caller + registry */
    s->wake_r = s->wake_w = -1;
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cond, NULL);

    int p[2];
    if (pipe(p) != 0) {
        pthread_mutex_unlock(&g_sessions_mu);
        session_free(s);
        return NULL;
    }
    s->wake_r = p[0];
    s->wake_w = p[1];
    fcntl(s->wake_r, F_SETFL, O_NONBLOCK);
    fcntl(s->wake_w, F_SETFL, O_NONBLOCK);

    s->created = now;
    s->next = g_sessions;
    g_sessions = s;
    pthread_mutex_unlock(&g_sessions_mu);
    return s;
}

/* Unlinks the session from the registry and drops the caller reference.
 * Used when the GET downlink finishes. */
static void session_close_get(xhttp_session *s)
{
    pthread_mutex_lock(&g_sessions_mu);
    xhttp_session **pp = &g_sessions;
    while (*pp) {
        if (*pp == s) {
            *pp = s->next;
            break;
        }
        pp = &(*pp)->next;
    }
    s->refs--; /* registry reference */
    pthread_mutex_unlock(&g_sessions_mu);
    session_put(s);
}

/* Returns 0 on success, -1 when the session is closed, -2 when the reorder
 * buffer is too large. */
static int session_push(xhttp_session *s, uint64_t seq,
                        const unsigned char *data, size_t len)
{
    pthread_mutex_lock(&s->mu);
    if (s->closed) {
        pthread_mutex_unlock(&s->mu);
        return -1;
    }
    if (seq < s->next_seq) { /* stale duplicate */
        pthread_mutex_unlock(&s->mu);
        return 0;
    }
    if (s->heap_len >= SESSION_MAX_BUFFERED) {
        pthread_mutex_unlock(&s->mu);
        return -2;
    }

    xhttp_packet *p = malloc(sizeof(*p));
    if (!p) {
        pthread_mutex_unlock(&s->mu);
        return -2;
    }
    p->data = malloc(len ? len : 1);
    if (!p->data) {
        free(p);
        pthread_mutex_unlock(&s->mu);
        return -2;
    }
    memcpy(p->data, data, len);
    p->len = len;
    p->seq = seq;

    xhttp_packet **pp = &s->heap;
    while (*pp && (*pp)->seq < seq)
        pp = &(*pp)->next;
    p->next = *pp;
    *pp = p;
    s->heap_len++;

    pthread_cond_signal(&s->cond);
    pthread_mutex_unlock(&s->mu);

    unsigned char b = 1;
    if (write(s->wake_w, &b, 1) < 0) { /* non-blocking; pending covers the rest */ }
    return 0;
}

static ssize_t session_read(xstream *st, void *buf, size_t len)
{
    xhttp_session *s = st->ctx;

    /* Drain the wakeup pipe so select() does not fire spuriously. */
    unsigned char tmp[64];
    while (read(s->wake_r, tmp, sizeof(tmp)) > 0) {}

    pthread_mutex_lock(&s->mu);
    for (;;) {
        xhttp_packet *p = s->heap;
        if (p && p->seq == s->next_seq) {
            size_t n = p->len < len ? p->len : len;
            memcpy(buf, p->data, n);
            if (n == p->len) {
                s->heap = p->next;
                s->heap_len--;
                s->next_seq++;
                free(p->data);
                free(p);
            } else {
                memmove(p->data, p->data + n, p->len - n);
                p->len -= n;
            }
            pthread_mutex_unlock(&s->mu);
            return (ssize_t)n;
        }
        if (s->closed) {
            pthread_mutex_unlock(&s->mu);
            return 0;
        }
        pthread_cond_wait(&s->cond, &s->mu);
    }
}

static int session_pending(xstream *st)
{
    xhttp_session *s = st->ctx;
    pthread_mutex_lock(&s->mu);
    int has = (s->heap != NULL && s->heap->seq == s->next_seq);
    pthread_mutex_unlock(&s->mu);
    return has;
}

static int session_write(xstream *st, const void *data, size_t len)
{
    xhttp_session *s = st->ctx;
    return xhttp_write(s->down, data, len);
}

static void session_shutdown(xstream *st)
{
    xhttp_session *s = st->ctx;
    xhttp_finish(s->down);
    pthread_mutex_lock(&s->mu);
    s->closed = 1;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->mu);
}

static void session_stream_init(xstream *st, xhttp_session *s, xhttp_conn *down)
{
    s->down = down;
    st->fd = down->fd;
    st->wait_fd = s->wake_r;
    st->ctx = s;
    st->read = session_read;
    st->pending = session_pending;
    st->write = session_write;
    st->shutdown = session_shutdown;
}

/* ------------------------------------------------------------------ */
/* packet-up request handlers                                          */
/* ------------------------------------------------------------------ */

static int handle_get(xhttp_conn *x, const http_request *req, const char *session_id,
                      int padding_check, const uint8_t *uuids, size_t nuuids,
                      char *err, size_t errlen)
{
    if (padding_check && check_padding(x, req, err, errlen) < 0)
        return 0;

    xhttp_session *s = session_get(session_id);
    if (!s) {
        send_error(x, "500 Internal Server Error", err, errlen, "out of memory");
        return 0;
    }

    pthread_mutex_lock(&s->mu);
    if (s->get_bound) {
        pthread_mutex_unlock(&s->mu);
        session_put(s);
        send_error(x, "403 Forbidden", err, errlen, "duplicate GET on session");
        return 0;
    }
    s->get_bound = 1;
    pthread_mutex_unlock(&s->mu);

    if (send_ok_head(x, req) < 0) {
        session_put(s);
        return 0;
    }

    xstream st;
    session_stream_init(&st, s, x);

    vless_request vreq;
    if (vless_read_request(&st, uuids, nuuids, &vreq, err, errlen) < 0) {
        log_msg("VLESS header rejected (xhttp session %s): %s", session_id, err);
        xstream_shutdown(&st);
        session_close_get(s);
        return 0;
    }

    log_msg("VLESS %s request -> %s:%u (xhttp packet-up %s)",
            vreq.command == VLESS_CMD_UDP ? "UDP" : "TCP",
            vreq.address, vreq.port, session_id);

    int tfd = connect_target(&vreq);
    if (tfd < 0) {
        log_msg("connect to %s:%u failed", vreq.address, vreq.port);
        xstream_shutdown(&st);
        session_close_get(s);
        return 0;
    }

    vless_write_response(&st);

    if (vreq.command == VLESS_CMD_UDP)
        relay_udp(&st, tfd);
    else
        relay_tcp(&st, tfd);

    close(tfd);
    xstream_shutdown(&st);
    session_close_get(s);
    return 0;
}

static int handle_packet(xhttp_conn *x, const http_request *req, const char *session_id,
                         const char *seq_str, int padding_check,
                         char *err, size_t errlen)
{
    if (padding_check && check_padding(x, req, err, errlen) < 0)
        return 0;

    char *end = NULL;
    uint64_t seq = strtoull(seq_str, &end, 10);
    if (end == seq_str) {
        send_error(x, "400 Bad Request", err, errlen, "invalid seq");
        return 0;
    }

    unsigned char *body = malloc(XHTTP_MAX_PACKET_BYTES);
    if (!body) {
        send_error(x, "500 Internal Server Error", err, errlen, "out of memory");
        return 0;
    }

    size_t len = 0;
    int rc = 0;
    for (;;) {
        if (len >= XHTTP_MAX_PACKET_BYTES) {
            rc = -2;
            break;
        }
        ssize_t n = xhttp_read(x, body + len, XHTTP_MAX_PACKET_BYTES - len);
        if (n < 0) {
            rc = -1;
            break;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }

    if (rc == -2) {
        free(body);
        send_error(x, "413 Request Entity Too Large", err, errlen, "packet too large");
        return 0;
    }
    if (rc == -1) {
        free(body);
        send_error(x, "400 Bad Request", err, errlen, "failed to read packet body");
        return 0;
    }

    xhttp_session *s = session_get(session_id);
    if (!s) {
        free(body);
        send_error(x, "500 Internal Server Error", err, errlen, "out of memory");
        return 0;
    }

    rc = 0;
    if (len > 0)
        rc = session_push(s, seq, body, len);
    free(body);
    session_put(s);

    if (rc == -1) {
        send_error(x, "409 Conflict", err, errlen, "session closed");
        return 0;
    }
    if (rc == -2) {
        send_error(x, "500 Internal Server Error", err, errlen, "too many buffered packets");
        return 0;
    }

    send_packet_ok(x, req);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Entry point                                                         */
/* ------------------------------------------------------------------ */

void xhttp_handle_connection(xhttp_conn *x, const http_request *req,
                             const char *expect_path, int padding_check,
                             const uint8_t *uuids, size_t nuuids,
                             char *err, size_t errlen)
{
    x->chunked = req->chunked;
    x->remaining = req->chunked ? -1 : req->content_length;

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
        http_send_all(x->fd, response, (size_t)n);
        x->resp_done = 1;
        return;
    }

    /* Path classification. Anything after the configured path is
     * <session>[/<seq>] (default meta placement is the path). */
    size_t plen = strlen(expect_path);
    if (strncmp(req->path, expect_path, plen) != 0) {
        send_error(x, "404 Not Found", err, errlen, "unknown path");
        return;
    }
    const char *rest = req->path + plen;
    while (*rest == '/')
        rest++;

    char session_id[128] = "";
    char seq[32] = "";
    if (*rest) {
        const char *slash = strchr(rest, '/');
        size_t n = slash ? (size_t)(slash - rest) : strlen(rest);
        if (n == 0 || n >= sizeof(session_id)) {
            send_error(x, "400 Bad Request", err, errlen, "invalid session id");
            return;
        }
        memcpy(session_id, rest, n);
        session_id[n] = '\0';
        if (slash) {
            const char *s2 = slash + 1;
            if (*s2 == '\0' || strchr(s2, '/') || strlen(s2) >= sizeof(seq)) {
                send_error(x, "400 Bad Request", err, errlen, "invalid request path");
                return;
            }
            strcpy(seq, s2);
        }
    }

    int is_get = strcmp(req->method, "GET") == 0;

    if (!*rest) {
        if (is_get)
            send_error(x, "400 Bad Request", err, errlen,
                       "GET without session is not supported");
        else
            send_error(x, "400 Bad Request", err, errlen,
                       "stream-one mode is not supported; use packet-up (CDN compatible)");
        return;
    }

    if (!*seq) {
        if (!is_get) {
            send_error(x, "400 Bad Request", err, errlen,
                       "stream-up mode is not supported; use packet-up");
            return;
        }
        handle_get(x, req, session_id, padding_check, uuids, nuuids, err, errlen);
        return;
    }

    if (is_get) {
        send_error(x, "400 Bad Request", err, errlen, "GET with seq is not supported");
        return;
    }

    handle_packet(x, req, session_id, seq, padding_check, err, errlen);
}
