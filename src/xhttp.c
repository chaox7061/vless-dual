#include "xhttp.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "proxy.h"
#include "vless.h"

#define SESSION_MAX_BUFFERED 128
#define SESSION_MAX_BYTES (4u << 20)   /* per session, beyond which POSTs wait */
#define GLOBAL_MAX_BYTES (128u << 20)  /* hard cap over all sessions */
#define MAX_SESSIONS 2048
#define SESSION_IDLE_REAP_SECS 30
#define BACKPRESSURE_SECS 30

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

static int reject(int fd, const char *status, const char *why)
{
    log_msg("xhttp %s: %s", status, why);
    http_send_status(fd, status);
    return 0;
}

static size_t random_padding_len(void)
{
    static __thread unsigned seed;
    if (!seed)
        seed = (unsigned)mono_ms() ^ (unsigned)(uintptr_t)&seed;
    return XHTTP_PADDING_MIN + (size_t)rand_r(&seed) % (XHTTP_PADDING_MAX - XHTTP_PADDING_MIN + 1);
}

/* Referer query preferred, then the request query (as Xray does). */
static int padding_ok(const http_request *req)
{
    char padding[XHTTP_PADDING_MAX + 2]; /* one spare so oversize is detected */
    const char *query = req->query;
    const char *referer = http_header_get(req, "Referer");
    if (referer && *referer) {
        query = strchr(referer, '?');
        query = query ? query + 1 : NULL;
    }
    int n = query_get(query, "x_padding", padding, sizeof(padding));
    return n >= XHTTP_PADDING_MIN && n <= XHTTP_PADDING_MAX;
}

/* ---------------- sessions ---------------- */

typedef struct packet {
    uint64_t seq;
    size_t len, off;
    struct packet *next;
    unsigned char data[];
} packet;

typedef struct session {
    char id[128];
    int refs, bound;          /* guarded by g_mu */
    long long created;
    struct session *next;     /* guarded by g_mu */

    pthread_mutex_t mu;       /* guards everything below */
    pthread_cond_t space;
    packet *queue;            /* ascending seq */
    size_t count, bytes;
    uint64_t next_seq;
    int closed;
    int wake_r, wake_w;
    int down_fd;              /* owned by the GET thread */
} session;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static session *g_sessions;
static int g_nsessions;
static size_t g_bytes; /* atomic */

static void session_drop_queue(session *s) /* s->mu held or sole owner */
{
    while (s->queue) {
        packet *p = s->queue;
        s->queue = p->next;
        free(p);
    }
    __atomic_sub_fetch(&g_bytes, s->bytes, __ATOMIC_RELAXED);
    s->bytes = s->count = 0;
}

static void session_put_locked(session *s)
{
    if (--s->refs)
        return;
    session_drop_queue(s);
    close(s->wake_r);
    close(s->wake_w);
    pthread_cond_destroy(&s->space);
    pthread_mutex_destroy(&s->mu);
    free(s);
    g_nsessions--;
}

static void session_put(session *s)
{
    pthread_mutex_lock(&g_mu);
    session_put_locked(s);
    pthread_mutex_unlock(&g_mu);
}

/* Remove from the registry (idempotent) and drop the registry reference. */
static void session_unlink_locked(session *s)
{
    for (session **pp = &g_sessions; *pp; pp = &(*pp)->next) {
        if (*pp != s)
            continue;
        *pp = s->next;
        pthread_mutex_lock(&s->mu);
        s->closed = 1;
        session_drop_queue(s);
        pthread_cond_broadcast(&s->space);
        pthread_mutex_unlock(&s->mu);
        session_put_locked(s);
        return;
    }
}

static void reap_locked(void)
{
    long long limit = mono_ms() - SESSION_IDLE_REAP_SECS * 1000LL;
    session *s = g_sessions;
    while (s) {
        session *next = s->next;
        if (!s->bound && s->created < limit)
            session_unlink_locked(s);
        s = next;
    }
}

/* Periodic reaping, so orphaned uploads are freed even on a quiet server. */
static void *reaper(void *arg)
{
    for (;;) {
        sleep(10);
        pthread_mutex_lock(&g_mu);
        reap_locked();
        pthread_mutex_unlock(&g_mu);
    }
    return arg;
}

static void start_reaper(void)
{
    pthread_t t;
    if (pthread_create(&t, NULL, reaper, NULL) == 0)
        pthread_detach(t);
}

static session *session_get(const char *id)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, start_reaper);

    pthread_mutex_lock(&g_mu);
    session *s = g_sessions;
    while (s && strcmp(s->id, id) != 0)
        s = s->next;
    if (s) {
        s->refs++;
    } else if (g_nsessions < MAX_SESSIONS && (s = calloc(1, sizeof(*s)))) {
        int p[2];
        if (pipe2(p, O_NONBLOCK | O_CLOEXEC) != 0) {
            free(s);
            s = NULL;
        } else {
            snprintf(s->id, sizeof(s->id), "%s", id);
            s->wake_r = p[0];
            s->wake_w = p[1];
            s->refs = 2; /* caller + registry */
            s->created = mono_ms();
            pthread_mutex_init(&s->mu, NULL);
            pthread_cond_init(&s->space, NULL);
            s->next = g_sessions;
            g_sessions = s;
            g_nsessions++;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return s;
}

/* Takes ownership of p. 0 ok, -1 session closed, -2 buffer limit. */
static int session_push(session *s, packet *p)
{
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += BACKPRESSURE_SECS;

    int rc = 0;
    pthread_mutex_lock(&s->mu);
    /* Backpressure: delay the 200 while full. The packet the reader is waiting
     * for is always admitted, otherwise the queue could never drain. */
    while (!s->closed && p->seq > s->next_seq &&
           (s->count >= SESSION_MAX_BUFFERED || s->bytes >= SESSION_MAX_BYTES)) {
        if (pthread_cond_timedwait(&s->space, &s->mu, &until) != 0) {
            rc = -2;
            break;
        }
    }
    packet **pp = &s->queue;
    while (*pp && (*pp)->seq < p->seq)
        pp = &(*pp)->next;

    if (s->closed)
        rc = -1;
    if (rc || p->seq < s->next_seq || (*pp && (*pp)->seq == p->seq)) {
        free(p); /* error or duplicate */
    } else if (__atomic_add_fetch(&g_bytes, p->len, __ATOMIC_RELAXED) > GLOBAL_MAX_BYTES) {
        __atomic_sub_fetch(&g_bytes, p->len, __ATOMIC_RELAXED);
        free(p);
        rc = -2;
    } else {
        p->next = *pp;
        *pp = p;
        s->count++;
        s->bytes += p->len;
        unsigned char b = 1;
        if (write(s->wake_w, &b, 1) < 0) { /* pipe full: a wakeup is already queued */ }
    }
    pthread_mutex_unlock(&s->mu);
    return rc;
}

static void session_pop(session *s) /* s->mu held */
{
    packet *p = s->queue;
    s->queue = p->next;
    s->count--;
    s->bytes -= p->len;
    s->next_seq++;
    __atomic_sub_fetch(&g_bytes, p->len, __ATOMIC_RELAXED);
    free(p);
    pthread_cond_broadcast(&s->space);
}

/* Never blocks: a wakeup for an out-of-order packet must not stall the downlink. */
static ssize_t session_read(xstream *st, void *buf, size_t len)
{
    session *s = st->ctx;
    unsigned char tmp[64];
    while (read(s->wake_r, tmp, sizeof(tmp)) > 0) {}

    pthread_mutex_lock(&s->mu);
    while (s->queue && s->queue->seq == s->next_seq && s->queue->len == 0)
        session_pop(s);
    ssize_t result = s->closed ? 0 : XS_AGAIN;
    packet *p = s->queue;
    if (p && p->seq == s->next_seq) {
        size_t n = p->len - p->off < len ? p->len - p->off : len;
        memcpy(buf, p->data + p->off, n);
        p->off += n;
        if (p->off == p->len)
            session_pop(s);
        result = (ssize_t)n;
    }
    pthread_mutex_unlock(&s->mu);
    return result;
}

static int session_pending(xstream *st)
{
    session *s = st->ctx;
    pthread_mutex_lock(&s->mu);
    int has = s->queue && s->queue->seq == s->next_seq;
    pthread_mutex_unlock(&s->mu);
    return has;
}

static int session_write(xstream *st, const void *data, size_t len)
{
    session *s = st->ctx;
    if (len == 0)
        return 0;
    char head[24];
    int n = snprintf(head, sizeof(head), "%zx\r\n", len);
    struct iovec v[3] = {{head, (size_t)n}, {(void *)data, len}, {"\r\n", 2}};
    return http_send_vec(s->down_fd, v, 3);
}

/* ---------------- request handlers ---------------- */

static int handle_get(int fd, const http_request *req, const char *id, const xhttp_config *cfg)
{
    session *s = session_get(id);
    if (!s)
        return reject(fd, "503 Service Unavailable", "session limit");

    pthread_mutex_lock(&g_mu);
    int dup = s->bound;
    s->bound = 1;
    pthread_mutex_unlock(&g_mu);
    if (dup) {
        session_put(s);
        return reject(fd, "403 Forbidden", "duplicate GET on session");
    }

    const char *origin = http_header_get(req, "Origin");
    char pad[XHTTP_PADDING_MAX + 1];
    size_t plen = random_padding_len();
    memset(pad, 'X', plen);
    pad[plen] = '\0';

    xstream st = {fd, s->wake_r, s, session_read, session_pending, session_write, NULL};
    s->down_fd = fd;
    if (http_sendf(fd,
                   "HTTP/1.1 200 OK\r\n"
                   "Access-Control-Allow-Origin: %s\r\n"
                   "X-Padding: %s\r\n"
                   "X-Accel-Buffering: no\r\n"
                   "Cache-Control: no-store\r\n"
                   "Content-Type: text/event-stream\r\n"
                   "Transfer-Encoding: chunked\r\n"
                   "Connection: close\r\n\r\n",
                   origin ? origin : "*", pad) == 0) {
        vless_request vreq;
        char err[128];
        if (vless_read_request(&st, cfg->uuids, cfg->nuuids, &vreq, err, sizeof(err)) < 0) {
            log_msg("VLESS header rejected (xhttp): %s", err);
        } else {
            log_msg("VLESS %s request -> %s:%u (xhttp)",
                    vreq.command == VLESS_CMD_UDP ? "UDP" : "TCP", vreq.address, vreq.port);
            if (proxy_run(&st, &vreq) < 0)
                log_msg("connect to %s:%u failed", vreq.address, vreq.port);
        }
        http_send_all(fd, "0\r\n\r\n", 5);
    }

    pthread_mutex_lock(&g_mu);
    session_unlink_locked(s);
    session_put_locked(s);
    pthread_mutex_unlock(&g_mu);
    return 0;
}

static int read_line(http_reader *r, char *out, size_t cap)
{
    size_t n = 0;
    for (;;) {
        unsigned char c;
        if (http_read_full(r, &c, 1) < 0)
            return -1;
        if (c == '\n')
            break;
        if (c != '\r') {
            if (n + 1 >= cap)
                return -1;
            out[n++] = (char)c;
        }
    }
    out[n] = '\0';
    return 0;
}

/* Reads a Content-Length or chunked body into a new packet.
 * 0 ok, -1 bad body, -2 too large, -3 no memory. */
static int read_body(http_reader *r, const http_request *req, packet **out)
{
    size_t cap = 0, len = 0;
    if (!req->chunked) {
        if (req->content_length > XHTTP_MAX_PACKET_BYTES)
            return -2;
        cap = req->content_length > 0 ? (size_t)req->content_length : 0;
    }
    packet *p = malloc(sizeof(*p) + cap);
    if (!p)
        return -3;
    int rc = 0;
    if (!req->chunked) {
        if (cap && http_read_full(r, p->data, cap) < 0)
            rc = -1;
        len = cap;
    } else {
        char line[128];
        int trailers = 0;
        for (;;) {
            char *end;
            if (read_line(r, line, sizeof(line)) < 0) {
                rc = -1;
                break;
            }
            unsigned long long size = strtoull(line, &end, 16);
            if (end == line) {
                rc = -1;
                break;
            }
            if (size == 0) {
                do {
                    if (read_line(r, line, sizeof(line)) < 0 || ++trailers > 32)
                        rc = -1;
                } while (!rc && line[0]);
                break;
            }
            if (size > XHTTP_MAX_PACKET_BYTES - len) {
                rc = -2;
                break;
            }
            if (len + size > cap) {
                cap = (len + size) * 2;
                packet *np = realloc(p, sizeof(*p) + cap);
                if (!np) {
                    rc = -3;
                    break;
                }
                p = np;
            }
            if (http_read_full(r, p->data + len, (size_t)size) < 0 ||
                read_line(r, line, sizeof(line)) < 0 || line[0]) {
                rc = -1;
                break;
            }
            len += (size_t)size;
        }
    }
    if (rc) {
        free(p);
        return rc;
    }
    p->len = len;
    p->off = 0;
    *out = p;
    return 0;
}

static int handle_packet(http_reader *hr, const http_request *req, const char *id,
                         const char *seq_str)
{
    int fd = hr->fd;
    size_t digits = strspn(seq_str, "0123456789");
    if (!digits || digits > 19 || seq_str[digits])
        return reject(fd, "400 Bad Request", "invalid seq");

    packet *p = NULL;
    int rc = read_body(hr, req, &p);
    if (rc == -2)
        return reject(fd, "413 Request Entity Too Large", "packet too large");
    if (rc)
        return reject(fd, rc == -1 ? "400 Bad Request" : "500 Internal Server Error",
                      "failed to read packet body");
    p->seq = strtoull(seq_str, NULL, 10);

    session *s = session_get(id);
    if (!s) {
        free(p);
        return reject(fd, "503 Service Unavailable", "session limit");
    }
    rc = session_push(s, p);
    session_put(s);
    if (rc)
        return reject(fd, rc == -1 ? "409 Conflict" : "503 Service Unavailable",
                      rc == -1 ? "session closed" : "buffer full");

    const char *origin = http_header_get(req, "Origin");
    if (http_sendf(fd,
                   "HTTP/1.1 200 OK\r\n"
                   "Access-Control-Allow-Origin: %s\r\n"
                   "Cache-Control: no-store\r\n"
                   "Content-Length: 0\r\n%s\r\n",
                   origin ? origin : "*",
                   req->keep_alive ? "" : "Connection: close\r\n") < 0)
        return 0;
    return req->keep_alive;
}

int xhttp_handle_request(http_reader *hr, const http_request *req, const xhttp_config *cfg)
{
    int fd = hr->fd;
    const char *origin = http_header_get(req, "Origin");
    const char *want = http_header_get(req, "Access-Control-Request-Method");

    if (strcmp(req->method, "OPTIONS") == 0 && want) {
        const char *headers = http_header_get(req, "Access-Control-Request-Headers");
        http_sendf(fd,
                   "HTTP/1.1 200 OK\r\n"
                   "Access-Control-Allow-Origin: %s\r\n"
                   "Access-Control-Allow-Methods: %s\r\n"
                   "Access-Control-Allow-Headers: %s\r\n"
                   "Content-Length: 0\r\nConnection: close\r\n\r\n",
                   origin ? origin : "*", want, headers ? headers : "*");
        return 0;
    }

    /* <path>[/]<session>[/<seq>]; the prefix must end on a segment boundary. */
    size_t plen = strlen(cfg->path);
    if (strncmp(req->path, cfg->path, plen) != 0 ||
        (cfg->path[plen - 1] != '/' && req->path[plen] && req->path[plen] != '/'))
        return reject(fd, "404 Not Found", "unknown path");
    const char *rest = req->path + plen;
    while (*rest == '/')
        rest++;

    char id[128];
    size_t n = strcspn(rest, "/");
    if (n >= sizeof(id))
        return reject(fd, "400 Bad Request", "invalid session id");
    memcpy(id, rest, n);
    id[n] = '\0';
    const char *seq = rest[n] ? rest + n + 1 : NULL;

    int is_get = strcmp(req->method, "GET") == 0;
    if (!n)
        return reject(fd, "400 Bad Request", "no session (stream-one is not supported)");
    if (is_get ? seq != NULL : (seq == NULL || strcmp(req->method, "POST") != 0))
        return reject(fd, "400 Bad Request", "unsupported mode; use packet-up");
    if (cfg->padding_check && !padding_ok(req))
        return reject(fd, "400 Bad Request", "invalid or missing x_padding");

    if (is_get)
        return handle_get(fd, req, id, cfg);
    return handle_packet(hr, req, id, seq);
}
