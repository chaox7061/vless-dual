#ifndef HTTP_H
#define HTTP_H

#include <stddef.h>
#include <sys/types.h>
#include <sys/uio.h>

#define HTTP_MAX_HEADER 16384
#define HTTP_MAX_HEADERS 96

/* Buffered socket reader; unread bytes survive across requests (keep-alive). */
typedef struct {
    int fd;
    size_t pos, len;
    unsigned char raw[HTTP_MAX_HEADER];
} http_reader;

void http_reader_init(http_reader *r, int fd);
static inline size_t http_buffered(const http_reader *r) { return r->len - r->pos; }
ssize_t http_read_some(http_reader *r, void *buf, size_t len);
int http_read_full(http_reader *r, void *buf, size_t len);

/* All strings point into buf, so nothing is truncated and nothing is shared. */
typedef struct {
    char buf[HTTP_MAX_HEADER + 1];
    const char *method, *path, *query;
    const char *names[HTTP_MAX_HEADERS], *values[HTTP_MAX_HEADERS];
    int nheaders;
    long long content_length; /* -1 when absent */
    int chunked;
    int keep_alive;
    int is_websocket;
    int version13;
    const char *ws_key, *ws_protocol; /* "" when absent */
} http_request;

/* 0 ok, 1 peer closed / timed out before sending anything, -1 bad request. */
int http_read_request(http_reader *r, http_request *req, const char **err);

const char *http_header_get(const http_request *req, const char *name);
int http_send_all(int fd, const void *data, size_t len);
int http_send_vec(int fd, struct iovec *iov, int cnt); /* modifies iov */
/* printf-style send; fails (sends nothing) instead of truncating. */
int http_sendf(int fd, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void http_send_status(int fd, const char *status);

#endif
