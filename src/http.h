#ifndef HTTP_H
#define HTTP_H

#include <stddef.h>
#include <sys/types.h>

#define HTTP_MAX_HEADER 16384
#define HTTP_MAX_HEADERS 32

/* Buffered reader over a socket; bytes past the current parser position are
 * kept so body bytes that arrived with the request head are not lost. */
typedef struct {
    int fd;
    /* Body bytes that arrived with the request head. http_read_request never
     * reads more than HTTP_MAX_HEADER bytes, so this always holds the leftover. */
    unsigned char raw[HTTP_MAX_HEADER];
    size_t raw_len;
} http_reader;

void http_reader_init(http_reader *r, int fd);
ssize_t http_read_some(http_reader *r, void *buf, size_t len);
int http_read_full(http_reader *r, void *buf, size_t len);

typedef struct {
    char method[16];
    char path[1024];  /* path without query string */
    char query[2048]; /* raw query string, without '?' */

    char names[HTTP_MAX_HEADERS][64];
    char values[HTTP_MAX_HEADERS][2048];
    int nheaders;

    long long content_length; /* -1 when absent */
    int chunked;              /* Transfer-Encoding: chunked */

    /* Derived WebSocket upgrade fields */
    int is_websocket;
    int has_upgrade;
    int has_connection;
    int version13; /* 1 = 13, 0 = other, -1 = absent */
    char ws_key[256];
    char ws_protocol[2048];
} http_request;

/* Reads and parses one HTTP request head. Leaves body bytes in the reader.
 * Returns 0 on success, -1 on error (err receives a message). */
int http_read_request(http_reader *r, http_request *req, char *err, size_t errlen);

const char *http_header_get(const http_request *req, const char *name);

/* send() loop that handles EINTR and uses MSG_NOSIGNAL. Returns 0 on success. */
int http_send_all(int fd, const void *data, size_t len);

/* Case-insensitive token search in a header value (e.g. "keep-alive, Upgrade"). */
int http_value_has_token(const char *value, const char *token);

#endif
