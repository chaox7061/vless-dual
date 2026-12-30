#ifndef XHTTP_H
#define XHTTP_H

#include <stddef.h>
#include <sys/types.h>

#include "http.h"
#include "stream.h"

/* XHTTP (Xray-core transport/internet/splithttp) server, stream-one mode.
 *
 * One HTTP request carries one proxied connection, full duplex:
 *   - request body  = upstream byte stream (Content-Length or chunked)
 *   - response body = downstream byte stream (chunked, flushed per chunk)
 *
 * Requests carrying a session id in the path (stream-up / packet-up /
 * stream-down modes) are rejected: those need session management and are
 * not part of this implementation. */

#define XHTTP_PADDING_MIN 100
#define XHTTP_PADDING_MAX 1000

typedef struct {
    int fd;
    http_reader hr;

    /* Upstream request body state. */
    int chunked;
    long long remaining; /* Content-Length bytes left; -1 = read until close */
    unsigned long long chunk_left;
    int body_done;

    int resp_started;
    int resp_done;
} xhttp_conn;

void xhttp_conn_init(xhttp_conn *x, http_reader *hr);

/* Validates an already-parsed XHTTP request and sends the 200 response head.
 * expect_path is the configured URL path prefix; padding_check enables the
 * Xray-compatible x_padding validation (Referer query or URL query,
 * length XHTTP_PADDING_MIN..XHTTP_PADDING_MAX).
 * Returns 0 = stream ready, 1 = request fully handled (e.g. CORS preflight),
 * -1 = error (an HTTP error response was sent). */
int xhttp_server_handshake(xhttp_conn *x, const http_request *req,
                           const char *expect_path, int padding_check,
                           char *err, size_t errlen);

/* Upstream stream read: de-chunks the request body. Returns bytes read,
 * 0 on body end, -1 on error. */
ssize_t xhttp_read(xhttp_conn *x, void *buf, size_t len);

/* Non-zero when body bytes are already buffered. */
int xhttp_pending(const xhttp_conn *x);

/* Downstream stream write: sends one chunk of the response body. */
int xhttp_write(xhttp_conn *x, const void *data, size_t len);

/* Ends the response body (final chunk). */
void xhttp_finish(xhttp_conn *x);

/* Adapter exposing an XHTTP connection as a generic xstream. */
void xhttp_stream_init(xstream *st, xhttp_conn *x);

#endif
