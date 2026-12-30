#ifndef XHTTP_H
#define XHTTP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "http.h"
#include "stream.h"

/* XHTTP (Xray-core transport/internet/splithttp) server, CDN-compatible
 * packet-up mode only:
 *
 *   - uplink:   POST /path/<session>/<seq>  (body = one packet, immediate 200)
 *   - downlink: GET  /path/<session>        (chunked response = byte stream)
 *
 * This matches the Xray client's default "auto" mode and works through CDNs
 * over plain HTTP/1.1. stream-one and stream-up are intentionally not
 * supported: they need full-duplex or streaming-upload requests that CDNs
 * do not forward. */

#define XHTTP_PADDING_MIN 100
#define XHTTP_PADDING_MAX 1000
#define XHTTP_MAX_PACKET_BYTES 1000000

typedef struct {
    int fd;
    http_reader hr;

    /* Upstream request body state (packet-up uploads). */
    int chunked;
    long long remaining; /* Content-Length bytes left; -1 = read until close */
    unsigned long long chunk_left;
    int body_done;

    int resp_started;
    int resp_done;
} xhttp_conn;

void xhttp_conn_init(xhttp_conn *x, http_reader *hr);

/* Handles one XHTTP connection completely (request head already parsed):
 * packet-up POST, GET downlink session (runs the VLESS proxy loop), CORS
 * preflight, or an error response. The caller closes the connection fd. */
void xhttp_handle_connection(xhttp_conn *x, const http_request *req,
                             const char *expect_path, int padding_check,
                             const uint8_t *uuids, size_t nuuids,
                             char *err, size_t errlen);

/* Reads the request body (de-chunked). Used for packet-up uploads. Returns
 * bytes read, 0 on body end, -1 on error. */
ssize_t xhttp_read(xhttp_conn *x, void *buf, size_t len);

/* Downlink chunk write / finish (GET sessions). */
int xhttp_write(xhttp_conn *x, const void *data, size_t len);
void xhttp_finish(xhttp_conn *x);

#endif
