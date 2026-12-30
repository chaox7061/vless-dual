#ifndef XHTTP_H
#define XHTTP_H

#include <stddef.h>
#include <stdint.h>

#include "http.h"

/* XHTTP packet-up server (Xray-core transport/internet/splithttp):
 *   uplink:   POST /path/<session>/<seq>
 *   downlink: GET  /path/<session>   (chunked) */

#define XHTTP_PADDING_MIN 100
#define XHTTP_PADDING_MAX 1000
#define XHTTP_MAX_PACKET_BYTES 1000000

typedef struct {
    const char *path;
    int padding_check;
    const uint8_t *uuids;
    size_t nuuids;
} xhttp_config;

/* Handles one parsed request. Returns 1 if the connection can be reused. */
int xhttp_handle_request(http_reader *hr, const http_request *req, const xhttp_config *cfg);

#endif
