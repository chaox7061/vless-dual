#ifndef WS_H
#define WS_H

#include <stdint.h>

#include "http.h"
#include "stream.h"

#define WS_MAX_FRAME (1u << 20)

typedef struct {
    http_reader *hr;
    unsigned char *early; /* decoded Sec-WebSocket-Protocol early data */
    size_t early_len, early_pos;
    /* Current data frame: payload is streamed and unmasked in place. */
    uint64_t left;
    unsigned char mask[4];
    unsigned mask_pos;
    int close_sent;
    int dead;
} ws_conn;

void ws_conn_init(ws_conn *w, http_reader *hr);
void ws_conn_destroy(ws_conn *w);
int ws_server_handshake(ws_conn *w, const http_request *req, const char *path,
                        const char **err);
int ws_send_close(ws_conn *w, unsigned short code);
void ws_stream_init(xstream *st, ws_conn *w);

#endif
