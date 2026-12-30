#ifndef WS_H
#define WS_H

#include <stddef.h>
#include <sys/types.h>

#define WS_MAX_FRAME (1u << 20)

typedef struct {
    int fd;

    /* Bytes read from the socket beyond what the current parser consumed. */
    unsigned char raw[4096];
    size_t raw_len;

    /* Early data decoded from the Sec-WebSocket-Protocol header. */
    unsigned char *early;
    size_t early_len;
    size_t early_pos;

    /* Payload of the current data frame. */
    unsigned char *frame;
    size_t frame_len;
    size_t frame_pos;

    int close_sent;
    int dead;
} ws_conn;

void ws_conn_init(ws_conn *w, int fd);
void ws_conn_destroy(ws_conn *w);

/* Server-side HTTP Upgrade handshake. expect_path may be NULL to accept any path.
 * On success the connection is a WebSocket stream. Returns 0 on success, -1 on error
 * (err receives a message; an HTTP error response is sent when possible). */
int ws_server_handshake(ws_conn *w, const char *expect_path, char *err, size_t errlen);

/* Stream read of WebSocket data payload (text/binary/continuation frames all count).
 * Control frames are handled internally. Returns bytes read, 0 on orderly close, -1 on error. */
ssize_t ws_read(ws_conn *w, void *buf, size_t len);
int ws_read_full(ws_conn *w, void *buf, size_t len);

/* Non-zero when buffered payload remains that a selective wait would not wake for. */
int ws_pending(const ws_conn *w);

/* Send one binary frame (server frames are never masked). */
int ws_write_frame(ws_conn *w, const void *data, size_t len);

/* Send a close frame with the given status code (1000 normal, 1002 protocol, 1008 policy, 1011 error). */
int ws_send_close(ws_conn *w, unsigned short code);

#endif
