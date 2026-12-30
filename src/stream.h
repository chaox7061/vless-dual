#ifndef STREAM_H
#define STREAM_H

#include <stddef.h>
#include <sys/types.h>

/* Transport-agnostic byte stream used by the VLESS codec and the relay.
 * Implemented by the WebSocket transport (ws.c) and the XHTTP transport
 * (xhttp.c); both expose downstream data as discrete write chunks. */
typedef struct xstream xstream;
struct xstream {
    int fd;
    /* Descriptor to wait on for upstream readability (client socket, or the
     * session wakeup pipe for packet-up sessions). */
    int wait_fd;
    void *ctx;
    ssize_t (*read)(xstream *st, void *buf, size_t len);
    int (*pending)(xstream *st);
    int (*write)(xstream *st, const void *data, size_t len);
    void (*shutdown)(xstream *st);
};

static inline ssize_t xstream_read(xstream *st, void *buf, size_t len)
{
    return st->read(st, buf, len);
}

static inline int xstream_read_full(xstream *st, void *buf, size_t len)
{
    unsigned char *p = buf;
    while (len > 0) {
        ssize_t n = st->read(st, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static inline int xstream_pending(xstream *st)
{
    return st->pending(st);
}

static inline int xstream_write(xstream *st, const void *data, size_t len)
{
    return st->write(st, data, len);
}

static inline void xstream_shutdown(xstream *st)
{
    if (st->shutdown)
        st->shutdown(st);
}

#endif
