#ifndef STREAM_H
#define STREAM_H

#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <sys/types.h>
#include <time.h>

/* read(): >0 bytes, 0 EOF, -1 error, XS_AGAIN nothing yet (only control
 * traffic or an out-of-order packet arrived). Callers wait on wait_fd. */
#define XS_AGAIN (-2)

typedef struct xstream xstream;
struct xstream {
    int fd;      /* client socket */
    int wait_fd; /* client socket, or the session wakeup pipe */
    void *ctx;
    ssize_t (*read)(xstream *st, void *buf, size_t len);
    int (*pending)(xstream *st);
    int (*write)(xstream *st, const void *data, size_t len);
    void (*shutdown)(xstream *st);
};

static inline long long mono_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Read exactly len bytes before the absolute deadline (mono_ms). */
static inline int xstream_read_full(xstream *st, void *buf, size_t len, long long deadline)
{
    unsigned char *p = buf;
    while (len > 0) {
        long long left = deadline - mono_ms();
        if (left <= 0)
            return -1;
        ssize_t n = st->read(st, p, len);
        if (n == XS_AGAIN) {
            if (!st->pending(st)) {
                struct pollfd pf = {st->wait_fd, POLLIN, 0};
                if (poll(&pf, 1, (int)left) < 0 && errno != EINTR)
                    return -1;
            }
            continue;
        }
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

#endif
