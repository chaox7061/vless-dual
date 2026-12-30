#include "proxy.h"

#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#include "http.h"

#define IO_CHUNK 65536
#define UDP_MAX_PACKET 65535
#define CONNECT_TIMEOUT_MS 10000

int g_idle_timeout = 300;

/* One stdio call per line so concurrent threads cannot interleave. */
void log_msg(const char *fmt, ...)
{
    char ts[32], msg[1024];
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    fprintf(stderr, "[%s] %s\n", ts, msg);
}

void set_io_timeout(int fd, int seconds)
{
    struct timeval tv = {seconds, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int connect_timeout(int fd, const struct sockaddr *sa, socklen_t len)
{
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    if (connect(fd, sa, len) < 0) {
        if (errno != EINPROGRESS)
            return -1;
        struct pollfd pf = {fd, POLLOUT, 0};
        int r, soerr = 0;
        do {
            r = poll(&pf, 1, CONNECT_TIMEOUT_MS);
        } while (r < 0 && errno == EINTR);
        socklen_t sl = sizeof(soerr);
        if (r <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr)
            return -1;
    }
    return fcntl(fd, F_SETFL, flags) < 0 ? -1 : 0;
}

int connect_target(const vless_request *req)
{
    char port[8];
    snprintf(port, sizeof(port), "%u", req->port);
    struct addrinfo hints = {0}, *result = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = req->command == VLESS_CMD_UDP ? SOCK_DGRAM : SOCK_STREAM;
    int r = getaddrinfo(req->address, port, &hints, &result);
    if (r != 0) {
        log_msg("getaddrinfo(%s) failed: %s", req->address, gai_strerror(r));
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *ai = result; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (connect_timeout(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    if (fd >= 0) {
        int one = 1;
        if (req->command == VLESS_CMD_TCP) {
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
        }
        set_io_timeout(fd, g_idle_timeout);
    }
    return fd;
}

/* VLESS/UDP uplink: 2-byte big-endian length + datagram, any segmentation. */
typedef struct {
    size_t len;
    unsigned char data[UDP_MAX_PACKET + 2 + IO_CHUNK];
} udp_buf;

static int udp_forward(udp_buf *u, int fd)
{
    size_t off = 0;
    while (u->len - off >= 2) {
        size_t n = ((size_t)u->data[off] << 8) | u->data[off + 1];
        if (n == 0)
            return -1;
        if (u->len - off - 2 < n)
            break;
        /* A refused/oversized datagram is just lost, as usual for UDP. */
        if (send(fd, u->data + off + 2, n, MSG_NOSIGNAL) < 0 &&
            errno != ECONNREFUSED && errno != EMSGSIZE && errno != ENOBUFS)
            return -1;
        off += 2 + n;
    }
    memmove(u->data, u->data + off, u->len - off);
    u->len -= off;
    return 0;
}

static void relay(xstream *st, int tfd, int udp, unsigned char *buf, udp_buf *u)
{
    int client_eof = 0;
    /* For XHTTP the client socket is not the wait fd: watch it for hang-up. */
    int watch_hup = st->fd != st->wait_fd;

    for (;;) {
        int pending = !client_eof && st->pending(st);
        struct pollfd pf[3] = {
            {client_eof ? -1 : st->wait_fd, POLLIN, 0},
            {tfd, POLLIN, 0},
            {watch_hup ? st->fd : -1, POLLRDHUP, 0},
        };
        int r = poll(pf, 3, pending ? 0 : g_idle_timeout * 1000);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        if (r == 0 && !pending) {
            log_msg("idle timeout, closing connection");
            return;
        }
        if (pf[2].revents)
            return;

        if (!client_eof && (pending || pf[0].revents)) {
            unsigned char *dst = udp ? u->data + u->len : buf;
            ssize_t n = st->read(st, dst, IO_CHUNK);
            if (n == 0) {
                if (udp)
                    return;
                client_eof = 1;
                shutdown(tfd, SHUT_WR);
            } else if (n > 0) {
                if (udp) {
                    u->len += (size_t)n;
                    if (udp_forward(u, tfd) < 0)
                        return;
                } else if (http_send_all(tfd, buf, (size_t)n) < 0) {
                    return;
                }
            } else if (n != XS_AGAIN) {
                return;
            }
        }

        if (pf[1].revents) {
            /* For UDP keep 2 bytes in front of the datagram for its length. */
            size_t head = udp ? 2 : 0;
            ssize_t n = recv(tfd, buf + head, udp ? UDP_MAX_PACKET : IO_CHUNK, 0);
            if (n < 0 && (errno == EINTR || (udp && errno == ECONNREFUSED)))
                continue;
            if (n < 0 || (n == 0 && !udp))
                return;
            if (udp) {
                buf[0] = (unsigned char)(n >> 8);
                buf[1] = (unsigned char)n;
            }
            if (st->write(st, buf, (size_t)n + head) < 0)
                return;
        }
    }
}

int proxy_run(xstream *st, const vless_request *req)
{
    int udp = req->command == VLESS_CMD_UDP;
    unsigned char *buf = malloc(UDP_MAX_PACKET + 2);
    udp_buf *u = udp ? malloc(sizeof(*u)) : NULL;
    int tfd = -1;
    if (buf && (!udp || u))
        tfd = connect_target(req);
    if (tfd >= 0) {
        if (u)
            u->len = 0;
        if (vless_write_response(st) == 0)
            relay(st, tfd, udp, buf, u);
        close(tfd);
    }
    free(u);
    free(buf);
    return tfd >= 0 ? 0 : -1;
}
