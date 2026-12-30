#include "proxy.h"

#include <errno.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/select.h>
#include <sys/socket.h>

#include "http.h"

#define IO_CHUNK 16384
#define UDP_MAX_PACKET 65535

int g_idle_timeout = 300;

void log_msg(const char *fmt, ...)
{
    char ts[32];
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);

    fprintf(stderr, "[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

int wait_io(int client_fd, int target_fd, int client_buf_pending,
            int *client_ready, int *target_ready)
{
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(client_fd, &rf);
    FD_SET(target_fd, &rf);
    int maxfd = client_fd > target_fd ? client_fd : target_fd;
    struct timeval tv = {g_idle_timeout, 0};
    if (client_buf_pending) {
        tv.tv_sec = 0;
        tv.tv_usec = 0;
    }

    int r;
    do {
        r = select(maxfd + 1, &rf, NULL, NULL, &tv);
    } while (r < 0 && errno == EINTR);
    if (r < 0)
        return -1;
    if (r == 0 && !client_buf_pending) {
        log_msg("idle timeout, closing connection");
        return -1;
    }

    *client_ready = client_buf_pending || FD_ISSET(client_fd, &rf);
    *target_ready = FD_ISSET(target_fd, &rf) != 0;
    return 0;
}

void relay_tcp(xstream *st, int target_fd)
{
    unsigned char buf[IO_CHUNK];
    int client_eof = 0;

    for (;;) {
        int client_ready = 0, target_ready = 0;
        if (!client_eof) {
            if (wait_io(st->wait_fd, target_fd, xstream_pending(st),
                        &client_ready, &target_ready) < 0)
                break;
        } else {
            /* Upstream is done: half-close the target and drain the downlink. */
            fd_set rf;
            FD_ZERO(&rf);
            FD_SET(target_fd, &rf);
            struct timeval tv = {g_idle_timeout, 0};
            int r;
            do {
                r = select(target_fd + 1, &rf, NULL, NULL, &tv);
            } while (r < 0 && errno == EINTR);
            if (r <= 0)
                break;
            target_ready = 1;
        }

        if (client_ready) {
            ssize_t n = xstream_read(st, buf, sizeof(buf));
            if (n == 0) {
                client_eof = 1;
                shutdown(target_fd, SHUT_WR);
            } else if (n < 0) {
                break;
            } else if (http_send_all(target_fd, buf, (size_t)n) < 0) {
                break;
            }
        }

        if (target_ready) {
            ssize_t n = recv(target_fd, buf, sizeof(buf), 0);
            if (n <= 0)
                break;
            if (xstream_write(st, buf, (size_t)n) < 0)
                break;
        }
    }
}

/* VLESS/UDP body: datagrams prefixed with a 2-byte big-endian length. */
void relay_udp(xstream *st, int target_fd)
{
    unsigned char buf[IO_CHUNK];
    unsigned char stream[UDP_MAX_PACKET + 2];
    size_t stream_len = 0;
    unsigned char packet[UDP_MAX_PACKET];

    for (;;) {
        int client_ready, target_ready;
        if (wait_io(st->wait_fd, target_fd, xstream_pending(st),
                    &client_ready, &target_ready) < 0)
            break;

        if (client_ready) {
            ssize_t n = xstream_read(st, buf, sizeof(buf));
            if (n <= 0)
                break;
            if (stream_len + (size_t)n > sizeof(stream))
                break; /* corrupt length prefix */

            for (ssize_t i = 0; i < n; i++) {
                stream[stream_len++] = buf[i];
                if (stream_len < 2)
                    continue;
                size_t pkt_len = ((size_t)stream[0] << 8) | stream[1];
                if (pkt_len == 0)
                    goto out;
                if (stream_len < 2 + pkt_len)
                    continue;
                memcpy(packet, stream + 2, pkt_len);
                if (send(target_fd, packet, pkt_len, MSG_NOSIGNAL) < 0)
                    goto out;
                memmove(stream, stream + 2 + pkt_len, stream_len - 2 - pkt_len);
                stream_len -= 2 + pkt_len;
            }
        }

        if (target_ready) {
            ssize_t n = recv(target_fd, packet, sizeof(packet), 0);
            if (n <= 0)
                break;
            unsigned char framed[UDP_MAX_PACKET + 2];
            framed[0] = (unsigned char)((size_t)n >> 8);
            framed[1] = (unsigned char)n;
            memcpy(framed + 2, packet, (size_t)n);
            if (xstream_write(st, framed, (size_t)n + 2) < 0)
                break;
        }
    }
out:
    return;
}

int connect_target(const vless_request *req)
{
    char port[8];
    snprintf(port, sizeof(port), "%u", req->port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = req->command == VLESS_CMD_UDP ? SOCK_DGRAM : SOCK_STREAM;

    struct addrinfo *result = NULL;
    int r = getaddrinfo(req->address, port, &hints, &result);
    if (r != 0) {
        log_msg("getaddrinfo(%s) failed: %s", req->address, gai_strerror(r));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = result; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    return fd;
}
