/* vless-ws-server: VLESS server over WebSocket and XHTTP (plaintext origin).
 *
 * Terminates WebSocket (RFC 6455) or XHTTP stream-one (Xray-core
 * transport/internet/splithttp) and VLESS (Xray-core wire format) at the
 * origin, then relays to the requested destination. Intended to sit behind a
 * CDN that terminates TLS toward clients and forwards plaintext HTTP to us.
 * Both transports are auto-detected on the same listening port.
 *
 * Usage: vless-ws-server -l <host:port> -u <uuid> [-u <uuid>...] [-w /path]
 *                        [-m ws|xhttp|both] [-X on|off] [-t idle_timeout_seconds]
 */

#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/socket.h>

#include "http.h"
#include "vless.h"
#include "ws.h"
#include "xhttp.h"

#define MAX_USERS 16
#define IO_CHUNK 16384
#define UDP_MAX_PACKET 65535

static uint8_t g_uuids[MAX_USERS][16];
static size_t g_nuuids;
static char g_path[256] = "/ws";
static int g_idle_timeout = 300;
static int g_mode_ws = 1;
static int g_mode_xhttp = 1;
static int g_xhttp_padding_check = 1;

static void log_msg(const char *fmt, ...)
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

/* Wait until either socket is readable or the idle timeout expires.
 * Returns 0 when work may proceed, -1 when the connection should end.
 * client_ready/target_ready receive which descriptors are readable.
 * When client_buf_pending is non-zero the client stream already holds bytes,
 * so the wait degenerates to a poll: buffered client data must be forwarded
 * immediately instead of blocking on the target socket. */
static int wait_io(int client_fd, int target_fd, int client_buf_pending,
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

static void relay_tcp(xstream *st, int target_fd)
{
    unsigned char buf[IO_CHUNK];
    int client_eof = 0;

    for (;;) {
        int client_ready = 0, target_ready = 0;
        if (!client_eof) {
            if (wait_io(st->fd, target_fd, xstream_pending(st), &client_ready, &target_ready) < 0)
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
static void relay_udp(xstream *st, int target_fd)
{
    unsigned char buf[IO_CHUNK];
    unsigned char stream[UDP_MAX_PACKET + 2];
    size_t stream_len = 0;
    unsigned char packet[UDP_MAX_PACKET];

    for (;;) {
        int client_ready, target_ready;
        if (wait_io(st->fd, target_fd, xstream_pending(st), &client_ready, &target_ready) < 0)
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

static int connect_target(const vless_request *req)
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

static void peer_address(int fd, char *out, size_t outlen)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    out[0] = '\0';
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) < 0)
        return;
    if (ss.ss_family == AF_INET)
        inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, out, outlen);
    else if (ss.ss_family == AF_INET6)
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&ss)->sin6_addr, out, outlen);
}

static void *handle_connection(void *arg)
{
    int cfd = (int)(long)arg;
    char err[256];

    char peer[128];
    peer_address(cfd, peer, sizeof(peer));
    log_msg("connection from %s", peer);

    http_reader hr;
    http_reader_init(&hr, cfd);
    http_request req;
    if (http_read_request(&hr, &req, err, sizeof(err)) < 0) {
        log_msg("bad HTTP request: %s", err);
        http_send_all(cfd, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", 39);
        close(cfd);
        return NULL;
    }

    ws_conn ws;
    xhttp_conn xh;
    xstream st;
    int transport = 0; /* 1 = websocket, 2 = xhttp */

    if (req.is_websocket && g_mode_ws) {
        ws_conn_init(&ws, &hr);
        if (ws_server_handshake(&ws, &req, g_path, err, sizeof(err)) < 0) {
            log_msg("handshake failed: %s", err);
            ws_conn_destroy(&ws);
            close(cfd);
            return NULL;
        }
        ws_stream_init(&st, &ws);
        transport = 1;
    } else if (g_mode_xhttp && !req.is_websocket) {
        xhttp_conn_init(&xh, &hr);
        int r = xhttp_server_handshake(&xh, &req, g_path, g_xhttp_padding_check,
                                       err, sizeof(err));
        if (r == 1) { /* CORS preflight handled */
            close(cfd);
            return NULL;
        }
        if (r < 0) {
            log_msg("xhttp handshake failed: %s", err);
            close(cfd);
            return NULL;
        }
        xhttp_stream_init(&st, &xh);
        transport = 2;
    } else {
        log_msg("unsupported request (method %s, path %s)", req.method, req.path);
        http_send_all(cfd, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", 39);
        close(cfd);
        return NULL;
    }

    vless_request vreq;
    if (vless_read_request(&st, &g_uuids[0][0], g_nuuids, &vreq, err, sizeof(err)) < 0) {
        log_msg("VLESS header rejected: %s", err);
        if (transport == 1)
            ws_send_close(&ws, 1008);
        goto fail;
    }

    log_msg("VLESS %s request -> %s:%u (%s)",
            vreq.command == VLESS_CMD_UDP ? "UDP" : "TCP",
            vreq.address, vreq.port, transport == 1 ? "ws" : "xhttp");

    int tfd = connect_target(&vreq);
    if (tfd < 0) {
        log_msg("connect to %s:%u failed", vreq.address, vreq.port);
        if (transport == 1)
            ws_send_close(&ws, 1011);
        goto fail;
    }

    vless_write_response(&st);

    if (vreq.command == VLESS_CMD_UDP)
        relay_udp(&st, tfd);
    else
        relay_tcp(&st, tfd);

    close(tfd);
fail:
    xstream_shutdown(&st);
    if (transport == 1)
        ws_conn_destroy(&ws);
    close(cfd);
    return NULL;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s -l <host:port> -u <uuid> [-u <uuid>...] [-w /path]\n"
            "       [-m ws|xhttp|both] [-X on|off] [-t seconds]\n",
            prog);
    exit(2);
}

int main(int argc, char **argv)
{
    char listen_host[128] = "0.0.0.0";
    int listen_port = -1;

    int opt;
    while ((opt = getopt(argc, argv, "l:u:w:t:m:X:h")) != -1) {
        switch (opt) {
        case 'l': {
            char *colon = strrchr(optarg, ':');
            if (!colon) {
                listen_port = atoi(optarg);
            } else {
                size_t hl = (size_t)(colon - optarg);
                if (hl >= sizeof(listen_host))
                    usage(argv[0]);
                memcpy(listen_host, optarg, hl);
                listen_host[hl] = '\0';
                listen_port = atoi(colon + 1);
            }
            break;
        }
        case 'u': {
            if (g_nuuids >= MAX_USERS || vless_uuid_parse(optarg, g_uuids[g_nuuids]) < 0) {
                fprintf(stderr, "invalid UUID: %s\n", optarg);
                return 2;
            }
            g_nuuids++;
            break;
        }
        case 'w':
            if (optarg[0] != '/' || strlen(optarg) >= sizeof(g_path)) {
                fprintf(stderr, "invalid path: %s\n", optarg);
                return 2;
            }
            strcpy(g_path, optarg);
            break;
        case 't':
            g_idle_timeout = atoi(optarg);
            if (g_idle_timeout <= 0)
                g_idle_timeout = 300;
            break;
        case 'm':
            if (strcmp(optarg, "ws") == 0) {
                g_mode_ws = 1;
                g_mode_xhttp = 0;
            } else if (strcmp(optarg, "xhttp") == 0) {
                g_mode_ws = 0;
                g_mode_xhttp = 1;
            } else if (strcmp(optarg, "both") == 0) {
                g_mode_ws = 1;
                g_mode_xhttp = 1;
            } else {
                usage(argv[0]);
            }
            break;
        case 'X':
            if (strcmp(optarg, "off") == 0)
                g_xhttp_padding_check = 0;
            else if (strcmp(optarg, "on") == 0)
                g_xhttp_padding_check = 1;
            else
                usage(argv[0]);
            break;
        default:
            usage(argv[0]);
        }
    }

    if (listen_port <= 0 || listen_port > 65535 || g_nuuids == 0)
        usage(argv[0]);

    signal(SIGPIPE, SIG_IGN);

    char port[8];
    snprintf(port, sizeof(port), "%d", listen_port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    struct addrinfo *result = NULL;
    int r = getaddrinfo(listen_host, port, &hints, &result);
    if (r != 0) {
        fprintf(stderr, "getaddrinfo failed: %s\n", gai_strerror(r));
        return 1;
    }

    int lfd = -1;
    for (struct addrinfo *ai = result; ai; ai = ai->ai_next) {
        lfd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (lfd < 0)
            continue;
        int one = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(lfd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(lfd, 128) == 0)
            break;
        close(lfd);
        lfd = -1;
    }
    freeaddrinfo(result);

    if (lfd < 0) {
        fprintf(stderr, "failed to listen on %s:%d: %s\n", listen_host, listen_port,
                strerror(errno));
        return 1;
    }

    log_msg("vless-ws-server listening on %s:%d path %s users %zu transports %s%s%s",
            listen_host, listen_port, g_path, g_nuuids,
            g_mode_ws ? "ws" : "", g_mode_ws && g_mode_xhttp ? "+" : "",
            g_mode_xhttp ? "xhttp" : "");

    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR)
                continue;
            log_msg("accept failed: %s", strerror(errno));
            break;
        }
        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_connection, (void *)(long)cfd) == 0)
            pthread_detach(tid);
        else {
            log_msg("pthread_create failed");
            close(cfd);
        }
    }
    return 0;
}
