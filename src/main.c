/* vless-ws-server: VLESS server over WebSocket and XHTTP (plaintext origin).
 *
 * Terminates WebSocket (RFC 6455) or XHTTP packet-up (Xray-core
 * transport/internet/splithttp, CDN compatible) and VLESS (Xray-core wire
 * format) at the origin, then relays to the requested destination. Intended
 * to sit behind a CDN that terminates TLS toward clients and forwards
 * plaintext HTTP to us. Both transports are auto-detected on one port.
 *
 * Usage: vless-ws-server -l <host:port> -u <uuid> [-u <uuid>...] [-w /path]
 *                        [-m ws|xhttp|both] [-X on|off] [-t idle_timeout_seconds]
 */

#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <sys/socket.h>

#include "http.h"
#include "proxy.h"
#include "vless.h"
#include "ws.h"
#include "xhttp.h"

#define MAX_USERS 16

static uint8_t g_uuids[MAX_USERS][16];
static size_t g_nuuids;
static char g_path[256] = "/ws";
static int g_mode_ws = 1;
static int g_mode_xhttp = 1;
static int g_xhttp_padding_check = 1;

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

static void handle_ws(int cfd, http_reader *hr, const http_request *req)
{
    char err[256];
    ws_conn ws;
    ws_conn_init(&ws, hr);
    if (ws_server_handshake(&ws, req, g_path, err, sizeof(err)) < 0) {
        log_msg("handshake failed: %s", err);
        ws_conn_destroy(&ws);
        close(cfd);
        return;
    }

    xstream st;
    ws_stream_init(&st, &ws);

    vless_request vreq;
    if (vless_read_request(&st, &g_uuids[0][0], g_nuuids, &vreq, err, sizeof(err)) < 0) {
        log_msg("VLESS header rejected: %s", err);
        ws_send_close(&ws, 1008);
        goto fail;
    }

    log_msg("VLESS %s request -> %s:%u (ws)",
            vreq.command == VLESS_CMD_UDP ? "UDP" : "TCP",
            vreq.address, vreq.port);

    int tfd = connect_target(&vreq);
    if (tfd < 0) {
        log_msg("connect to %s:%u failed", vreq.address, vreq.port);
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
    ws_conn_destroy(&ws);
    close(cfd);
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

    if (req.is_websocket && g_mode_ws) {
        handle_ws(cfd, &hr, &req);
        return NULL;
    }

    if (g_mode_xhttp && !req.is_websocket) {
        xhttp_conn xh;
        xhttp_conn_init(&xh, &hr);
        xhttp_handle_connection(&xh, &req, g_path, g_xhttp_padding_check,
                                &g_uuids[0][0], g_nuuids, err, sizeof(err));
        close(cfd);
        return NULL;
    }

    log_msg("unsupported request (method %s, path %s)", req.method, req.path);
    http_send_all(cfd, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", 39);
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
            g_mode_xhttp ? "xhttp(packet-up)" : "");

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
