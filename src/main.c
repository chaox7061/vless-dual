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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/resource.h>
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

static int g_max_conns = 1024;
static int g_conns; /* atomic */

#define REQUEST_TIMEOUT_SECS 30
#define KEEPALIVE_TIMEOUT_SECS 90

typedef struct {
    http_reader hr;
    http_request req;
} conn_state;

static void handle_ws(conn_state *c)
{
    int fd = c->hr.fd;
    const char *herr = "";
    ws_conn ws;
    ws_conn_init(&ws, &c->hr);
    if (ws_server_handshake(&ws, &c->req, g_path, &herr) < 0) {
        log_msg("handshake failed: %s", herr);
        ws_conn_destroy(&ws);
        return;
    }

    xstream st;
    ws_stream_init(&st, &ws);
    vless_request vreq;
    char err[128];
    if (vless_read_request(&st, &g_uuids[0][0], g_nuuids, &vreq, err, sizeof(err)) < 0) {
        log_msg("VLESS header rejected: %s", err);
        ws_send_close(&ws, 1008);
    } else {
        log_msg("VLESS %s request -> %s:%u (ws)",
                vreq.command == VLESS_CMD_UDP ? "UDP" : "TCP", vreq.address, vreq.port);
        set_io_timeout(fd, g_idle_timeout);
        if (proxy_run(&st, &vreq) < 0) {
            log_msg("connect to %s:%u failed", vreq.address, vreq.port);
            ws_send_close(&ws, 1011);
        }
        st.shutdown(&st);
    }
    ws_conn_destroy(&ws);
}

static void *handle_connection(void *arg)
{
    int fd = (int)(intptr_t)arg;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    set_io_timeout(fd, REQUEST_TIMEOUT_SECS);

    conn_state *c = malloc(sizeof(*c));
    if (c) {
        http_reader_init(&c->hr, fd);
        xhttp_config cfg = {g_path, g_xhttp_padding_check, &g_uuids[0][0], g_nuuids};
        for (;;) { /* HTTP keep-alive: CDNs reuse origin connections */
            const char *err = "";
            int r = http_read_request(&c->hr, &c->req, &err);
            if (r != 0) {
                if (r < 0) {
                    log_msg("bad HTTP request: %s", err);
                    http_send_status(fd, "400 Bad Request");
                }
                break;
            }
            if (c->req.is_websocket && g_mode_ws) {
                handle_ws(c);
                break;
            }
            if (c->req.is_websocket || !g_mode_xhttp) {
                log_msg("unsupported request (transport disabled)");
                http_send_status(fd, "400 Bad Request");
                break;
            }
            if (!xhttp_handle_request(&c->hr, &c->req, &cfg))
                break;
            set_io_timeout(fd, KEEPALIVE_TIMEOUT_SECS);
        }
        free(c);
    }
    close(fd);
    __atomic_sub_fetch(&g_conns, 1, __ATOMIC_RELAXED);
    return NULL;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s -l <host:port> -u <uuid> [-u <uuid>...] [-w /path]\n"
            "       [-m ws|xhttp|both] [-X on|off] [-t seconds] [-c max_conns]\n",
            prog);
    exit(2);
}

int main(int argc, char **argv)
{
    char listen_host[128] = "0.0.0.0";
    int listen_port = -1;

    int opt;
    while ((opt = getopt(argc, argv, "l:u:w:t:m:X:c:h")) != -1) {
        switch (opt) {
        case 'l': {
            char *colon = strrchr(optarg, ':');
            if (!colon) {
                listen_port = atoi(optarg);
            } else {
                size_t hl = (size_t)(colon - optarg);
                if (hl >= sizeof(listen_host))
                    usage(argv[0]);
                const char *host = optarg;
                if (hl >= 2 && host[0] == '[' && host[hl - 1] == ']') {
                    host++;
                    hl -= 2;
                }
                memcpy(listen_host, host, hl);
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
        case 'c':
            g_max_conns = atoi(optarg);
            if (g_max_conns <= 0)
                usage(argv[0]);
            break;
        case 't':
            g_idle_timeout = atoi(optarg);
            if (g_idle_timeout <= 0 || g_idle_timeout > 86400)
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

    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512 * 1024);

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
        if (bind(lfd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(lfd, SOMAXCONN) == 0)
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
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            log_msg("accept failed: %s", strerror(errno));
            /* Running out of descriptors is temporary: do not exit. */
            usleep(100000);
            continue;
        }
        if (__atomic_add_fetch(&g_conns, 1, __ATOMIC_RELAXED) > g_max_conns) {
            __atomic_sub_fetch(&g_conns, 1, __ATOMIC_RELAXED);
            close(cfd);
            continue;
        }
        pthread_t tid;
        if (pthread_create(&tid, &attr, handle_connection, (void *)(intptr_t)cfd) != 0) {
            log_msg("pthread_create failed");
            __atomic_sub_fetch(&g_conns, 1, __ATOMIC_RELAXED);
            close(cfd);
        }
    }
}
