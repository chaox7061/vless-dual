#ifndef PROXY_H
#define PROXY_H

#include <stddef.h>
#include <stdint.h>

#include "stream.h"
#include "vless.h"

extern int g_idle_timeout;

void log_msg(const char *fmt, ...);

/* Wait until either socket is readable or the idle timeout expires.
 * client_fd is the transport wait descriptor (client socket or session pipe).
 * When client_buf_pending is non-zero the wait degenerates to a poll so
 * buffered client data is forwarded immediately. */
int wait_io(int client_fd, int target_fd, int client_buf_pending,
            int *client_ready, int *target_ready);

void relay_tcp(xstream *st, int target_fd);
void relay_udp(xstream *st, int target_fd);

int connect_target(const vless_request *req);

#endif
