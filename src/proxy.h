#ifndef PROXY_H
#define PROXY_H

#include "stream.h"
#include "vless.h"

extern int g_idle_timeout; /* seconds */

void log_msg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void set_io_timeout(int fd, int seconds);
int connect_target(const vless_request *req);

/* Connect, send the VLESS response and relay until either side ends.
 * Returns -1 if the target could not be reached. */
int proxy_run(xstream *st, const vless_request *req);

#endif
