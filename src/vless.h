#ifndef VLESS_H
#define VLESS_H

#include <stddef.h>
#include <stdint.h>

#include "stream.h"

/* Wire values, from Xray-core common/protocol/headers.go and payload.go. */
#define VLESS_HEADER_TIMEOUT_MS 30000
#define VLESS_VERSION 0x00
#define VLESS_CMD_TCP 0x01
#define VLESS_CMD_UDP 0x02
#define VLESS_CMD_MUX 0x03
#define VLESS_CMD_RVS 0x04

#define VLESS_ATYPE_IPV4 0x01
#define VLESS_ATYPE_DOMAIN 0x02
#define VLESS_ATYPE_IPV6 0x03

typedef struct {
    uint8_t command;
    uint16_t port;
    uint8_t addr_type;
    char address[256]; /* printable form: IPv4 string, domain, or IPv6 string */
    uint8_t uuid[16];
} vless_request;

/* Parses a VLESS request header from the transport stream.
 * uuids/nuuids is the set of accepted user IDs. Returns 0 on success, -1 on error. */
int vless_read_request(xstream *st, const uint8_t *uuids, size_t nuuids,
                       vless_request *out, char *err, size_t errlen);

/* Writes the 2-byte response header (version + zero addons length). */
int vless_write_response(xstream *st);

/* Parses a canonical UUID string (8-4-4-4-12 hex) into 16 bytes. Returns 0 on success. */
int vless_uuid_parse(const char *str, uint8_t out[16]);

#endif
