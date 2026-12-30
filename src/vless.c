#include "vless.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

int vless_uuid_parse(const char *str, uint8_t out[16])
{
    if (strlen(str) != 36)
        return -1;
    int byte = 0;
    int high = -1;

    for (int i = 0; str[i]; i++) {
        char c = str[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-')
                return -1;
            continue;
        }
        int v;
        if (c >= '0' && c <= '9')
            v = c - '0';
        else if (c >= 'a' && c <= 'f')
            v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            v = c - 'A' + 10;
        else
            return -1;

        if (high < 0) {
            high = v;
        } else {
            if (byte >= 16)
                return -1;
            out[byte++] = (uint8_t)((high << 4) | v);
            high = -1;
        }
    }
    return byte == 16 ? 0 : -1;
}

#define READ(p, n) xstream_read_full(st, (p), (n), deadline)

int vless_read_request(xstream *st, const uint8_t *uuids, size_t nuuids,
                       vless_request *out, char *err, size_t errlen)
{
    const long long deadline = mono_ms() + VLESS_HEADER_TIMEOUT_MS;
    uint8_t version;
    if (READ(&version, 1) < 0) {
        snprintf(err, errlen, "read version failed");
        return -1;
    }
    if (version != VLESS_VERSION) {
        snprintf(err, errlen, "unsupported VLESS version 0x%02x", version);
        return -1;
    }

    if (READ(out->uuid, 16) < 0) {
        snprintf(err, errlen, "read UUID failed");
        return -1;
    }

    int known = 0;
    for (size_t i = 0; i < nuuids; i++) {
        if (memcmp(uuids + i * 16, out->uuid, 16) == 0) {
            known = 1;
            break;
        }
    }
    if (!known) {
        snprintf(err, errlen, "unknown user id");
        return -1;
    }

    /* Header addons: 1-byte length followed by that many bytes (protobuf).
     * Only the plain (length 0) form has an unencrypted body; skip whatever is present. */
    uint8_t addons_len;
    if (READ(&addons_len, 1) < 0) {
        snprintf(err, errlen, "read addons length failed");
        return -1;
    }
    if (addons_len > 0) {
        unsigned char scratch[256];
        if (READ(scratch, addons_len) < 0) {
            snprintf(err, errlen, "read addons failed");
            return -1;
        }
    }

    if (READ(&out->command, 1) < 0) {
        snprintf(err, errlen, "read command failed");
        return -1;
    }
    if (out->command != VLESS_CMD_TCP && out->command != VLESS_CMD_UDP) {
        snprintf(err, errlen, "unsupported command 0x%02x (only TCP/UDP)", out->command);
        return -1;
    }

    unsigned char port_bytes[2];
    if (READ(port_bytes, 2) < 0) {
        snprintf(err, errlen, "read port failed");
        return -1;
    }
    out->port = (uint16_t)((port_bytes[0] << 8) | port_bytes[1]);

    if (READ(&out->addr_type, 1) < 0) {
        snprintf(err, errlen, "read address type failed");
        return -1;
    }

    switch (out->addr_type) {
    case VLESS_ATYPE_IPV4: {
        unsigned char addr[4];
        if (READ(addr, 4) < 0) {
            snprintf(err, errlen, "read IPv4 address failed");
            return -1;
        }
        if (!inet_ntop(AF_INET, addr, out->address, sizeof(out->address))) {
            snprintf(err, errlen, "invalid IPv4 address");
            return -1;
        }
        break;
    }
    case VLESS_ATYPE_DOMAIN: {
        uint8_t dlen;
        if (READ(&dlen, 1) < 0 || dlen == 0) {
            snprintf(err, errlen, "read domain length failed");
            return -1;
        }
        if (READ(out->address, dlen) < 0) {
            snprintf(err, errlen, "read domain failed");
            return -1;
        }
        out->address[dlen] = '\0';
        for (int i = 0; i < dlen; i++) {
            /* No NUL (name truncation) or control bytes (log injection). */
            unsigned char c = (unsigned char)out->address[i];
            if (c <= 0x20 || c == 0x7f) {
                snprintf(err, errlen, "invalid domain");
                return -1;
            }
        }
        break;
    }
    case VLESS_ATYPE_IPV6: {
        unsigned char addr[16];
        if (READ(addr, 16) < 0) {
            snprintf(err, errlen, "read IPv6 address failed");
            return -1;
        }
        if (!inet_ntop(AF_INET6, addr, out->address, sizeof(out->address))) {
            snprintf(err, errlen, "invalid IPv6 address");
            return -1;
        }
        break;
    }
    default:
        snprintf(err, errlen, "unknown address type 0x%02x", out->addr_type);
        return -1;
    }

    return 0;
}

int vless_write_response(xstream *st)
{
    const uint8_t header[2] = {VLESS_VERSION, 0};
    return st->write(st, header, sizeof(header));
}
