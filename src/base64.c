#include "base64.h"

static const char b64_std[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t base64_encode(const void *src, const size_t len, char *out)
{
    const unsigned char *p = src;
    size_t o = 0;

    for (size_t i = 0; i < len; i += 3) {
        unsigned int v = (unsigned int)p[i] << 16;
        int remain = (int)(len - i);
        if (remain > 1)
            v |= (unsigned int)p[i + 1] << 8;
        if (remain > 2)
            v |= p[i + 2];

        out[o++] = b64_std[(v >> 18) & 0x3F];
        out[o++] = b64_std[(v >> 12) & 0x3F];
        out[o++] = remain > 1 ? b64_std[(v >> 6) & 0x3F] : '=';
        out[o++] = remain > 2 ? b64_std[v & 0x3F] : '=';
    }
    out[o] = '\0';
    return o;
}

static int b64_value(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+' || c == '-')
        return 62;
    if (c == '/' || c == '_')
        return 63;
    return -1;
}

int base64_decode(const char *src, size_t len, unsigned char *out, size_t outcap)
{
    unsigned int acc = 0;
    int nbits = 0;
    size_t o = 0;

    for (size_t i = 0; i < len; i++) {
        char c = src[i];
        if (c == '=' || c == '\r' || c == '\n' || c == ' ' || c == '\t')
            continue;
        int v = b64_value(c);
        if (v < 0)
            return -1;
        acc = (acc << 6) | (unsigned int)v;
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            if (o >= outcap)
                return -1;
            out[o++] = (unsigned char)(acc >> nbits);
        }
    }
    return (int)o;
}
