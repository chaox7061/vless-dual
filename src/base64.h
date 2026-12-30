#ifndef BASE64_H
#define BASE64_H

#include <stddef.h>

/* Standard alphabet with padding. Out buffer needs 4 * ((len + 2) / 3) + 1 bytes.
 * Returns number of chars written (excluding NUL). */
size_t base64_encode(const void *src, size_t len, char *out);

/* Accepts both standard and URL-safe alphabets, padding optional.
 * Returns decoded length, or -1 on invalid input. */
int base64_decode(const char *src, size_t len, unsigned char *out, size_t outcap);

#endif
