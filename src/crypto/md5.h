/*
 * md5.h - MD5 message-digest algorithm (RFC 1321)
 */

#ifndef MD5_H
#define MD5_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t state[4];      /* A, B, C, D */
    uint64_t bit_count;     /* total message length in bits */
    uint8_t  buffer[64];    /* input buffer for partial blocks */
    size_t   buffer_len;    /* bytes currently in buffer */
} MD5_CTX;

void md5_init(MD5_CTX *ctx);
void md5_update(MD5_CTX *ctx, const uint8_t *data, size_t len);
void md5_final(MD5_CTX *ctx, uint8_t digest[16]);

/* Convenience: hash a NUL-terminated string, write 32-char lowercase hex + '\0' into out */
void md5_hash_string(const char *input, char out_hex[33]);

#endif
