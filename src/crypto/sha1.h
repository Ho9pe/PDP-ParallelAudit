/*
 * sha1.h - SHA-1 secure hash algorithm (RFC 3174 / FIPS 180-1)
 */

 #ifndef SHA1_H
#define SHA1_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t state[5];      /* H0..H4 */
    uint64_t bit_count;
    uint8_t  buffer[64];
    size_t   buffer_len;
} SHA1_CTX;

void sha1_init(SHA1_CTX *ctx);
void sha1_update(SHA1_CTX *ctx, const uint8_t *data, size_t len);
void sha1_final(SHA1_CTX *ctx, uint8_t digest[20]);

/* Convenience: hash a NUL-terminated string, write 40-char lowercase hex + '\0' into out */
void sha1_hash_string(const char *input, char out_hex[41]);

#endif
