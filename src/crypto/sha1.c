/*
 * sha1.c - SHA-1 secure hash algorithm (RFC 3174 / FIPS 180-1)
 */

#include "sha1.h"
#include <string.h>

static uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32 - n));
}

static void sha1_process_block(SHA1_CTX *ctx, const uint8_t block[64]) {
    uint32_t W[80];

    /* Bytes are big-endian per the SHA-1 spec */
    for (int i = 0; i < 16; i++) {
        W[i] = ((uint32_t)block[i*4]   << 24) |
               ((uint32_t)block[i*4+1] << 16) |
               ((uint32_t)block[i*4+2] << 8)  |
               ((uint32_t)block[i*4+3]);
    }
    for (int i = 16; i < 80; i++) {
        W[i] = rotl32(W[i-3] ^ W[i-8] ^ W[i-14] ^ W[i-16], 1);
    }

    uint32_t A = ctx->state[0];
    uint32_t B = ctx->state[1];
    uint32_t C = ctx->state[2];
    uint32_t D = ctx->state[3];
    uint32_t E = ctx->state[4];

    for (int t = 0; t < 80; t++) {
        uint32_t F, K;
        if (t < 20) {
            F = (B & C) | (~B & D);
            K = 0x5a827999;
        } else if (t < 40) {
            F = B ^ C ^ D;
            K = 0x6ed9eba1;
        } else if (t < 60) {
            F = (B & C) | (B & D) | (C & D);
            K = 0x8f1bbcdc;
        } else {
            F = B ^ C ^ D;
            K = 0xca62c1d6;
        }
        uint32_t temp = rotl32(A, 5) + F + E + K + W[t];
        E = D;
        D = C;
        C = rotl32(B, 30);
        B = A;
        A = temp;
    }

    ctx->state[0] += A;
    ctx->state[1] += B;
    ctx->state[2] += C;
    ctx->state[3] += D;
    ctx->state[4] += E;
}

void sha1_init(SHA1_CTX *ctx) {
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xEFCDAB89;
    ctx->state[2] = 0x98BADCFE;
    ctx->state[3] = 0x10325476;
    ctx->state[4] = 0xC3D2E1F0;
    ctx->bit_count = 0;
    ctx->buffer_len = 0;
}

void sha1_update(SHA1_CTX *ctx, const uint8_t *data, size_t len) {
    ctx->bit_count += (uint64_t)len * 8;

    size_t pos = 0;
    if (ctx->buffer_len > 0) {
        size_t need = 64 - ctx->buffer_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buffer + ctx->buffer_len, data, take);
        ctx->buffer_len += take;
        pos += take;
        if (ctx->buffer_len == 64) {
            sha1_process_block(ctx, ctx->buffer);
            ctx->buffer_len = 0;
        }
    }
    while (pos + 64 <= len) {
        sha1_process_block(ctx, data + pos);
        pos += 64;
    }
    if (pos < len) {
        size_t rem = len - pos;
        memcpy(ctx->buffer, data + pos, rem);
        ctx->buffer_len = rem;
    }
}

void sha1_final(SHA1_CTX *ctx, uint8_t digest[20]) {
    uint64_t bit_count = ctx->bit_count;

    uint8_t pad = 0x80;
    sha1_update(ctx, &pad, 1);

    uint8_t zero = 0x00;
    while (ctx->buffer_len != 56) {
        sha1_update(ctx, &zero, 1);
    }

    /* append original bit length, BIG-endian (difference from MD5) */
    uint8_t len_bytes[8];
    for (int i = 0; i < 8; i++) {
        len_bytes[7 - i] = (uint8_t)(bit_count >> (8 * i));
    }
    memcpy(ctx->buffer + 56, len_bytes, 8);
    ctx->buffer_len = 64;
    sha1_process_block(ctx, ctx->buffer);
    ctx->buffer_len = 0;

    for (int i = 0; i < 5; i++) {
        digest[i*4]   = (uint8_t)((ctx->state[i] >> 24) & 0xff);
        digest[i*4+1] = (uint8_t)((ctx->state[i] >> 16) & 0xff);
        digest[i*4+2] = (uint8_t)((ctx->state[i] >> 8) & 0xff);
        digest[i*4+3] = (uint8_t)(ctx->state[i] & 0xff);
    }
}

void sha1_hash_string(const char *input, char out_hex[41]) {
    SHA1_CTX ctx;
    uint8_t digest[20];
    sha1_init(&ctx);
    sha1_update(&ctx, (const uint8_t *)input, strlen(input));
    sha1_final(&ctx, digest);

    static const char hexchars[] = "0123456789abcdef";
    for (int i = 0; i < 20; i++) {
        out_hex[i*2]   = hexchars[(digest[i] >> 4) & 0xf];
        out_hex[i*2+1] = hexchars[digest[i] & 0xf];
    }
    out_hex[40] = '\0';
}
