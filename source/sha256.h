#ifndef WINNOCRASH_SHA256_H
#define WINNOCRASH_SHA256_H

#include <stddef.h>

typedef struct {
    unsigned int state[8];
    unsigned long long bitlen;
    unsigned char buffer[64];
    unsigned int buflen;
} wh_sha256_ctx;

void wh_sha256_init(wh_sha256_ctx *ctx);
void wh_sha256_update(wh_sha256_ctx *ctx, const unsigned char *data, size_t len);
void wh_sha256_final(wh_sha256_ctx *ctx, unsigned char digest[32]);

#endif