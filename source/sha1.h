#ifndef WINNOCRASH_SHA1_H
#define WINNOCRASH_SHA1_H

#include <stddef.h>

typedef struct {
    unsigned int state[5];
    unsigned long long bitlen;
    unsigned char buffer[64];
    unsigned int buflen;
} wh_sha1_ctx;

void wh_sha1_init(wh_sha1_ctx *ctx);
void wh_sha1_update(wh_sha1_ctx *ctx, const unsigned char *data, size_t len);
void wh_sha1_final(wh_sha1_ctx *ctx, unsigned char digest[20]);

#endif
