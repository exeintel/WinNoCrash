#ifndef WINNOCRASH_MD5_H
#define WINNOCRASH_MD5_H

#include <stddef.h>

typedef struct {
    unsigned int state[4];
    unsigned long long bitlen;
    unsigned char buffer[64];
    unsigned int buflen;
} wh_md5_ctx;

void wh_md5_init(wh_md5_ctx *ctx);
void wh_md5_update(wh_md5_ctx *ctx, const unsigned char *data, size_t len);
void wh_md5_final(wh_md5_ctx *ctx, unsigned char digest[16]);

#endif
