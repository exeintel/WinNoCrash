#include "sha1.h"
#include <string.h>

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static const unsigned char SHA1_PADDING[64] = { 0x80 };

static unsigned int wh_sha1_rol(unsigned int v, int n)
{
    return ROTL32(v, n);
}

static void wh_sha1_transform(wh_sha1_ctx *ctx, const unsigned char block[64])
{
    unsigned int w[80];
    unsigned int a, b, c, d, e;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((unsigned int)block[i * 4] << 24)
             | ((unsigned int)block[i * 4 + 1] << 16)
             | ((unsigned int)block[i * 4 + 2] << 8)
             | ((unsigned int)block[i * 4 + 3]);
    }
    for (i = 16; i < 80; i++)
        w[i] = wh_sha1_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];

    for (i = 0; i < 80; i++) {
        unsigned int f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdc;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6;
        }
        {
            unsigned int tmp = wh_sha1_rol(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = wh_sha1_rol(b, 30);
            b = a;
            a = tmp;
        }
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
}

void wh_sha1_init(wh_sha1_ctx *ctx)
{
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xefcdab89;
    ctx->state[2] = 0x98badcfe;
    ctx->state[3] = 0x10325476;
    ctx->state[4] = 0xc3d2e1f0;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

void wh_sha1_update(wh_sha1_ctx *ctx, const unsigned char *data, size_t len)
{
    while (len > 0) {
        size_t take = 64 - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buffer + ctx->buflen, data, take);
        ctx->buflen += (unsigned int)take;
        ctx->bitlen += (unsigned long long)take * 8;
        data += take;
        len -= take;
        if (ctx->buflen == 64) {
            wh_sha1_transform(ctx, ctx->buffer);
            ctx->buflen = 0;
        }
    }
}

void wh_sha1_final(wh_sha1_ctx *ctx, unsigned char digest[20])
{
    unsigned long long bits = ctx->bitlen;
    unsigned char len_bytes[8];
    int i;

    for (i = 0; i < 8; i++)
        len_bytes[i] = (unsigned char)(bits >> (8 * (7 - i)));

    wh_sha1_update(ctx, SHA1_PADDING, 1);
    while (ctx->buflen != 56)
        wh_sha1_update(ctx, SHA1_PADDING, 1);

    wh_sha1_update(ctx, len_bytes, 8);

    for (i = 0; i < 5; i++) {
        digest[i * 4]     = (unsigned char)(ctx->state[i] >> 24);
        digest[i * 4 + 1] = (unsigned char)(ctx->state[i] >> 16);
        digest[i * 4 + 2] = (unsigned char)(ctx->state[i] >> 8);
        digest[i * 4 + 3] = (unsigned char)(ctx->state[i]);
    }
}
