#include "md5.h"
#include <string.h>

#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define F(x, y, z) (((x) & (y)) | (~(x) & (z)))
#define G(x, y, z) (((x) & (z)) | ((y) & ~(z)))
#define H(x, y, z) ((x) ^ (y) ^ (z))
#define I(x, y, z) ((y) ^ ((x) | ~(z)))

#define STEP(a, b, c, d, k, s, t, f) \
    (a) = (b) + ROTL((a) + f(b, c, d) + (k) + (t), (s))

static const unsigned char MD5_PADDING[64] = { 0x80 };

static void wh_md5_transform(wh_md5_ctx *ctx, const unsigned char block[64])
{
    unsigned int a = ctx->state[0], b = ctx->state[1];
    unsigned int c = ctx->state[2], d = ctx->state[3];
    unsigned int x[16];
    int i;

    for (i = 0; i < 16; i++) {
        x[i] = (unsigned int)block[i * 4]
             | ((unsigned int)block[i * 4 + 1] << 8)
             | ((unsigned int)block[i * 4 + 2] << 16)
             | ((unsigned int)block[i * 4 + 3] << 24);
    }

    STEP(a, b, c, d, x[0],  7, 0xd76aa478, F);
    STEP(d, a, b, c, x[1], 12, 0xe8c7b756, F);
    STEP(c, d, a, b, x[2], 17, 0x242070db, F);
    STEP(b, c, d, a, x[3], 22, 0xc1bdceee, F);
    STEP(a, b, c, d, x[4],  7, 0xf57c0faf, F);
    STEP(d, a, b, c, x[5], 12, 0x4787c62a, F);
    STEP(c, d, a, b, x[6], 17, 0xa8304613, F);
    STEP(b, c, d, a, x[7], 22, 0xfd469501, F);
    STEP(a, b, c, d, x[8],  7, 0x698098d8, F);
    STEP(d, a, b, c, x[9], 12, 0x8b44f7af, F);
    STEP(c, d, a, b, x[10], 17, 0xffff5bb1, F);
    STEP(b, c, d, a, x[11], 22, 0x895cd7be, F);
    STEP(a, b, c, d, x[12],  7, 0x6b901122, F);
    STEP(d, a, b, c, x[13], 12, 0xfd987193, F);
    STEP(c, d, a, b, x[14], 17, 0xa679438e, F);
    STEP(b, c, d, a, x[15], 22, 0x49b40821, F);

    STEP(a, b, c, d, x[1],  5, 0xf61e2562, G);
    STEP(d, a, b, c, x[6],  9, 0xc040b340, G);
    STEP(c, d, a, b, x[11], 14, 0x265e5a51, G);
    STEP(b, c, d, a, x[0], 20, 0xe9b6c7aa, G);
    STEP(a, b, c, d, x[5],  5, 0xd62f105d, G);
    STEP(d, a, b, c, x[10], 9, 0x02441453, G);
    STEP(c, d, a, b, x[15], 14, 0xd8a1e681, G);
    STEP(b, c, d, a, x[4], 20, 0xe7d3fbc8, G);
    STEP(a, b, c, d, x[9],  5, 0x21e1cde6, G);
    STEP(d, a, b, c, x[14], 9, 0xc33707d6, G);
    STEP(c, d, a, b, x[3], 14, 0xf4d50d87, G);
    STEP(b, c, d, a, x[8], 20, 0x455a14ed, G);
    STEP(a, b, c, d, x[13], 5, 0xa9e3e905, G);
    STEP(d, a, b, c, x[2],  9, 0xfcefa3f8, G);
    STEP(c, d, a, b, x[7], 14, 0x676f02d9, G);
    STEP(b, c, d, a, x[12], 20, 0x8d2a4c8a, G);

    STEP(a, b, c, d, x[5],  4, 0xfffa3942, H);
    STEP(d, a, b, c, x[8], 11, 0x8771f681, H);
    STEP(c, d, a, b, x[11], 16, 0x6d9d6122, H);
    STEP(b, c, d, a, x[14], 23, 0xfde5380c, H);
    STEP(a, b, c, d, x[1],  4, 0xa4beea44, H);
    STEP(d, a, b, c, x[4], 11, 0x4bdecfa9, H);
    STEP(c, d, a, b, x[7], 16, 0xf6bb4b60, H);
    STEP(b, c, d, a, x[10], 23, 0xbebfbc70, H);
    STEP(a, b, c, d, x[13], 4, 0x289b7ec6, H);
    STEP(d, a, b, c, x[0], 11, 0xeaa127fa, H);
    STEP(c, d, a, b, x[3], 16, 0xd4ef3085, H);
    STEP(b, c, d, a, x[6], 23, 0x04881d05, H);
    STEP(a, b, c, d, x[9],  4, 0xd9d4d039, H);
    STEP(d, a, b, c, x[12], 11, 0xe6db99e5, H);
    STEP(c, d, a, b, x[15], 16, 0x1fa27cf8, H);
    STEP(b, c, d, a, x[2], 23, 0xc4ac5665, H);

    STEP(a, b, c, d, x[0],  6, 0xf4292244, I);
    STEP(d, a, b, c, x[7], 10, 0x432aff97, I);
    STEP(c, d, a, b, x[14], 15, 0xab9423a7, I);
    STEP(b, c, d, a, x[5], 21, 0xfc93a039, I);
    STEP(a, b, c, d, x[12], 6, 0x655b59c3, I);
    STEP(d, a, b, c, x[3], 10, 0x8f0ccc92, I);
    STEP(c, d, a, b, x[10], 15, 0xffeff47d, I);
    STEP(b, c, d, a, x[1], 21, 0x85845dd1, I);
    STEP(a, b, c, d, x[8],  6, 0x6fa87e4f, I);
    STEP(d, a, b, c, x[15], 10, 0xfe2ce6e0, I);
    STEP(c, d, a, b, x[6], 15, 0xa3014314, I);
    STEP(b, c, d, a, x[13], 21, 0x4e0811a1, I);
    STEP(a, b, c, d, x[4],  6, 0xf7537e82, I);
    STEP(d, a, b, c, x[11], 10, 0xbd3af235, I);
    STEP(c, d, a, b, x[2], 15, 0x2ad7d2bb, I);
    STEP(b, c, d, a, x[9], 21, 0xeb86d391, I);

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
}

void wh_md5_init(wh_md5_ctx *ctx)
{
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xefcdab89;
    ctx->state[2] = 0x98badcfe;
    ctx->state[3] = 0x10325476;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

void wh_md5_update(wh_md5_ctx *ctx, const unsigned char *data, size_t len)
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
            wh_md5_transform(ctx, ctx->buffer);
            ctx->buflen = 0;
        }
    }
}

void wh_md5_final(wh_md5_ctx *ctx, unsigned char digest[16])
{
    unsigned long long bits = ctx->bitlen;
    unsigned char len_bytes[8];
    int i;

    for (i = 0; i < 8; i++)
        len_bytes[i] = (unsigned char)(bits >> (8 * i));

    wh_md5_update(ctx, MD5_PADDING, 1);
    while (ctx->buflen != 56)
        wh_md5_update(ctx, MD5_PADDING, 1);

    wh_md5_update(ctx, len_bytes, 8);

    for (i = 0; i < 4; i++) {
        digest[i * 4]     = (unsigned char)(ctx->state[i]);
        digest[i * 4 + 1] = (unsigned char)(ctx->state[i] >> 8);
        digest[i * 4 + 2] = (unsigned char)(ctx->state[i] >> 16);
        digest[i * 4 + 3] = (unsigned char)(ctx->state[i] >> 24);
    }
}
