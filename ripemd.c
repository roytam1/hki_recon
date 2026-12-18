#include <string.h>
#include "common.h"
#include "ripemd.h"

static u32 rol32(u32 x, int n)
{
    return (u32)((x << n) | (x >> (32 - n)));
}

static u32 f1(u32 x, u32 y, u32 z) { return x ^ y ^ z; }
static u32 f2(u32 x, u32 y, u32 z) { return (x & y) | (~x & z); }
static u32 f3(u32 x, u32 y, u32 z) { return (x | ~y) ^ z; }
static u32 f4(u32 x, u32 y, u32 z) { return (x & z) | (y & ~z); }

static const u8 RL[64] = {
     0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15,
     7, 4,13, 1,10, 6,15, 3,12, 0, 9, 5, 2,14,11, 8,
     3,10,14, 4, 9,15, 8, 1, 2, 7, 0, 6,13,11, 5,12,
     1, 9,11,10, 0, 8,12, 4,13, 3, 7,15,14, 5, 6, 2
};
static const u8 RR[64] = {
     5,14, 7, 0, 9, 2,11, 4,13, 6,15, 8, 1,10, 3,12,
     6,11, 3, 7, 0,13, 5,10,14,15, 8,12, 4, 9, 1, 2,
    15, 5, 1, 3, 7,14, 6, 9,11, 8,12, 2,10, 0, 4,13,
     8, 6, 4, 1, 3,11,15, 0, 5,12, 2,13, 9, 7,10,14
};
static const u8 SL[64] = {
    11,14,15,12, 5, 8, 7, 9,11,13,14,15, 6, 7, 9, 8,
     7, 6, 8,13,11, 9, 7,15, 7,12,15, 9,11, 7,13,12,
    11,13, 6, 7,14, 9,13,15,14, 8,13, 6, 5,12, 7, 5,
    11,12,14,15,14,15, 9, 8, 9,14, 5, 6, 8, 6, 5,12
};
static const u8 SR[64] = {
     8, 9, 9,11,13,15,15, 5, 7, 7, 8,11,14,14,12, 6,
     9,13,15, 7,12, 8, 9,11, 7, 7,12, 7, 6,15,13,11,
     9, 7,15,11, 8, 6, 6,14,12,13, 5,14,13,13, 7, 5,
    15, 5, 8,11,14,14, 6,14, 6, 9,12, 9,12, 5,15, 8
};
static const u32 KL[4] = {
    0x00000000UL, 0x5A827999UL, 0x6ED9EBA1UL, 0x8F1BBCDCUL
};
static const u32 KR[4] = {
    0x50A28BE6UL, 0x5C4DD124UL, 0x6D703EF3UL, 0x00000000UL
};

static u32 rfun(int r, u32 x, u32 y, u32 z)
{
    if (r == 0) return f1(x, y, z);
    if (r == 1) return f2(x, y, z);
    if (r == 2) return f3(x, y, z);
    return f4(x, y, z);
}

static void rmd128_block(u32 h[4], const u8 *p)
{
    u32 x[16];
    u32 al, bl, cl, dl, ar, br, cr, dr;
    u32 t;
    int i, r;

    for (i = 0; i < 16; i++)
        x[i] = rd32(p + 4 * i);
    al = h[0]; bl = h[1]; cl = h[2]; dl = h[3];
    ar = h[0]; br = h[1]; cr = h[2]; dr = h[3];
    for (i = 0; i < 64; i++) {
        r = i >> 4;
        t = rol32(al + rfun(r, bl, cl, dl) + x[RL[i]] + KL[r], SL[i]);
        al = dl; dl = cl; cl = bl; bl = t;
        t = rol32(ar + rfun(3 - r, br, cr, dr) + x[RR[i]] + KR[r], SR[i]);
        ar = dr; dr = cr; cr = br; br = t;
    }
    {
        u32 h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3];
        h[0] = (u32)(h1 + cl + dr);
        h[1] = (u32)(h2 + dl + ar);
        h[2] = (u32)(h3 + al + br);
        h[3] = (u32)(h0 + bl + cr);
    }
}

static void rmd256_block(u32 h[8], const u8 *p)
{
    u32 x[16];
    u32 al, bl, cl, dl, ar, br, cr, dr;
    u32 t;
    int i, r;

    for (i = 0; i < 16; i++)
        x[i] = rd32(p + 4 * i);
    al = h[0]; bl = h[1]; cl = h[2]; dl = h[3];
    ar = h[4]; br = h[5]; cr = h[6]; dr = h[7];
    for (i = 0; i < 64; i++) {
        r = i >> 4;
        t = rol32(al + rfun(r, bl, cl, dl) + x[RL[i]] + KL[r], SL[i]);
        al = dl; dl = cl; cl = bl; bl = t;
        t = rol32(ar + rfun(3 - r, br, cr, dr) + x[RR[i]] + KR[r], SR[i]);
        ar = dr; dr = cr; cr = br; br = t;
        if (i == 15) {
            t = al; al = ar; ar = t;
        } else if (i == 31) {
            t = bl; bl = br; br = t;
        } else if (i == 47) {
            t = cl; cl = cr; cr = t;
        } else if (i == 63) {
            t = dl; dl = dr; dr = t;
        }
    }
    h[0] = (u32)(h[0] + al);
    h[1] = (u32)(h[1] + bl);
    h[2] = (u32)(h[2] + cl);
    h[3] = (u32)(h[3] + dl);
    h[4] = (u32)(h[4] + ar);
    h[5] = (u32)(h[5] + br);
    h[6] = (u32)(h[6] + cr);
    h[7] = (u32)(h[7] + dr);
}

static void digest_final(u32 *h, int words, const u8 *data, u32 len,
                         void (*block)(u32 *, const u8 *), u8 *out)
{
    u8 buf[64];
    u32 bits_lo, bits_hi;
    u32 off, n;

    off = 0;
    while (len >= 64) {
        block(h, data + off);
        off += 64;
        len -= 64;
    }
    memset(buf, 0, sizeof(buf));
    if (len)
        memcpy(buf, data + off, len);
    buf[len] = 0x80;
    if (len >= 56) {
        block(h, buf);
        memset(buf, 0, sizeof(buf));
    }
    /* total length in bits (original message length) */
    bits_lo = (u32)((off + (u32)len) << 3);
    bits_hi = (u32)(((off + (u32)len) >> 29));
    w32(buf + 56, bits_lo);
    w32(buf + 60, bits_hi);
    block(h, buf);
    for (n = 0; n < (u32)words; n++)
        w32(out + 4 * n, h[n]);
}

void hki_ripemd128(const u8 *data, u32 len, u8 out[16])
{
    u32 h[4];
    u32 orig = len;
    (void)orig;
    h[0] = 0x67452301UL;
    h[1] = 0xEFCDAB89UL;
    h[2] = 0x98BADCFEUL;
    h[3] = 0x10325476UL;
    digest_final(h, 4, data, len, rmd128_block, out);
}

void hki_ripemd256(const u8 *data, u32 len, u8 out[32])
{
    u32 h[8];
    h[0] = 0x67452301UL;
    h[1] = 0xEFCDAB89UL;
    h[2] = 0x98BADCFEUL;
    h[3] = 0x10325476UL;
    h[4] = 0x76543210UL;
    h[5] = 0xFEDCBA98UL;
    h[6] = 0x89ABCDEFUL;
    h[7] = 0x01234567UL;
    digest_final(h, 8, data, len, rmd256_block, out);
}
