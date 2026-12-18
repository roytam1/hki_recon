#include <string.h>
#include "common.h"
#include "crypto_tables.h"
#include "twofish.h"

static u32 tf_mt[4][256];
static int tf_mt_ready = 0;

static u8 tf_gmul_poly(u8 a, u8 b, u16 poly)
{
    u16 aa = (u16)a;
    u8 r = 0;
    int i;
    for (i = 0; i < 8; i++) {
        if (b & 1)
            r ^= (u8)aa;
        b >>= 1;
        aa <<= 1;
        if (aa & 0x100)
            aa ^= poly;
    }
    return r;
}

static u8 tf_gmul(u8 a, u8 b)
{
    return tf_gmul_poly(a, b, 0x169);
}

static u8 tf_gmul_rs(u8 a, u8 b)
{
    return tf_gmul_poly(a, b, 0x14d);
}

static void tf_init_mt(void)
{
    int x;
    static const u8 col0[4] = { 0x01, 0x5b, 0xef, 0xef };
    static const u8 col1[4] = { 0xef, 0xef, 0x5b, 0x01 };
    static const u8 col2[4] = { 0x5b, 0xef, 0x01, 0xef };
    static const u8 col3[4] = { 0x5b, 0x01, 0xef, 0x5b };
    if (tf_mt_ready)
        return;
    for (x = 0; x < 256; x++) {
        u8 v0 = hki_tf_q1[x];
        u8 v1 = hki_tf_q0[x];
        u8 v2 = hki_tf_q1[x];
        u8 v3 = hki_tf_q0[x];
        int r;
        u32 w0 = 0, w1 = 0, w2 = 0, w3 = 0;
        for (r = 0; r < 4; r++) {
            w0 |= (u32)tf_gmul(col0[r], v0) << (8 * r);
            w1 |= (u32)tf_gmul(col1[r], v1) << (8 * r);
            w2 |= (u32)tf_gmul(col2[r], v2) << (8 * r);
            w3 |= (u32)tf_gmul(col3[r], v3) << (8 * r);
        }
        tf_mt[0][x] = w0;
        tf_mt[1][x] = w1;
        tf_mt[2][x] = w2;
        tf_mt[3][x] = w3;
    }
    tf_mt_ready = 1;
}

static u32 rol32(u32 x, int n)
{
    return (u32)((x << n) | (x >> (32 - n)));
}

static u32 h_func(u32 x, const u32 *L, int kw)
{
    u8 b0 = (u8)x;
    u8 b1 = (u8)(x >> 8);
    u8 b2 = (u8)(x >> 16);
    u8 b3 = (u8)(x >> 24);
    u32 w;

    if (kw == 4) {
        w = L[3];
        b0 = (u8)(hki_tf_q1[b0] ^ (u8)w);
        b1 = (u8)(hki_tf_q0[b1] ^ (u8)(w >> 8));
        b2 = (u8)(hki_tf_q0[b2] ^ (u8)(w >> 16));
        b3 = (u8)(hki_tf_q1[b3] ^ (u8)(w >> 24));
    }
    if (kw >= 3) {
        w = L[2];
        b0 = (u8)(hki_tf_q1[b0] ^ (u8)w);
        b1 = (u8)(hki_tf_q1[b1] ^ (u8)(w >> 8));
        b2 = (u8)(hki_tf_q0[b2] ^ (u8)(w >> 16));
        b3 = (u8)(hki_tf_q0[b3] ^ (u8)(w >> 24));
    }
    w = L[1];
    b0 = (u8)(hki_tf_q0[b0] ^ (u8)w);
    b1 = (u8)(hki_tf_q1[b1] ^ (u8)(w >> 8));
    b2 = (u8)(hki_tf_q0[b2] ^ (u8)(w >> 16));
    b3 = (u8)(hki_tf_q1[b3] ^ (u8)(w >> 24));
    w = L[0];
    b0 = (u8)(hki_tf_q0[b0] ^ (u8)w);
    b1 = (u8)(hki_tf_q0[b1] ^ (u8)(w >> 8));
    b2 = (u8)(hki_tf_q1[b2] ^ (u8)(w >> 16));
    b3 = (u8)(hki_tf_q1[b3] ^ (u8)(w >> 24));
    return tf_mt[0][b0] ^ tf_mt[1][b1] ^ tf_mt[2][b2] ^ tf_mt[3][b3];
}

static u32 tf_g0(const hki_tf_ctx *ctx, u32 x)
{
    return h_func(x, ctx->s, ctx->kw);
}

static u32 tf_g1(const hki_tf_ctx *ctx, u32 x)
{
    return h_func(rol32(x, 8), ctx->s, ctx->kw);
}

static u32 tf_rs(const u8 key8[8])
{
    static const u8 rs[4][8] = {
        { 0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e },
        { 0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5 },
        { 0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19 },
        { 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03 }
    };
    u32 out = 0;
    int r, c;
    for (r = 0; r < 4; r++) {
        u8 v = 0;
        for (c = 0; c < 8; c++)
            v ^= tf_gmul_rs(rs[r][c], key8[c]);
        out |= (u32)v << (8 * r);
    }
    return out;
}

int hki_tf_setkey(hki_tf_ctx *ctx, const u8 *key, u32 keylen)
{
    u8 kb[32];
    u32 M[8];
    u32 me[4], mo[4];
    int kw, i;
    u32 rho2;

    tf_init_mt();
    memset(kb, 0, sizeof(kb));
    if (keylen > 32)
        keylen = 32;
    memcpy(kb, key, keylen);
    if (keylen <= 16)
        kw = 2;
    else if (keylen <= 24)
        kw = 3;
    else
        kw = 4;
    ctx->kw = kw;
    for (i = 0; i < 8; i++)
        M[i] = 0;
    for (i = 0; i < 2 * kw; i++)
        M[i] = rd32(kb + 4 * i);
    for (i = 0; i < 4; i++) {
        me[i] = 0;
        mo[i] = 0;
        ctx->s[i] = 0;
    }
    for (i = 0; i < kw; i++) {
        me[i] = M[2 * i];
        mo[i] = M[2 * i + 1];
        ctx->s[kw - 1 - i] = tf_rs(kb + 8 * i);
    }
    rho2 = 0x01010101UL;
    for (i = 0; i < 20; i++) {
        u32 idx_a = (u32)(2 * i) * rho2;
        u32 idx_b = (u32)(2 * i + 1) * rho2;
        u32 a = h_func(idx_a, me, kw);
        u32 b = rol32(h_func(idx_b, mo, kw), 8);
        ctx->k[2 * i] = (u32)(a + b);
        ctx->k[2 * i + 1] = rol32((u32)(a + (b >> 1)), 9);
    }
    return 1;
}

void hki_tf_encrypt_block(const hki_tf_ctx *ctx, const u8 in[16], u8 out[16])
{
    u32 x0, x1, x2, x3;
    int r;

    x0 = rd32(in + 0) ^ ctx->k[0];
    x1 = rd32(in + 4) ^ ctx->k[1];
    x2 = rd32(in + 8) ^ ctx->k[2];
    x3 = rd32(in + 12) ^ ctx->k[3];
    for (r = 0; r < 8; r++) {
        int kb = 8 + 4 * r;
        u32 t0 = tf_g0(ctx, x0);
        u32 t1 = tf_g1(ctx, x1);
        x3 = rol32(x3, 1) ^ (u32)(t0 + 2 * t1 + ctx->k[kb + 1]);
        x2 = rol32(x2 ^ (u32)(t0 + t1 + ctx->k[kb]), 31);
        t0 = tf_g0(ctx, x2);
        t1 = tf_g1(ctx, x3);
        x1 = rol32(x1, 1) ^ (u32)(t0 + 2 * t1 + ctx->k[kb + 3]);
        x0 = rol32(x0 ^ (u32)(t0 + t1 + ctx->k[kb + 2]), 31);
    }
    w32(out + 0, x2 ^ ctx->k[4]);
    w32(out + 4, x3 ^ ctx->k[5]);
    w32(out + 8, x0 ^ ctx->k[6]);
    w32(out + 12, x1 ^ ctx->k[7]);
}

void hki_tf_decrypt_block(const hki_tf_ctx *ctx, const u8 in[16], u8 out[16])
{
    u32 x0, x1, x2, x3;
    int r;

    x2 = rd32(in + 0) ^ ctx->k[4];
    x3 = rd32(in + 4) ^ ctx->k[5];
    x0 = rd32(in + 8) ^ ctx->k[6];
    x1 = rd32(in + 12) ^ ctx->k[7];
    for (r = 7; r >= 0; r--) {
        int kb = 8 + 4 * r;
        u32 t0 = tf_g0(ctx, x2);
        u32 t1 = tf_g1(ctx, x3);
        u32 f2 = (u32)(t0 + t1 + ctx->k[kb + 2]);
        u32 f3 = (u32)(t0 + 2 * t1 + ctx->k[kb + 3]);
        x0 = rol32(x0, 1) ^ f2;
        x1 = rol32(x1 ^ f3, 31);
        t0 = tf_g0(ctx, x0);
        t1 = tf_g1(ctx, x1);
        f2 = (u32)(t0 + t1 + ctx->k[kb]);
        f3 = (u32)(t0 + 2 * t1 + ctx->k[kb + 1]);
        x2 = rol32(x2, 1) ^ f2;
        x3 = rol32(x3 ^ f3, 31);
    }
    w32(out + 0, x0 ^ ctx->k[0]);
    w32(out + 4, x1 ^ ctx->k[1]);
    w32(out + 8, x2 ^ ctx->k[2]);
    w32(out + 12, x3 ^ ctx->k[3]);
}
