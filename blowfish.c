#include "common.h"
#include "crypto_tables.h"
#include "blowfish.h"

static u32 bf_f(const hki_bf_ctx *ctx, u32 x)
{
    return (u32)((((ctx->s[0][(x >> 24) & 0xff] + ctx->s[1][(x >> 16) & 0xff]) ^
                   ctx->s[2][(x >> 8) & 0xff]) + ctx->s[3][x & 0xff]));
}

static void bf_encrypt_words(const hki_bf_ctx *ctx, u32 *lp, u32 *rp)
{
    u32 v3 = *rp;
    u32 v5 = ctx->p[0] ^ *lp;
    int i;
    for (i = 0; i < 16; i++) {
        u32 v6 = ctx->p[i + 1] ^ v3;
        u32 v7 = v6 ^ bf_f(ctx, v5);
        v3 = v5;
        v5 = v7;
    }
    *lp = ctx->p[17] ^ v3;
    *rp = v5;
}

static void bf_decrypt_words(const hki_bf_ctx *ctx, u32 *lp, u32 *rp)
{
    u32 v3 = *rp;
    u32 v4 = ctx->p[17] ^ *lp;
    u32 v6;
    int i;
    for (i = 16; i >= 1; i--) {
        v6 = ctx->p[i] ^ v3 ^ bf_f(ctx, v4);
        v3 = v4;
        v4 = v6;
    }
    *lp = ctx->p[0] ^ v3;
    *rp = v4;
}

int hki_bf_setkey(hki_bf_ctx *ctx, const u8 *key, u32 keylen)
{
    int i, j, box, k;
    u32 l, r;
    static const u32 *init_s[4] = {
        hki_bf_init_s0, hki_bf_init_s1, hki_bf_init_s2, hki_bf_init_s3
    };

    if (keylen == 0)
        return 0;
    for (i = 0; i < 18; i++)
        ctx->p[i] = hki_bf_init_p[i];
    for (box = 0; box < 4; box++)
        for (i = 0; i < 256; i++)
            ctx->s[box][i] = init_s[box][i];
    j = 0;
    for (i = 0; i < 18; i++) {
        u32 w = 0;
        for (k = 0; k < 4; k++) {
            w = (w << 8) | key[j];
            j++;
            if ((u32)j >= keylen)
                j = 0;
        }
        ctx->p[i] ^= w;
    }
    l = 0; r = 0;
    for (i = 0; i < 9; i++) {
        bf_encrypt_words(ctx, &l, &r);
        ctx->p[2 * i] = l;
        ctx->p[2 * i + 1] = r;
    }
    for (box = 0; box < 4; box++) {
        for (i = 0; i < 256; i += 2) {
            bf_encrypt_words(ctx, &l, &r);
            ctx->s[box][i] = l;
            ctx->s[box][i + 1] = r;
        }
    }
    return 1;
}

void hki_bf_encrypt_block(const hki_bf_ctx *ctx, const u8 in[8], u8 out[8])
{
    u32 l, r;
    l = ((u32)in[0] << 24) | ((u32)in[1] << 16) | ((u32)in[2] << 8) | in[3];
    r = ((u32)in[4] << 24) | ((u32)in[5] << 16) | ((u32)in[6] << 8) | in[7];
    bf_encrypt_words(ctx, &l, &r);
    out[0] = (u8)(l >> 24); out[1] = (u8)(l >> 16);
    out[2] = (u8)(l >> 8); out[3] = (u8)l;
    out[4] = (u8)(r >> 24); out[5] = (u8)(r >> 16);
    out[6] = (u8)(r >> 8); out[7] = (u8)r;
}

void hki_bf_decrypt_block(const hki_bf_ctx *ctx, const u8 in[8], u8 out[8])
{
    u32 l, r;
    l = ((u32)in[0] << 24) | ((u32)in[1] << 16) | ((u32)in[2] << 8) | in[3];
    r = ((u32)in[4] << 24) | ((u32)in[5] << 16) | ((u32)in[6] << 8) | in[7];
    bf_decrypt_words(ctx, &l, &r);
    out[0] = (u8)(l >> 24); out[1] = (u8)(l >> 16);
    out[2] = (u8)(l >> 8); out[3] = (u8)l;
    out[4] = (u8)(r >> 24); out[5] = (u8)(r >> 16);
    out[6] = (u8)(r >> 8); out[7] = (u8)r;
}
