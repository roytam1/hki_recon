#include <string.h>
#include "common.h"
#include "crypto_tables.h"
#include "des.h"

static u32 des_sp[8][64];
static int des_sp_ready = 0;

static void des_init_sp(void)
{
    int sb, v;
    if (des_sp_ready)
        return;
    for (sb = 0; sb < 8; sb++) {
        for (v = 0; v < 64; v++) {
            int row, col, sv, i;
            u32 out = 0;
            row = ((v & 0x20) >> 4) | (v & 1);
            col = (v >> 1) & 15;
            sv = hki_des_sbox[sb * 64 + row * 16 + col];
            /* place the 4-bit S-box output at positions 4*sb+1..4*sb+4
               (1-based MSB-first), then apply P permutation */
            for (i = 0; i < 32; i++) {
                int src = hki_des_p[i] - 1; /* 0-based MSB position in preP */
                int bit;
                if (src >= 4 * sb && src < 4 * sb + 4)
                    bit = (sv >> (3 - (src - 4 * sb))) & 1;
                else
                    bit = 0;
                out = (out << 1) | (u32)bit;
            }
            des_sp[sb][v] = out;
        }
    }
    des_sp_ready = 1;
}

static int get_bit64(const u8 in[8], int pos)
{
    /* pos is 1-based, 1 = MSB of byte 0 */
    int idx = pos - 1;
    return (in[idx >> 3] >> (7 - (idx & 7))) & 1;
}

static int get_bit_half(u32 x, int pos)
{
    /* pos 1..32, 1 = MSB */
    return (int)((x >> (32 - pos)) & 1U);
}

static u32 des_f(const hki_des_ctx *ctx, u32 r, int round, int decrypt)
{
    u32 out = 0;
    int sb, k;
    for (sb = 0; sb < 8; sb++) {
        int v = 0;
        for (k = 0; k < 6; k++) {
            int bit = get_bit_half(r, hki_des_e[sb * 6 + k]);
            v = (v << 1) | bit;
        }
        v ^= (decrypt ? ctx->sub[15 - round][sb] : ctx->sub[round][sb]);
        out ^= des_sp[sb][v & 63];
    }
    return out;
}

static u32 des_crypt(const hki_des_ctx *ctx, const u8 in[8], u8 out[8], int decrypt)
{
    u32 l = 0, r = 0;
    int i, round;
    u32 t;

    for (i = 0; i < 32; i++)
        l = (l << 1) | (u32)get_bit64(in, hki_des_ip[i]);
    for (i = 32; i < 64; i++)
        r = (r << 1) | (u32)get_bit64(in, hki_des_ip[i]);
    for (round = 0; round < 16; round++) {
        t = l ^ des_f(ctx, r, round, decrypt);
        l = r;
        r = t;
    }
    /* final swap and FP */
    {
        u32 final_l = r;
        u32 final_r = l;
        for (i = 0; i < 64; i++) {
            int pos = hki_des_fp[i] - 1;
            int bit;
            if (pos < 32)
                bit = get_bit_half(final_l, pos + 1);
            else
                bit = get_bit_half(final_r, pos - 32 + 1);
            if (i & 7)
                out[i >> 3] = (u8)((out[i >> 3] << 1) | (u8)bit);
            else
                out[i >> 3] = (u8)bit;
        }
    }
    return 0;
}

int hki_des_setkey(hki_des_ctx *ctx, const u8 *key, u32 keylen)
{
    u8 k[8];
    u8 cd[56];
    u8 tmp[56];
    int i, round;

    des_init_sp();
    memset(k, 0, sizeof(k));
    if (keylen > 8)
        keylen = 8;
    memcpy(k, key, keylen);
    for (i = 0; i < 56; i++)
        cd[i] = (u8)get_bit64(k, hki_des_pc1[i]);
    for (round = 0; round < 16; round++) {
        int sh = hki_des_shifts[round];
        for (i = 0; i < 8; i++)
            ctx->sub[round][i] = 0;
        for (i = 0; i < 28; i++)
            tmp[i] = cd[(i + sh) % 28];
        for (i = 0; i < 28; i++)
            tmp[28 + i] = cd[28 + ((i + sh) % 28)];
        memcpy(cd, tmp, 56);
        for (i = 0; i < 48; i += 6) {
            int j;
            for (j = 0; j < 6; j++)
                ctx->sub[round][i / 6] = (u8)((ctx->sub[round][i / 6] << 1) |
                                              cd[hki_des_pc2[i + j] - 1]);
        }
    }
    return 1;
}

void hki_des_encrypt_block(const hki_des_ctx *ctx, const u8 in[8], u8 out[8])
{
    des_crypt(ctx, in, out, 0);
}

void hki_des_decrypt_block(const hki_des_ctx *ctx, const u8 in[8], u8 out[8])
{
    des_crypt(ctx, in, out, 1);
}

int hki_3tdes_setkey(hki_3tdes_ctx *ctx, const u8 *key, u32 keylen)
{
    u8 k[24];
    memset(k, 0, sizeof(k));
    if (keylen > 24)
        keylen = 24;
    memcpy(k, key, keylen);
    hki_des_setkey(&ctx->k[0], k, 8);
    hki_des_setkey(&ctx->k[1], k + 8, 8);
    hki_des_setkey(&ctx->k[2], k + 16, 8);
    return 1;
}

static void swap_mid24(u8 b[24])
{
    int i;
    for (i = 0; i < 4; i++) {
        u8 t = b[4 + i];
        b[4 + i] = b[8 + i];
        b[8 + i] = t;
    }
}

static void des24_chunks(const hki_des_ctx *ctx, u8 b[24], int decrypt)
{
    u8 t[8];
    int i;
    for (i = 0; i < 3; i++) {
        if (decrypt)
            hki_des_decrypt_block(ctx, b + 8 * i, t);
        else
            hki_des_encrypt_block(ctx, b + 8 * i, t);
        memcpy(b + 8 * i, t, 8);
    }
}

void hki_3tdes_encrypt_block(const hki_3tdes_ctx *ctx, const u8 in[24], u8 out[24])
{
    u8 b[24];
    memcpy(b, in, 24);
    des24_chunks(&ctx->k[0], b, 0);
    swap_mid24(b);
    des24_chunks(&ctx->k[1], b, 1);
    swap_mid24(b);
    des24_chunks(&ctx->k[2], b, 0);
    memcpy(out, b, 24);
}

void hki_3tdes_decrypt_block(const hki_3tdes_ctx *ctx, const u8 in[24], u8 out[24])
{
    u8 b[24];
    memcpy(b, in, 24);
    des24_chunks(&ctx->k[2], b, 1);
    swap_mid24(b);
    des24_chunks(&ctx->k[1], b, 0);
    swap_mid24(b);
    des24_chunks(&ctx->k[0], b, 1);
    memcpy(out, b, 24);
}
