#include "common.h"
#include "crypto_tables.h"
#include "aes.h"

static u8 gmul(u8 a, u8 b)
{
    u8 r = 0;
    u8 hi;
    while (b) {
        if (b & 1)
            r ^= a;
        hi = (u8)(a & 0x80);
        a = (u8)(a << 1);
        if (hi)
            a ^= 0x1b;
        b >>= 1;
    }
    return r;
}

static u32 subword(u32 w)
{
    return ((u32)hki_aes_sbox[(w >> 24) & 0xff] << 24) |
           ((u32)hki_aes_sbox[(w >> 16) & 0xff] << 16) |
           ((u32)hki_aes_sbox[(w >> 8) & 0xff] << 8) |
           (u32)hki_aes_sbox[w & 0xff];
}

int hki_aes_setkey(hki_aes_ctx *ctx, const u8 *key, u32 keylen)
{
    int nk, nr, i, total;
    u32 temp;
    u8 rcon;

    if (keylen == 16) {
        nk = 4; nr = 10;
    } else if (keylen == 24) {
        nk = 6; nr = 12;
    } else if (keylen == 32) {
        nk = 8; nr = 14;
    } else {
        return 0;
    }
    ctx->nr = nr;
    for (i = 0; i < nk; i++) {
        ctx->rk[i] = ((u32)key[4 * i] << 24) |
                     ((u32)key[4 * i + 1] << 16) |
                     ((u32)key[4 * i + 2] << 8) |
                     (u32)key[4 * i + 3];
    }
    if (nk == 8) {
        /* Match the FlexCompress Rijndael-256 key expansion (it has an
           extra XOR pass around the AES-256 special SubWord step). */
        u32 a[8], b[8];
        int g, v;
        for (i = 0; i < 8; i++)
            a[i] = ctx->rk[i];
        rcon = 1;
        for (g = 0; g < 7; g++) {
            b[0] = a[0] ^ subword((a[7] << 8) | (a[7] >> 24)) ^
                   ((u32)rcon << 24);
            rcon = gmul(rcon, 2);
            for (v = 1; v < 8; v++)
                b[v] = a[v] ^ b[v - 1];
            b[4] ^= subword(b[3]);
            for (v = 5; v < 8; v++)
                b[v] ^= b[v - 1];
            for (i = 0; i < 8; i++)
                a[i] = b[i];
            for (i = 0; i < 8; i++) {
                int idx = 8 + 8 * g + i;
                if (idx < 60)
                    ctx->rk[idx] = a[i];
            }
        }
        return 1;
    }
    total = 4 * (nr + 1);
    rcon = 1;
    for (i = nk; i < total; i++) {
        temp = ctx->rk[i - 1];
        if (i % nk == 0) {
            temp = (temp << 8) | (temp >> 24);
            temp = subword(temp);
            temp ^= ((u32)rcon << 24);
            rcon = gmul(rcon, 2);
        } else if (nk > 6 && (i % nk) == 4) {
            temp = subword(temp);
        }
        ctx->rk[i] = ctx->rk[i - nk] ^ temp;
    }
    return 1;
}

static void add_round_key(u8 s[16], const u32 *rk)
{
    int c;
    for (c = 0; c < 4; c++) {
        u32 w = rk[c];
        s[4 * c + 0] ^= (u8)(w >> 24);
        s[4 * c + 1] ^= (u8)(w >> 16);
        s[4 * c + 2] ^= (u8)(w >> 8);
        s[4 * c + 3] ^= (u8)w;
    }
}

void hki_aes_encrypt_block(const hki_aes_ctx *ctx, const u8 in[16], u8 out[16])
{
    u8 s[16], t[16];
    int r, i, c;

    for (i = 0; i < 16; i++)
        s[i] = in[i];
    add_round_key(s, ctx->rk);
    for (r = 1; r <= ctx->nr; r++) {
        for (i = 0; i < 16; i++)
            t[i] = hki_aes_sbox[s[i]];
        /* ShiftRows */
        for (c = 0; c < 4; c++) {
            for (i = 0; i < 4; i++)
                s[4 * c + i] = t[4 * ((c + i) & 3) + i];
        }
        if (r != ctx->nr) {
            for (c = 0; c < 4; c++) {
                u8 a0 = s[4 * c + 0];
                u8 a1 = s[4 * c + 1];
                u8 a2 = s[4 * c + 2];
                u8 a3 = s[4 * c + 3];
                u8 x = (u8)(a0 ^ a1 ^ a2 ^ a3);
                t[4 * c + 0] = (u8)(a0 ^ x ^ gmul((u8)(a0 ^ a1), 2));
                t[4 * c + 1] = (u8)(a1 ^ x ^ gmul((u8)(a1 ^ a2), 2));
                t[4 * c + 2] = (u8)(a2 ^ x ^ gmul((u8)(a2 ^ a3), 2));
                t[4 * c + 3] = (u8)(a3 ^ x ^ gmul((u8)(a3 ^ a0), 2));
            }
            for (i = 0; i < 16; i++)
                s[i] = t[i];
        }
        add_round_key(s, ctx->rk + 4 * r);
    }
    for (i = 0; i < 16; i++)
        out[i] = s[i];
}

void hki_aes_decrypt_block(const hki_aes_ctx *ctx, const u8 in[16], u8 out[16])
{
    u8 s[16], t[16];
    int r, i, c;

    for (i = 0; i < 16; i++)
        s[i] = in[i];
    add_round_key(s, ctx->rk + 4 * ctx->nr);
    /* undo final round (no MixColumns) */
    for (c = 0; c < 4; c++) {
        for (i = 0; i < 4; i++)
            t[4 * ((c + i) & 3) + i] = s[4 * c + i];
    }
    for (i = 0; i < 16; i++)
        s[i] = hki_aes_inv_sbox[t[i]];
    for (r = ctx->nr - 1; r >= 1; r--) {
        add_round_key(s, ctx->rk + 4 * r);
        for (c = 0; c < 4; c++) {
            u8 a0 = s[4 * c + 0];
            u8 a1 = s[4 * c + 1];
            u8 a2 = s[4 * c + 2];
            u8 a3 = s[4 * c + 3];
            t[4 * c + 0] = (u8)(gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^
                                gmul(a2, 0x0d) ^ gmul(a3, 0x09));
            t[4 * c + 1] = (u8)(gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^
                                gmul(a2, 0x0b) ^ gmul(a3, 0x0d));
            t[4 * c + 2] = (u8)(gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^
                                gmul(a2, 0x0e) ^ gmul(a3, 0x0b));
            t[4 * c + 3] = (u8)(gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^
                                gmul(a2, 0x09) ^ gmul(a3, 0x0e));
        }
        for (i = 0; i < 16; i++)
            s[i] = t[i];
        for (c = 0; c < 4; c++) {
            for (i = 0; i < 4; i++)
                t[4 * ((c + i) & 3) + i] = s[4 * c + i];
        }
        for (i = 0; i < 16; i++)
            s[i] = hki_aes_inv_sbox[t[i]];
    }
    add_round_key(s, ctx->rk);
    for (i = 0; i < 16; i++)
        out[i] = s[i];
}
