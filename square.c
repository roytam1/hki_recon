#include <string.h>
#include "common.h"
#include "crypto_tables.h"
#include "square.h"

static u32 sq_et[4][256];
static u32 sq_dt[4][256];
static u32 sq_keytab[256];
static int sq_ready = 0;

static u8 sq_gmul(u8 a, u8 b)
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
            aa ^= 0x1f5;
    }
    return r;
}

static void sq_init(void)
{
    static const u8 ce[4][4] = {
        { 2, 1, 1, 3 },
        { 3, 2, 1, 1 },
        { 1, 3, 2, 1 },
        { 1, 1, 3, 2 }
    };
    static const u8 cd[4][4] = {
        { 14, 9, 13, 11 },
        { 11, 14, 9, 13 },
        { 13, 11, 14, 9 },
        { 9, 13, 11, 14 }
    };
    int x, i, r;
    if (sq_ready)
        return;
    for (x = 0; x < 256; x++) {
        u32 kw = 0;
        u32 kt[4];
        kt[0] = (u32)sq_gmul(2, (u8)x);
        kt[1] = x;
        kt[2] = x;
        kt[3] = (u32)sq_gmul(3, (u8)x);
        for (r = 0; r < 4; r++)
            kw |= kt[r] << (8 * r);
        sq_keytab[x] = kw;
        for (i = 0; i < 4; i++) {
            u32 we = 0, wd = 0;
            for (r = 0; r < 4; r++) {
                we |= (u32)sq_gmul(ce[i][r], hki_sq_s[x]) << (8 * r);
                wd |= (u32)sq_gmul(cd[i][r], hki_sq_is[x]) << (8 * r);
            }
            sq_et[i][x] = we;
            sq_dt[i][x] = wd;
        }
    }
    sq_ready = 1;
}

static u32 sq_lword(u32 w)
{
    return sq_keytab[w & 0xff] ^
           ((sq_keytab[(w >> 8) & 0xff] << 8) | (sq_keytab[(w >> 8) & 0xff] >> 24)) ^
           ((sq_keytab[(w >> 16) & 0xff] << 16) | (sq_keytab[(w >> 16) & 0xff] >> 16)) ^
           ((sq_keytab[(w >> 24) & 0xff] << 24) | (sq_keytab[(w >> 24) & 0xff] >> 8));
}

int hki_sq_setkey(hki_sq_ctx *ctx, const u8 *key, u32 keylen)
{
    u8 k[16];
    u32 raw[9][4];
    int i, j;

    sq_init();
    memset(k, 0, sizeof(k));
    if (keylen > 16)
        keylen = 16;
    memcpy(k, key, keylen);
    for (i = 0; i < 4; i++)
        raw[0][i] = rd32(k + 4 * i);
    for (i = 1; i < 9; i++) {
        u32 prev3 = raw[i - 1][3];
        u32 r3 = (prev3 >> 8) | (prev3 << 24);
        raw[i][0] = (u32)((1UL << (i - 1)) ^ raw[i - 1][0] ^ r3);
        raw[i][1] = raw[i][0] ^ raw[i - 1][1];
        raw[i][2] = raw[i][1] ^ raw[i - 1][2];
        raw[i][3] = raw[i][2] ^ raw[i - 1][3];
    }
    for (i = 0; i < 8; i++)
        for (j = 0; j < 4; j++)
            ctx->enc[i][j] = sq_lword(raw[i][j]);
    for (j = 0; j < 4; j++)
        ctx->enc[8][j] = raw[8][j];
    for (j = 0; j < 4; j++)
        ctx->dec[0][j] = raw[8][j];
    for (i = 1; i <= 7; i++)
        for (j = 0; j < 4; j++)
            ctx->dec[i][j] = raw[8 - i][j];
    for (j = 0; j < 4; j++)
        ctx->dec[8][j] = ctx->enc[0][j];
    return 1;
}

void hki_sq_encrypt_block(const hki_sq_ctx *ctx, const u8 in[16], u8 out[16])
{
    u32 w[4], nw[4], t[4];
    int i, b, r;

    for (i = 0; i < 4; i++)
        w[i] = rd32(in + 4 * i) ^ ctx->enc[0][i];
    for (r = 1; r < 8; r++) {
        for (b = 0; b < 4; b++) {
            u32 v = 0;
            for (i = 0; i < 4; i++)
                v ^= sq_et[i][(w[i] >> (8 * b)) & 0xff];
            nw[b] = v ^ ctx->enc[r][b];
        }
        for (i = 0; i < 4; i++)
            w[i] = nw[i];
    }
    for (b = 0; b < 4; b++) {
        u32 v = 0;
        for (i = 0; i < 4; i++)
            v |= (u32)hki_sq_s[(w[i] >> (8 * b)) & 0xff] << (8 * i);
        t[b] = v ^ ctx->enc[8][b];
    }
    for (i = 0; i < 4; i++)
        w32(out + 4 * i, t[i]);
}

void hki_sq_decrypt_block(const hki_sq_ctx *ctx, const u8 in[16], u8 out[16])
{
    u32 w[4], nw[4], t[4];
    int i, b, r;

    for (i = 0; i < 4; i++)
        w[i] = rd32(in + 4 * i) ^ ctx->dec[0][i];
    for (r = 1; r < 8; r++) {
        for (b = 0; b < 4; b++) {
            u32 v = 0;
            for (i = 0; i < 4; i++)
                v ^= sq_dt[i][(w[i] >> (8 * b)) & 0xff];
            nw[b] = v ^ ctx->dec[r][b];
        }
        for (i = 0; i < 4; i++)
            w[i] = nw[i];
    }
    for (b = 0; b < 4; b++) {
        u32 v = 0;
        for (i = 0; i < 4; i++)
            v |= (u32)hki_sq_is[(w[i] >> (8 * b)) & 0xff] << (8 * i);
        t[b] = v ^ ctx->dec[8][b];
    }
    for (i = 0; i < 4; i++)
        w32(out + 4 * i, t[i]);
}
