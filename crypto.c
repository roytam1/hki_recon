#include <string.h>
#include "common.h"
#include "ripemd.h"
#include "aes.h"
#include "des.h"
#include "blowfish.h"
#include "twofish.h"
#include "square.h"
#include "crypto.h"

typedef union {
    hki_aes_ctx aes;
    hki_des_ctx des;
    hki_3tdes_ctx des3;
    hki_bf_ctx bf;
    hki_tf_ctx tf;
    hki_sq_ctx sq;
} cipher_ctx;

static int cipher_blocksize(int algo)
{
    switch (algo) {
    case 0: case 1: return 16;
    case 2: return 8;
    case 3: return 24;
    case 4: return 8;
    case 5: case 6: return 16;
    case 7: return 16;
    default: return 0;
    }
}

static u32 cipher_maxkey(int algo)
{
    switch (algo) {
    case 0: case 1: return 32;
    case 2: return 8;
    case 3: return 24;
    case 4: return 56;
    case 5: case 6: return 32;
    case 7: return 16;
    default: return 0;
    }
}

static int cipher_uses_rmd256(int algo)
{
    return (algo == 1 || algo == 4 || algo == 6);
}

static int cipher_setkey(int algo, cipher_ctx *ctx, const u8 *key, u32 keylen)
{
    switch (algo) {
    case 0: case 1:
        return hki_aes_setkey(&ctx->aes, key, keylen);
    case 2:
        return hki_des_setkey(&ctx->des, key, keylen);
    case 3:
        return hki_3tdes_setkey(&ctx->des3, key, keylen);
    case 4:
        return hki_bf_setkey(&ctx->bf, key, keylen);
    case 5: case 6:
        return hki_tf_setkey(&ctx->tf, key, keylen);
    case 7:
        return hki_sq_setkey(&ctx->sq, key, keylen);
    default:
        return 0;
    }
}

static void cipher_enc_block(int algo, const cipher_ctx *ctx,
                             const u8 *in, u8 *out)
{
    switch (algo) {
    case 0: case 1:
        hki_aes_encrypt_block(&ctx->aes, in, out);
        break;
    case 2:
        hki_des_encrypt_block(&ctx->des, in, out);
        break;
    case 3:
        hki_3tdes_encrypt_block(&ctx->des3, in, out);
        break;
    case 4:
        hki_bf_encrypt_block(&ctx->bf, in, out);
        break;
    case 5: case 6:
        hki_tf_encrypt_block(&ctx->tf, in, out);
        break;
    case 7:
        hki_sq_encrypt_block(&ctx->sq, in, out);
        break;
    default:
        break;
    }
}

static void cipher_dec_block(int algo, const cipher_ctx *ctx,
                             const u8 *in, u8 *out)
{
    switch (algo) {
    case 0: case 1:
        hki_aes_decrypt_block(&ctx->aes, in, out);
        break;
    case 2:
        hki_des_decrypt_block(&ctx->des, in, out);
        break;
    case 3:
        hki_3tdes_decrypt_block(&ctx->des3, in, out);
        break;
    case 4:
        hki_bf_decrypt_block(&ctx->bf, in, out);
        break;
    case 5: case 6:
        hki_tf_decrypt_block(&ctx->tf, in, out);
        break;
    case 7:
        hki_sq_decrypt_block(&ctx->sq, in, out);
        break;
    default:
        break;
    }
}

static void xor_bytes(u8 *dst, const u8 *a, const u8 *b, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++)
        dst[i] = a[i] ^ b[i];
}

int hki_crypt_buffer(int algo, const char *password, int decrypt,
                     u8 *data, u32 len)
{
    cipher_ctx ctx;
    u8 d128[16], d256[32];
    const u8 *key2;
    u32 key2len, maxkey, bs;
    u8 state[24], tmp[24], block[24];
    u32 plen, off, i;

    if (algo < 0 || algo > 7)
        return 0;
    bs = (u32)cipher_blocksize(algo);
    maxkey = cipher_maxkey(algo);
    plen = password ? (u32)strlen(password) : 0;
    if (cipher_uses_rmd256(algo)) {
        hki_ripemd256((const u8 *)password, plen, d256);
        key2 = d256;
        key2len = 32;
    } else {
        hki_ripemd128((const u8 *)password, plen, d128);
        key2 = d128;
        key2len = 16;
    }
    if (key2len > maxkey)
        key2len = maxkey;

    /* SetKey resets the working state buffers to 0xFF in FlexCompress, and
       the second (wrapper) key setup passes the 0x30 buffer as the IV, which
       leaves both state buffers at 0xFF. */
    memset(&ctx, 0, sizeof(ctx));
    if (!cipher_setkey(algo, &ctx, key2, key2len))
        return 0;

    memset(block, 0xff, bs);
    memset(state, 0xff, bs);

    /* Mode 0 as implemented by the FlexCompress cipher framework. */
    off = 0;
    while (len - off >= bs) {
        if (!decrypt) {
            xor_bytes(tmp, data + off, state, bs);
            cipher_enc_block(algo, &ctx, tmp, tmp);
            memcpy(data + off, tmp, bs);
            xor_bytes(state, tmp, state, bs);
        } else {
            memcpy(block, data + off, bs);
            xor_bytes(tmp, block, state, bs);
            cipher_dec_block(algo, &ctx, block, block);
            xor_bytes(data + off, block, state, bs);
            memcpy(state, tmp, bs);
        }
        off += bs;
    }
    if (off < len) {
        u32 rem = len - off;
        memcpy(tmp, state, bs);
        cipher_enc_block(algo, &ctx, tmp, tmp);
        for (i = 0; i < rem; i++)
            data[off + i] ^= tmp[i];
        xor_bytes(state, tmp, state, bs);
    }
    return 1;
}
