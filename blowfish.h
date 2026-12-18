#ifndef HKI_BLOWFISH_H
#define HKI_BLOWFISH_H

#include "common.h"

typedef struct {
    u32 p[18];
    u32 s[4][256];
} hki_bf_ctx;

int hki_bf_setkey(hki_bf_ctx *ctx, const u8 *key, u32 keylen);
void hki_bf_encrypt_block(const hki_bf_ctx *ctx, const u8 in[8], u8 out[8]);
void hki_bf_decrypt_block(const hki_bf_ctx *ctx, const u8 in[8], u8 out[8]);

#endif
