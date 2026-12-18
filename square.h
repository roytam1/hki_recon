#ifndef HKI_SQUARE_H
#define HKI_SQUARE_H

#include "common.h"

typedef struct {
    u32 enc[9][4];
    u32 dec[9][4];
} hki_sq_ctx;

int hki_sq_setkey(hki_sq_ctx *ctx, const u8 *key, u32 keylen);
void hki_sq_encrypt_block(const hki_sq_ctx *ctx, const u8 in[16], u8 out[16]);
void hki_sq_decrypt_block(const hki_sq_ctx *ctx, const u8 in[16], u8 out[16]);

#endif
