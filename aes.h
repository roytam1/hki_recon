#ifndef HKI_AES_H
#define HKI_AES_H

#include "common.h"

typedef struct {
    u32 rk[60];
    int nr;
} hki_aes_ctx;

int hki_aes_setkey(hki_aes_ctx *ctx, const u8 *key, u32 keylen);
void hki_aes_encrypt_block(const hki_aes_ctx *ctx, const u8 in[16], u8 out[16]);
void hki_aes_decrypt_block(const hki_aes_ctx *ctx, const u8 in[16], u8 out[16]);

#endif
