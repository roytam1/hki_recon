#ifndef HKI_DES_H
#define HKI_DES_H

#include "common.h"

typedef struct {
    u8 sub[16][8];
} hki_des_ctx;

typedef struct {
    hki_des_ctx k[3];
} hki_3tdes_ctx;

int hki_des_setkey(hki_des_ctx *ctx, const u8 *key, u32 keylen);
void hki_des_encrypt_block(const hki_des_ctx *ctx, const u8 in[8], u8 out[8]);
void hki_des_decrypt_block(const hki_des_ctx *ctx, const u8 in[8], u8 out[8]);

int hki_3tdes_setkey(hki_3tdes_ctx *ctx, const u8 *key, u32 keylen);
void hki_3tdes_encrypt_block(const hki_3tdes_ctx *ctx, const u8 in[24], u8 out[24]);
void hki_3tdes_decrypt_block(const hki_3tdes_ctx *ctx, const u8 in[24], u8 out[24]);

#endif
