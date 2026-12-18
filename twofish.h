#ifndef HKI_TWOFISH_H
#define HKI_TWOFISH_H

#include "common.h"

typedef struct {
    u32 k[40];
    u32 s[4];
    int kw;
} hki_tf_ctx;

int hki_tf_setkey(hki_tf_ctx *ctx, const u8 *key, u32 keylen);
void hki_tf_encrypt_block(const hki_tf_ctx *ctx, const u8 in[16], u8 out[16]);
void hki_tf_decrypt_block(const hki_tf_ctx *ctx, const u8 in[16], u8 out[16]);

#endif
