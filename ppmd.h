#ifndef HKI_PPMD_H
#define HKI_PPMD_H

#include "common.h"

int hki_ppmd_decompress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen);
int hki_ppmd_compress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen);

#endif
