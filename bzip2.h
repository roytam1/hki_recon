#ifndef HKI_BZIP2_H
#define HKI_BZIP2_H

#include "common.h"

int hki_bzip2_decompress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen);
int hki_bzip2_compress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen);

#endif
