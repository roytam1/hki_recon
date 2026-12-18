#ifndef HKI_DEFLATE_H
#define HKI_DEFLATE_H

#include "common.h"

int hki_zlib_decompress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen);
int hki_zlib_compress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen);

#endif
