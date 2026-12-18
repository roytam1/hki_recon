#ifndef HKI_RIPEMD_H
#define HKI_RIPEMD_H

#include "common.h"

void hki_ripemd128(const u8 *data, u32 len, u8 out[16]);
void hki_ripemd256(const u8 *data, u32 len, u8 out[32]);

#endif
