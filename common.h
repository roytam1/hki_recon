#ifndef HKI_COMMON_H
#define HKI_COMMON_H

#include <stddef.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

u16 rd16(const u8 *p);
void w16(u8 *p, u16 v);
u32 rd32(const u8 *p);
void w32(u8 *p, u32 v);

u32 hki_crc32_update(u32 crc, const u8 *data, u32 len);
u32 hki_crc32(const u8 *data, u32 len);
u32 hki_adler32(const u8 *data, u32 len);

#endif
