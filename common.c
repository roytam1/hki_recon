#include "common.h"

u16 rd16(const u8 *p)
{
    return (u16)((u16)p[0] | ((u16)p[1] << 8));
}

void w16(u8 *p, u16 v)
{
    p[0] = (u8)(v & 0xff);
    p[1] = (u8)((v >> 8) & 0xff);
}

u32 rd32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

void w32(u8 *p, u32 v)
{
    p[0] = (u8)(v & 0xff);
    p[1] = (u8)((v >> 8) & 0xff);
    p[2] = (u8)((v >> 16) & 0xff);
    p[3] = (u8)((v >> 24) & 0xff);
}

static u32 crc_table[256];
static int crc_ready = 0;

static void make_crc_table(void)
{
    u32 c;
    int n, k;
    for (n = 0; n < 256; n++) {
        c = (u32)n;
        for (k = 0; k < 8; k++) {
            if (c & 1U)
                c = 0xedb88320U ^ (c >> 1);
            else
                c = c >> 1;
        }
        crc_table[n] = c;
    }
    crc_ready = 1;
}

u32 hki_crc32_update(u32 crc, const u8 *data, u32 len)
{
    u32 c;
    u32 i;
    if (!crc_ready)
        make_crc_table();
    c = crc ^ 0xffffffffU;
    for (i = 0; i < len; i++)
        c = crc_table[(c ^ data[i]) & 0xffU] ^ (c >> 8);
    return c ^ 0xffffffffU;
}

u32 hki_crc32(const u8 *data, u32 len)
{
    return hki_crc32_update(0, data, len);
}

u32 hki_adler32(const u8 *data, u32 len)
{
    u32 a = 1, b = 0;
    u32 i;
    for (i = 0; i < len; i++) {
        a += data[i];
        if (a >= 65521U)
            a -= 65521U;
        b += a;
        if (b >= 65521U)
            b -= 65521U;
    }
    return (b << 16) | a;
}
