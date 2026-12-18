#include "ppmd.h"
#include <stdlib.h>
#include <string.h>
#ifndef HKI_PPMD_MEM
#define HKI_PPMD_MEM 8
#endif
#ifndef HKI_PPMD_ORDER
#define HKI_PPMD_ORDER 8
#endif

/* PPMd var. H model/encoder/decoder (Dmitry Shkarin algorithm) as used by
   WinHKI / FlexCompress.  This is a direct portable translation for HKI2. */

static u8 *ppm_base;
static u32 ppm_size;
static u8 *pB48, *pB4C, *pB50;
static u32 freelist[38];

static const u16 w44516C[16] = {
    15581, 7999, 22975, 18675, 24571, 21829, 25553, 23965,
    25761, 23228, 26162, 24657, 26870, 21659, 27594, 15024
};
static const u8 b44518C[16] = {
    0x19, 0x0e, 0x09, 0x07, 0x05, 0x05, 0x04, 0x04,
    0x04, 0x03, 0x03, 0x03, 0x02, 0x02, 0x02, 0x02
};

static u8 ac_storage[140];
static u8 byte_446A9C[38];
#define byte_446AC1 (ac_storage)
#define byte_446AC2 (ac_storage + 1)

static u8 tab2_storage[260];
static u8 tab3_storage[260];
#define byte_4472A3 (tab2_storage)
#define byte_4472A4 (tab2_storage + 1)
#define byte_4473A3 (tab3_storage)
#define byte_4473A4 (tab3_storage + 1)

static u8 see_storage[1376 + 8];
#define unk_446C04 (see_storage)
#define unk_447164 (see_storage + 1376)

static u16 prob_storage[16 + 2048 + 2048];
#define word_4474A8 (prob_storage + 16)
#define unk_447488 ((u8 *)prob_storage)

static u8 byte_4471A4[260];
static u8 byte_4474A4, byte_4474A5, byte_4474A6;

static u32 d446BEC, d446BF0, d446BF4, d446BF8, d446BFC, d446C00;
static u8 *d447184, *d447188, *d44718C, *d447190;
static int d447194, d447198, d44719C, d4471A0;
static int ppm_fail;

static u16 g16(const u8 *p)
{
    return (u16)((u16)p[0] | ((u16)p[1] << 8));
}

static void s16(u8 *p, u16 v)
{
    p[0] = (u8)(v & 0xff);
    p[1] = (u8)((v >> 8) & 0xff);
}

static u32 g32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static void s32(u8 *p, u32 v)
{
    p[0] = (u8)(v & 0xff);
    p[1] = (u8)((v >> 8) & 0xff);
    p[2] = (u8)((v >> 16) & 0xff);
    p[3] = (u8)((v >> 24) & 0xff);
}

static u32 ref_of(u8 *p)
{
    if (!p)
        return 0;
    return (u32)(p - ppm_base) + 1;
}

static u8 *ptr_of(u32 r)
{
    if (!r)
        return (u8 *)0;
    return ppm_base + (r - 1);
}

static void swap6(u8 *a, u8 *b)
{
    u8 t[6];
    memcpy(t, a, 6);
    memcpy(a, b, 6);
    memcpy(b, t, 6);
}

static void ppm_free_mem(void)
{
    if (ppm_base) {
        free(ppm_base);
        ppm_base = (u8 *)0;
        ppm_size = 0;
    }
}

static int ppm_set_mem(int mb)
{
    u32 need;
    if (mb <= 0)
        return 0;
    need = (u32)mb << 20;
    if (ppm_base && need == ppm_size)
        return 1;
    ppm_free_mem();
    ppm_base = (u8 *)calloc(1, need);
    if (!ppm_base)
        return 0;
    ppm_size = need;
    return 1;
}

static void ppm_init_alloc(void)
{
    int i, j, k, m, res;
    int v0, v1;
    memset(freelist, 0, sizeof(freelist));
    memset(byte_446A9C, 0, sizeof(byte_446A9C));
    pB4C = ppm_base + 12 * (ppm_size / 12);
    pB50 = ppm_base;
    pB48 = ppm_base + 196608;
    if (pB48 > pB4C)
        pB48 = pB4C;
    i = 0;
    v0 = 1;
    for (i = 0; i < 4; i++)
        byte_446A9C[i] = (u8)(v0++);
    j = v0 + 1;
    for (; i < 8; i++, j += 2)
        byte_446A9C[i] = (u8)j;
    k = j + 1;
    for (; i < 12; i++, k += 3)
        byte_446A9C[i] = (u8)k;
    m = k + 1;
    for (; i < 38; i++, m += 4)
        byte_446A9C[i] = (u8)m;
    res = 0;
    for (i = 0; i < 128; i++) {
        res += (byte_446A9C[res] < i + 1);
        byte_446AC2[i] = (u8)res;
    }
    (void)v1;
}

static u8 *alloc_units(int a1)
{
    int v1 = byte_446AC1[a1];
    u8 *v2;
    if (freelist[v1]) {
        v2 = ptr_of(freelist[v1]);
        freelist[v1] = g32(v2);
        return v2;
    } else {
        u8 *v4 = pB48;
        pB48 += 12 * (int)byte_446A9C[v1];
        if (pB48 > pB4C) {
            if (pB50) {
                int i;
                for (i = 0; i < 128; i++) {
                    u8 *v6 = pB50;
                    s32(v6, freelist[37]);
                    freelist[37] = ref_of(v6);
                    pB50 += 1536;
                }
                pB50 = (u8 *)0;
            }
            pB48 -= 12 * (int)byte_446A9C[v1];
            {
                int v7 = v1;
                u8 *v8;
                int v9, v11, v12, v13;
                u8 *v10;
                do {
                    if (++v7 == 38)
                        return (u8 *)0;
                } while (!freelist[v7]);
                v8 = ptr_of(freelist[v7]);
                freelist[v7] = g32(v8);
                v9 = (int)byte_446A9C[v7] - (int)byte_446A9C[v1];
                v10 = v8 + 12 * (int)byte_446A9C[v1];
                v11 = byte_446AC1[v9];
                if (v9 != (int)byte_446A9C[v11]) {
                    v12 = v11 - 1;
                    s32(v10, freelist[v12]);
                    freelist[v12] = ref_of(v10);
                    v10 += 12 * (int)byte_446A9C[v12];
                    v9 -= (int)byte_446A9C[v12];
                }
                v13 = byte_446AC1[v9];
                s32(v10, freelist[v13]);
                freelist[v13] = ref_of(v10);
                return v8;
            }
        } else {
            return v4;
        }
    }
}

static u8 *alloc_end_node(void)
{
    if (pB4C == pB48)
        return alloc_units(1);
    pB4C -= 12;
    return pB4C;
}

static u8 *grow_ctx(u8 *result, int a2)
{
    u8 *v2 = result;
    int v3 = byte_446AC1[a2];
    u8 *v4;
    if ((int)byte_446AC2[a2] != v3) {
        v4 = alloc_units(a2 + 1);
        if (v4) {
            memcpy(v4, v2, (size_t)(12 * (int)byte_446A9C[v3]));
            s32(v2, freelist[v3]);
            freelist[v3] = ref_of(v2);
        }
        return v4;
    }
    return result;
}

static u8 *resize_ctx_ptr(u8 *a1, int a2, int a3)
{
    int v4 = byte_446AC1[a2];
    int v5 = byte_446AC1[a3];
    if (v5 == v4)
        return a1;
    if (freelist[v5]) {
        u8 *v7 = ptr_of(freelist[v5]);
        u8 *v8 = v7;
        freelist[v5] = g32(v7);
        memcpy(v7, a1, (size_t)(12 * (int)byte_446A9C[v5]));
        s32(a1, freelist[v4]);
        freelist[v4] = ref_of(a1);
        return v8;
    } else {
        int v9 = (int)byte_446A9C[v5];
        int v10 = (int)byte_446A9C[v4] - v9;
        u8 *v11 = a1 + 12 * v9;
        int v12 = (int)byte_446AC1[v10];
        if (v10 != (int)byte_446A9C[v12]) {
            int v13 = v12 - 1;
            s32(v11, freelist[v13]);
            freelist[v13] = ref_of(v11);
            v11 += 12 * (int)byte_446A9C[v13];
            v10 -= (int)byte_446A9C[v13];
        }
        {
            int v14 = byte_446AC1[v10];
            s32(v11, freelist[v14]);
            freelist[v14] = ref_of(v11);
        }
        return a1;
    }
}

static void free_unit_entry(u8 *result, int a2)
{
    int v2 = byte_446AC1[a2];
    s32(result, freelist[v2]);
    freelist[v2] = ref_of(result);
}

static void ppm_model_reset(void)
{
    u8 *v0;
    int v1, i, j, k, m, v4, v9, v13, v14;
    u8 *v5, *v6, *v7, *v8, *v15;

    ppm_fail = 0;
    ppm_init_alloc();
    v0 = alloc_end_node();
    if (!v0) {
        ppm_fail = 1;
        return;
    }
    d44718C = v0;
    s16(v0, 0);
    s32(v0 + 8, 0);
    s16(v0, 256);
    s16(v0 + 2, 257);
    {
        u8 *st = alloc_units(128);
        if (!st) {
            ppm_fail = 1;
            return;
        }
        s32(v0 + 4, ref_of(st));
        d44718C = v0;
        v1 = 0;
        byte_4474A6 = 0;
        do {
            st[6 * v1 + 0] = (u8)v1;
            st[6 * v1 + 1] = 1;
            s32(st + 6 * v1 + 2, 0);
            v1++;
        } while (v1 < 256);
        v4 = 1;
        v5 = st;
        d44719C = 1;
        for (;;) {
            v6 = d44718C;
            v7 = alloc_end_node();
            if (!v7) {
                ppm_fail = 1;
                return;
            }
            d44718C = v7;
            s32(v5 + 2, ref_of(d44718C));
            s16(d44718C, 1);
            s32(d44718C + 8, ref_of(v6));
            if (v4 == d4471A0)
                break;
            v5 = d44718C + 2;
            d44718C[2] = 0;
            d44718C[3] = 1;
            v4++;
        }
        v8 = d44718C;
        s16(v8, 0);
        d447184 = ptr_of(g32(v8 + 8));
        d447188 = d447184;
    }
    for (v9 = 0; v9 < 128; v9++) {
        for (i = 0; i < 16; i++) {
            word_4474A8[16 * v9 + i] = (u16)(0x4000 - (u16)(w44516C[i] / (u16)(v9 + 2)));
        }
    }
    for (j = 0; j < 6; j++)
        byte_4473A4[j] = (u8)(2 * j);
    for (; j < 50; j++)
        byte_4473A4[j] = 12;
    for (; j < 256; j++)
        byte_4473A4[j] = 14;
    for (k = 0; k < 43; k++) {
        for (v13 = 0; v13 < 8; v13++) {
            v14 = 4 * v13;
            v15 = unk_446C04 + 32 * k + v14;
            v15[2] = 3;
            s16(v15, (u16)(8 * (4 * k + 10)));
            v15[3] = 3;
        }
    }
    see_storage[2 + 32 * 43] = 7;
    for (m = 0; m < 4; m++)
        byte_4472A4[m] = (u8)m;
    for (; m < 12; m++)
        byte_4472A4[m] = (u8)(((m - 4) >> 1) + 4);
    for (; m < 44; m++)
        byte_4472A4[m] = (u8)(((m - 12) >> 2) + 8);
    for (; m < 256; m++)
        byte_4472A4[m] = (u8)(((m - 44) >> 3) + 16);
    memset(byte_4471A4, 0, 256);
    byte_4474A5 = 1;
    byte_4474A4 = 1;
}

static u8 *recalc_ctx(u8 *a1)
{
    int v19 = (int)g16(a1);
    int v18 = v19 - 1;
    u8 *stats = ptr_of(g32(a1 + 4));
    u8 *p;
    int v4, v3, v17, v5;
    u8 *v6;
    u32 v9u;
    u16 v10u;
    int i = (int)(d447190 - stats);
    while (i > 0) {
        swap6(stats + i, stats + i - 6);
        i -= 6;
    }
    stats[1] = (u8)(stats[1] + 4);
    s16(a1 + 2, (u16)(g16(a1 + 2) + 4));
    v3 = stats[1];
    v4 = (int)g16(a1 + 2) - v3;
    v17 = (d44719C != 0);
    stats[1] = (u8)((v17 + v3) >> 1);
    s16(a1 + 2, (u16)stats[1]);
    p = stats;
    do {
        p += 6;
        v4 -= p[1];
        v5 = (v17 + p[1]) >> 1;
        p[1] = (u8)v5;
        s16(a1 + 2, (u16)(g16(a1 + 2) + (u8)v5));
        if (p[1] > p[-5]) {
            u8 tmp[6];
            u8 *dst = p;
            memcpy(tmp, p, 6);
            do {
                memcpy(dst, dst - 6, 6);
                dst -= 6;
            } while (dst != stats && dst[-5] < tmp[1]);
            memcpy(dst, tmp, 6);
        }
        --v18;
    } while (v18);
    if (p[1] == 0) {
        do {
            ++v18;
            p -= 6;
        } while (p[1] == 0);
        v4 += v18;
        s16(a1, (u16)(g16(a1) - v18));
        if (g16(a1) != 1) {
            s16(a1 + 2, (u16)(g16(a1 + 2) + v4 - (v4 >> 1)));
            if (((g16(a1) + 1) >> 1) != ((v19 + 1) >> 1)) {
                s32(a1 + 4, ref_of(resize_ctx_ptr(stats, (v19 + 1) >> 1, (g16(a1) + 1) >> 1)));
            }
            d447190 = ptr_of(g32(a1 + 4));
            return d447190;
        } else {
            v6 = stats;
            v9u = g32(v6);
            v10u = g16(v6 + 4);
            do {
                u32 b = (v9u >> 8) & 0xffU;
                b -= b >> 1;
                v9u = (v9u & 0xffff00ffU) | (b << 8);
                v4 >>= 1;
            } while (v4 > 1);
            free_unit_entry(v6, (v19 + 1) >> 1);
            d447190 = a1 + 2;
            s32(a1 + 2, v9u);
            s16(a1 + 6, v10u);
            return (u8 *)0;
        }
    } else {
        s16(a1 + 2, (u16)(g16(a1 + 2) + v4 - (v4 >> 1)));
        if (((g16(a1) + 1) >> 1) != ((v19 + 1) >> 1)) {
            s32(a1 + 4, ref_of(resize_ctx_ptr(stats, (v19 + 1) >> 1, (g16(a1) + 1) >> 1)));
        }
        d447190 = ptr_of(g32(a1 + 4));
        return d447190;
    }
}

static int update_model(int a1, u8 *a2);

static int update_after_symbol(void)
{
    u8 v11[6];
    u8 *v12 = (u8 *)0;
    int v16 = 0;
    u8 *v0;
    u8 *v13;
    u8 *v3;
    u8 *v4;
    u32 v14;
    int v15;

    memcpy(v11, d447190, 6);
    if (v11[1] < 0x1f) {
        v0 = ptr_of(g32(d447184 + 8));
        if (v0) {
            if (g16(v0) == 1) {
                v12 = v0 + 2;
                v0[3] += (u8)(v0[3] < 0x20);
            } else {
                v12 = ptr_of(g32(v0 + 4));
                if (v12[0] != v11[0]) {
                    do {
                        v12 += 6;
                    } while (v12[0] != v11[0]);
                    if (v12[1] >= v12[-5]) {
                        swap6(v12, v12 - 6);
                        v12 -= 6;
                    }
                }
                if (v12[1] < 0x6c) {
                    v12[1] += 2;
                    s16(v0 + 2, (u16)(g16(v0 + 2) + 2));
                }
            }
        }
    }
    if (!d44719C) {
        if (update_model(2, (u8 *)0)) {
            d447188 = ptr_of(g32(v11 + 2));
            d447184 = d447188;
            return 1;
        }
        goto RESET;
    }
    if (--d44719C) {
        v13 = alloc_end_node();
        if (!v13) {
            goto RESET;
        }
        s16(v13, 0);
    } else {
        v13 = ptr_of(g32(v11 + 2));
        v16 = 1;
    }
    v3 = d44718C;
    if (g16(d44718C) == 0) {
        d44718C[2] = v11[0];
        s32(v3 + 4, ref_of(v13));
    }
    v4 = d447188;
    v14 = g16(d447184);
    v15 = (int)g16(d447184 + 2) - (int)v14 - ((int)v11[1] - 1);
    while (v4 != d447184) {
        u32 v5 = g16(v4);
        if (v5 == 1) {
            u8 *v7 = alloc_units(1);
            if (!v7) {
                goto RESET;
            }
            memcpy(v7, v4 + 2, 6);
            s32(v4 + 4, ref_of(v7));
            if (v7[1] >= 0x1e)
                v7[1] = 120;
            else
                v7[1] = (u8)(v7[1] * 2);
            s16(v4 + 2, (u16)((v14 > 3) + d447198 + v7[1]));
        } else {
            if ((v5 & 1) == 0) {
                u8 *v6 = grow_ctx(ptr_of(g32(v4 + 4)), (int)(v5 >> 1));
                s32(v4 + 4, ref_of(v6));
                if (!v6)
                    goto RESET;
            }
            s16(v4 + 2, (u16)(g16(v4 + 2) + (2 * (int)v5 < (int)v14) +
                              2 * (4 * (int)v5 <= (int)v14 && g16(v4 + 2) <= 8 * (int)v5)));
        }
        {
            u32 v8 = ((u32)g16(v4 + 2) + 6U) * 2U * (u32)v11[1];
            u32 v9 = (u32)v15 + (u32)g16(v4 + 2);
            if (v8 >= 6U * v9) {
                u16 add = (u16)((v8 >= 15U * v9) + (v8 >= 12U * v9) +
                                (v8 >= 9U * v9) + 4U);
                s16(v4 + 2, (u16)(g16(v4 + 2) + add));
                v8 = add;
            } else {
                s16(v4 + 2, (u16)(g16(v4 + 2) + 3));
                v8 = (v8 >= 4U * v9) + (v9 < v8) + 1U;
            }
            {
                u8 *v10 = ptr_of(g32(v4 + 4)) + 6 * v5;
                s32(v10 + 2, ref_of(v13));
                v10[0] = v11[0];
                v10[1] = (u8)v8;
                s16(v4, (u16)(v5 + 1));
                v4 = ptr_of(g32(v4 + 8));
            }
        }
    }
    if (!g32(v11 + 2)) {
        s32(d447190 + 2, ref_of(v13));
        ++d44719C;
        goto DONE;
    }
    if (g16(ptr_of(g32(v11 + 2))) || update_model(v16, v12)) {
        d447184 = ptr_of(g32(d447190 + 2));
DONE:
        d447188 = d447184;
        d44718C = v13;
        return 1;
    }
RESET:
    ppm_model_reset();
    byte_4474A4 = 0;
    byte_4474A5 = 0xff;
    return 0;
}

static int update_model(int a1, u8 *a2)
{
    u8 *v2 = d447184;
    u32 v16 = g32(d447190 + 2);
    u8 *ptrs[300];
    int nptrs = 0;
    u8 *i;
    u8 *v15;
    int v5, v7;
    u8 *j;
    u32 v8, v9;

    if (a1) {
        if (a1 == 2)
            v2 = ptr_of(g32(d447184 + 8));
    } else {
        ptrs[nptrs++] = d447190;
        if (!g32(d447184 + 8))
            goto LABEL16;
    }
    if (!a2)
        goto LABEL8;
    i = a2;
    v2 = ptr_of(g32(v2 + 8));
    while (g32(i + 2) == v16) {
        ptrs[nptrs++] = i;
        if (!g32(v2 + 8))
            goto LABEL16;
LABEL8:
        v2 = ptr_of(g32(v2 + 8));
        if (g16(v2) == 1) {
            i = v2 + 2;
        } else {
            i = ptr_of(g32(v2 + 4));
            while (i[0] != d447190[0])
                i += 6;
        }
    }
    v2 = ptr_of(g32(i + 2));
LABEL16:
    v15 = ptr_of(v16) + 2;
    if (g16(v2) == 1) {
        v15[1] = v2[3];
    } else {
        v5 = v15[0];
        j = ptr_of(g32(v2 + 4));
        while (v5 != (int)j[0])
            j += 6;
        v7 = j[1] - 1;
        v8 = (u32)g16(v2 + 2) - (u32)g16(v2) - (u32)v7;
        if (v8 < (u32)(2 * v7))
            v9 = (3 * v8 + 2 * (u32)v7 - 1) / (2 * v8);
        else
            v9 = (v8 < 5U * (u32)v7);
        v15[1] = (u8)(v9 + 1);
    }
    while (nptrs > 0) {
        u8 *v10 = v2;
        nptrs--;
        v2 = alloc_end_node();
        if (!v2)
            return 0;
        s32(ptrs[nptrs] + 2, ref_of(v2));
        s16(v2, 1);
        s32(v2 + 8, ref_of(v10));
        memcpy(v2 + 2, v15, 4);
        memcpy(v2 + 6, v15 + 4, 2);
    }
    if (!d44719C) {
        s16(ptr_of(v16), 1);
        s32(ptr_of(v16) + 8, ref_of(v2));
    }
    return 1;
}

/* encode a known symbol in multi-symbol context */
static void encode_multi(u8 *a1, int a2)
{
    u8 *v2;
    int v3, v4;
    d446BF4 = g16(a1 + 2);
    v2 = ptr_of(g32(a1 + 4));
    if (a2 == (int)v2[0]) {
        d446BF0 = v2[1];
        byte_4474A6 = (u8)(2 * (int)d446BF0 > (int)d446BF4);
        d447190 = v2;
        v2[1] = (u8)(v2[1] + 4);
        s16(a1 + 2, (u16)(g16(a1 + 2) + 4));
        if (v2[1] > 0x7c)
            recalc_ctx(a1);
        d446BEC = 0;
    } else {
        byte_4474A6 = 0;
        v3 = v2[1];
        v4 = (int)g16(a1) - 1;
        for (;;) {
            v2 += 6;
            if (a2 == (int)v2[0])
                break;
            v3 += v2[1];
            if (--v4 == 0) {
                u8 *scan = v2;
                int cnt;
                d446BEC = (u32)v3;
                byte_4471A4[scan[0]] = byte_4474A4;
                d447194 = (int)g16(a1);
                cnt = d447194 - 1;
                d447190 = (u8 *)0;
                do {
                    scan -= 6;
                    --cnt;
                    byte_4471A4[scan[0]] = byte_4474A4;
                } while (cnt);
                d446BF0 = d446BF4;
                return;
            }
        }
        d446BEC = (u32)v3;
        d446BF0 = (u32)(v2[1] + v3);
        d447190 = v2;
        v2[1] = (u8)(v2[1] + 4);
        s16(a1 + 2, (u16)(g16(a1 + 2) + 4));
        if (v2[1] > v2[-5]) {
            u8 tmp[6];
            memcpy(tmp, v2, 6);
            memcpy(v2, v2 - 6, 6);
            memcpy(v2 - 6, tmp, 6);
            d447190 = v2 - 6;
            if (v2[-5] > 0x7c)
                recalc_ctx(a1);
        }
    }
}

static void encode_suffix(u8 *a1, int a2)
{
    int v11 = (int)g16(a1) - d447194;
    u8 *v3;
    int v4;
    u8 *v5;
    u8 *v6;
    int v7;
    if ((int)g16(a1) == 256) {
        v3 = unk_447164;
        d446BF4 = 1;
    } else {
        v3 = unk_446C04 + 32 * (u8)byte_4472A3[v11]
            + 16 * (d447194 > v11)
            + 8 * (g16(a1 + 2) < 11 * (int)g16(a1))
            + 4 * ((ptr_of(g32(a1 + 8)) ? (int)g16(ptr_of(g32(a1 + 8))) - (int)g16(a1) : 0) > v11);
        v4 = (int)g16(v3) >> v3[2];
        s16(v3, (u16)(g16(v3) - v4));
        d446BF4 = (u32)(((v4 & 0x3ff) == 0) + (v4 & 0x3ff));
    }
    v5 = v3;
    v6 = ptr_of(g32(a1 + 4)) - 6;
    v7 = 0;
    for (;;) {
        do {
            v6 += 6;
        } while (byte_4471A4[v6[0]] == byte_4474A4);
        v7 += v6[1];
        if ((int)v6[0] == a2)
            break;
        byte_4471A4[v6[0]] = byte_4474A4;
        if (--v11 == 0) {
            d446BEC = (u32)v7;
            d446BF4 += (u32)v7;
            d446BF0 = d446BF4;
            s16(v5, (u16)(g16(v5) + d446BF4));
            d447194 = (int)g16(a1);
            return;
        }
    }
    d446BF0 = (u32)v7;
    {
        int v8 = (v11 == 1);
        int v12 = v11 - 1;
        d446BEC = (u32)(v7 - v6[1]);
        if (!v8) {
            u8 *v9 = v6;
            do {
                do {
                    v9 += 6;
                } while (byte_4471A4[v9[0]] == byte_4474A4);
                v7 += v9[1];
                --v12;
            } while (v12);
        }
    }
    d446BF4 += (u32)v7;
    if (v5[2] < 7u && !--v5[3]) {
        s16(v5, (u16)(g16(v5) * 2));
        {
            u8 v10 = v5[2];
            v5[2] = (u8)(v10 + 1);
            v5[3] = (u8)(3 << v10);
        }
    }
    d447190 = v6;
    v6[1] = (u8)(v6[1] + 4);
    s16(a1 + 2, (u16)(g16(a1 + 2) + 4));
    if (v6[1] > 0x7c)
        recalc_ctx(a1);
    ++byte_4474A4;
}

/* decoder for multi-symbol context */
static void decode_multi(u8 *a1)
{
    u8 *v1;
    int v9, v2;
    d446BF4 = g16(a1 + 2);
    v1 = ptr_of(g32(a1 + 4));
    d446C00 /= d446BF4;
    v9 = (int)((d446BFC - d446BF8) / d446C00);
    v2 = v1[1];
    if (v9 >= v2) {
        byte_4474A6 = 0;
        {
            int v4 = (int)g16(a1) - 1;
            for (;;) {
                v1 += 6;
                v2 += v1[1];
                if (v2 > v9)
                    break;
                if (--v4 == 0) {
                    int v5;
                    d446BEC = (u32)v2;
                    byte_4471A4[v1[0]] = byte_4474A4;
                    d447194 = (int)g16(a1);
                    v5 = d447194 - 1;
                    d447190 = (u8 *)0;
                    do {
                        v1 -= 6;
                        --v5;
                        byte_4471A4[v1[0]] = byte_4474A4;
                    } while (v5);
                    d446BF0 = d446BF4;
                    return;
                }
            }
        }
        d446BF0 = (u32)v2;
        d446BEC = (u32)(v2 - v1[1]);
        d447190 = v1;
        v1[1] = (u8)(v1[1] + 4);
        s16(a1 + 2, (u16)(g16(a1 + 2) + 4));
        if (v1[1] > v1[-5]) {
            u8 tmp[6];
            memcpy(tmp, v1, 6);
            memcpy(v1, v1 - 6, 6);
            memcpy(v1 - 6, tmp, 6);
            d447190 = v1 - 6;
            if (v1[-5] > 0x7c)
                recalc_ctx(a1);
        }
    } else {
        d446BF0 = (u32)v2;
        byte_4474A6 = (u8)(2 * v2 > (int)d446BF4);
        d447190 = v1;
        v1[1] = (u8)(v2 + 4);
        s16(a1 + 2, (u16)(g16(a1 + 2) + 4));
        if (v2 + 4 > 124)
            recalc_ctx(a1);
        d446BEC = 0;
    }
}

/* decoder for suffix context */
static void decode_suffix(u8 *a1)
{
    int v19 = (int)g16(a1) - d447194;
    int v17 = v19;
    u8 *v1;
    u8 *list[256];
    int n = 0;
    u8 *v4;
    int v5 = 0;
    int v8;
    u8 *v9;
    if ((int)g16(a1) == 256) {
        v1 = unk_447164;
        d446BF4 = 1;
    } else {
        int v2;
        v1 = unk_446C04 + 32 * (u8)byte_4472A3[v17]
            + 16 * (d447194 > v17)
            + 8 * (g16(a1 + 2) < 11 * (int)g16(a1))
            + 4 * ((ptr_of(g32(a1 + 8)) ? (int)g16(ptr_of(g32(a1 + 8))) - (int)g16(a1) : 0) > v17);
        v2 = (int)g16(v1) >> v1[2];
        s16(v1, (u16)(g16(v1) - v2));
        d446BF4 = (u32)(((v2 & 0x3ff) == 0) + (v2 & 0x3ff));
    }
    v4 = ptr_of(g32(a1 + 4)) - 6;
    do {
        do {
            v4 += 6;
        } while (byte_4471A4[v4[0]] == byte_4474A4);
        list[n++] = v4;
        v5 += v4[1];
        --v19;
    } while (v19);
    d446BF4 += (u32)v5;
    d446C00 /= d446BF4;
    v8 = (int)((d446BFC - d446BF8) / d446C00);
    v9 = list[0];
    if (v5 <= v8) {
        int i;
        d446BEC = (u32)v5;
        d446BF0 = d446BF4;
        for (i = 0; i < n; i++)
            byte_4471A4[list[i][0]] = byte_4474A4;
        s16(v1, (u16)(g16(v1) + d446BF4));
        d447194 = (int)g16(a1);
    } else {
        int v10 = 0;
        int idx = 0;
        for (;;) {
            v10 += v9[1];
            if (v8 < v10)
                break;
            idx++;
            v9 = list[idx];
        }
        d446BF0 = (u32)v10;
        d446BEC = (u32)(v10 - v9[1]);
        if (v1[2] < 7u) {
            if (--v1[3] == 0) {
                int v12;
                s16(v1, (u16)(g16(v1) * 2));
                v12 = v1[2];
                v1[2] = (u8)(v12 + 1);
                v1[3] = (u8)(3 << v12);
            }
        }
        d447190 = v9;
        v9[1] = (u8)(v9[1] + 4);
        s16(a1 + 2, (u16)(g16(a1 + 2) + 4));
        if (v9[1] > 0x7c)
            recalc_ctx(a1);
        ++byte_4474A4;
    }
}

static int ppmd_encode_internal(const u8 *src, u32 slen, u8 *dst, u32 dcap, u32 *dlen,
                                int mem_mb, int order)
{
    u32 v13 = 0;
    int v5 = 4;
    int v11;
    int header;
    if (dcap < 4)
        return 0;
    if (mem_mb < 1 || mem_mb > 256 || order < 1 || order > 16)
        return 0;
    d4471A0 = order;
    header = (16 * (mem_mb - 1)) | (order - 1) | 0x6000;
    dst[0] = (u8)(header & 0xff);
    dst[1] = (u8)((header >> 8) & 0xff);
    dst[2] = (u8)((header >> 16) & 0xff);
    dst[3] = (u8)((header >> 24) & 0xff);
    if (!ppm_set_mem(mem_mb))
        return 0;
    d446BF8 = 0;
    d446C00 = 0xffffffffU;
    ppm_model_reset();
    if (ppm_fail)
        return 0;
    for (;;) {
        u16 *v10;
        if (v13 < slen)
            v11 = src[v13++];
        else
            v11 = -1;
        if (g16(d447184) == 1) {
            u8 *v7 = d447184 + 2;
            v10 = (u16 *)(unk_447488 + 32 * (int)d447184[3] +
                          2 * (int)byte_4473A3[ptr_of(g32(d447184 + 8)) ? g16(ptr_of(g32(d447184 + 8))) : 0] +
                          2 * (int)byte_4474A6);
            if ((int)d447184[2] == v11) {
                d447190 = d447184 + 2;
                d447184[3] += (u8)(d447184[3] < 0x80);
                d446BEC = 0;
                d446BF0 = g16((u8 *)v10);
                {
                    u16 nv = (u16)(g16((u8 *)v10) + 128 - ((g16((u8 *)v10) + 32) >> 7));
                    s16((u8 *)v10, nv);
                }
                byte_4474A6 = 1;
            } else {
                d446BEC = g16((u8 *)v10);
                {
                    u16 nv = (u16)(g16((u8 *)v10) - ((g16((u8 *)v10) + 32) >> 7));
                    s16((u8 *)v10, nv);
                }
                d446BF0 = 0x4000;
                d447198 = b44518C[g16((u8 *)v10) >> 10];
                d447194 = 1;
                byte_4471A4[*v7] = byte_4474A4;
                byte_4474A6 = 0;
                d447190 = (u8 *)0;
            }
            d446C00 = (u32)d446C00 >> 14;
            d446BF8 += d446BEC * d446C00;
            d446C00 *= d446BF0 - d446BEC;
        } else {
            encode_multi(d447184, v11);
            d446C00 /= d446BF4;
            d446BF8 += d446BEC * d446C00;
            d446C00 *= d446BF0 - d446BEC;
        }
    LABEL20:
        if (d447190) {
            if (d44719C || !g16(ptr_of(g32(d447190 + 2)))) {
                update_after_symbol();
                if (ppm_fail)
                    return 0;
                if (!byte_4474A4) {
                    byte_4474A4 = 1;
                    memset(byte_4471A4, 0, 256);
                }
            } else {
                d447188 = ptr_of(g32(d447190 + 2));
                d447184 = d447188;
            }
            for (;;) {
                if ((d446BF8 ^ (u32)(d446C00 + d446BF8)) >= 0x1000000U) {
                    if (d446C00 >= 0x8000U)
                        goto LABEL4;
                    d446C00 = (u32)(0U - d446BF8) & 0x7fffU;
                }
                if ((u32)v5 >= dcap)
                    return 0;
                dst[v5++] = (u8)((d446BF8 >> 24) & 0xffU);
                d446C00 <<= 8;
                d446BF8 <<= 8;
            }
        }
        for (;;) {
            if ((d446BF8 ^ (u32)(d446C00 + d446BF8)) < 0x1000000U)
                goto LABEL13;
            if (d446C00 >= 0x8000U)
                break;
            d446C00 = (u32)(0U - d446BF8) & 0x7fffU;
        LABEL13:
            if ((u32)v5 >= dcap)
                return 0;
            dst[v5++] = (u8)((d446BF8 >> 24) & 0xffU);
            d446C00 <<= 8;
            d446BF8 <<= 8;
        }
        for (;;) {
            ++d44719C;
            {
                u8 *v8 = ptr_of(g32(d447184 + 8));
                d447184 = v8;
                if (!v8)
                    break;
                if (g16(v8) != d447194) {
                    encode_suffix(v8, v11);
                    d446C00 /= d446BF4;
                    d446BF8 += d446BEC * d446C00;
                    d446C00 *= d446BF0 - d446BEC;
                    goto LABEL20;
                }
            }
        }
        {
            int i;
            for (i = 0; i < 4; i++) {
                if ((u32)v5 >= dcap)
                    return 0;
                dst[v5++] = (u8)((d446BF8 >> 24) & 0xffU);
                d446BF8 <<= 8;
            }
        }
        *dlen = (u32)v5;
        ppm_free_mem();
        return 1;
    LABEL4:
        continue;
    }
}

static int ppmd_decode_internal(const u8 *src, u32 slen, u8 *dst, u32 dcap, u32 *dlen)
{
    u32 v4 = 4;
    int v18;
    int v19;
    int v20;
    u32 v17 = 0;
    int i;
    if (slen < 4)
        return 0;
    v18 = (int)g32(src);
    d4471A0 = (v18 & 0xf) + 1;
    v19 = (u8)(v18 >> 4) + 1;
    v20 = (v18 >> 12) + 65;
    (void)v20;
    if ((v18 >> 12) != 6)
        return 0;
    if (v19 < 1 || v19 > 256)
        return 0;
    if (!ppm_set_mem(v19))
        return 0;
    d446BFC = 0;
    d446BF8 = 0;
    d446C00 = 0xffffffffU;
    for (i = 0; i < 4; i++) {
        int v7;
        if (v4 < slen)
            v7 = src[v4++];
        else
            v7 = -1;
        d446BFC = (d446BFC << 8) | (u32)v7;
    }
    ppm_model_reset();
    if (ppm_fail)
        return 0;
    for (;;) {
        if (g16(d447184) == 1) {
            u8 *v22 = d447184 + 2;
            u16 *v9 = (u16 *)(unk_447488 + 32 * (int)d447184[3] +
                              2 * (int)byte_4473A3[ptr_of(g32(d447184 + 8)) ? g16(ptr_of(g32(d447184 + 8))) : 0] +
                              2 * (int)byte_4474A6);
            d446C00 = (u32)d446C00 >> 14;
            if ((d446BFC - d446BF8) / d446C00 >= (u32)g16((u8 *)v9)) {
                d446BEC = g16((u8 *)v9);
                {
                    u16 nv = (u16)(g16((u8 *)v9) - ((g16((u8 *)v9) + 32) >> 7));
                    s16((u8 *)v9, nv);
                }
                d446BF0 = 0x4000;
                d447198 = b44518C[g16((u8 *)v9) >> 10];
                d447194 = 1;
                byte_4471A4[*v22] = byte_4474A4;
                byte_4474A6 = 0;
                d447190 = (u8 *)0;
            } else {
                d447190 = v22;
                v22[1] += (u8)(v22[1] < 0x80);
                d446BEC = 0;
                d446BF0 = g16((u8 *)v9);
                {
                    u16 nv = (u16)(g16((u8 *)v9) + 128 - ((g16((u8 *)v9) + 32) >> 7));
                    s16((u8 *)v9, nv);
                }
                byte_4474A6 = 1;
            }
        } else {
            decode_multi(d447184);
        }
        d446BF8 += d446BEC * d446C00;
        d446C00 *= d446BF0 - d446BEC;
    LABEL27:
        if (d447190) {
            int v23 = d447190[0];
            if (v17 >= dcap)
                return 0;
            dst[v17++] = (u8)v23;
            if (d44719C || !g16(ptr_of(g32(d447190 + 2)))) {
                update_after_symbol();
                if (ppm_fail)
                    return 0;
                if (!byte_4474A4) {
                    byte_4474A4 = 1;
                    memset(byte_4471A4, 0, 256);
                }
            } else {
                d447188 = ptr_of(g32(d447190 + 2));
                d447184 = d447188;
            }
            for (;;) {
                int v13;
                if ((d446BF8 ^ (u32)(d446C00 + d446BF8)) >= 0x1000000U) {
                    if (d446C00 >= 0x8000U)
                        goto LABEL11;
                    d446C00 = (u32)(0U - d446BF8) & 0x7fffU;
                }
                if (v4 < slen)
                    v13 = src[v4++];
                else
                    v13 = -1;
                d446BFC = (d446BFC << 8) | (u32)v13;
                d446C00 <<= 8;
                d446BF8 <<= 8;
            }
        }
        for (;;) {
            int v10;
            if ((d446BF8 ^ (u32)(d446C00 + d446BF8)) < 0x1000000U)
                goto LABEL17;
            if (d446C00 >= 0x8000U)
                break;
            d446C00 = (u32)(0U - d446BF8) & 0x7fffU;
        LABEL17:
            if (v4 < slen)
                v10 = src[v4++];
            else
                v10 = -1;
            d446BFC = (d446BFC << 8) | (u32)v10;
            d446C00 <<= 8;
            d446BF8 <<= 8;
        }
        for (;;) {
            ++d44719C;
            {
                u8 *v12 = ptr_of(g32(d447184 + 8));
                d447184 = v12;
                if (!v12)
                    break;
                if (g16(v12) != d447194) {
                    decode_suffix(v12);
                    d446BF8 += d446BEC * d446C00;
                    d446C00 *= d446BF0 - d446BEC;
                    goto LABEL27;
                }
            }
        }
        *dlen = v17;
        ppm_free_mem();
        return 1;
    LABEL11:
        /* prepare next symbol */
        if (v17 > dcap)
            return 0;
        if (v17 == dcap) {
            /* We cannot know end of stream early; in HKI we know exact
               output size, so when output is full stop. */
            *dlen = v17;
            ppm_free_mem();
            return 1;
        }
        continue;
    }
}

int hki_ppmd_compress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    int mem_mb = HKI_PPMD_MEM;
    int order = HKI_PPMD_ORDER;
    return ppmd_encode_internal(in, inlen, out, outcap, outlen, mem_mb, order);
}

int hki_ppmd_decompress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    return ppmd_decode_internal(in, inlen, out, outcap, outlen);
}
