#include "deflate.h"
#include <string.h>
#include <stdlib.h>

#define MAXBITS 15

typedef struct {
    u32 bitbuf;
    int bitcnt;
    const u8 *in;
    u32 inlen;
    u32 pos;
    int overrun;
} bitreader;

static void br_init(bitreader *br, const u8 *in, u32 inlen)
{
    br->bitbuf = 0;
    br->bitcnt = 0;
    br->in = in;
    br->inlen = inlen;
    br->pos = 0;
    br->overrun = 0;
}

static u32 br_get(bitreader *br, int n)
{
    u32 v;
    while (br->bitcnt < n) {
        u32 b = 0;
        if (br->pos < br->inlen)
            b = br->in[br->pos++];
        else
            br->overrun = 1;
        br->bitbuf |= b << br->bitcnt;
        br->bitcnt += 8;
    }
    if (n == 0)
        return 0;
    v = br->bitbuf & ((1U << n) - 1U);
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return v;
}

static void br_align(bitreader *br)
{
    int drop = br->bitcnt & 7;
    if (drop) {
        br->bitbuf >>= drop;
        br->bitcnt -= drop;
    }
    while (br->bitcnt >= 8) {
        br->bitbuf >>= 8;
        br->bitcnt -= 8;
    }
}

static int br_readbyte(bitreader *br, u8 *out)
{
    if (br->bitcnt >= 8) {
        *out = (u8)(br->bitbuf & 0xffU);
        br->bitbuf >>= 8;
        br->bitcnt -= 8;
        return 1;
    }
    if (br->pos >= br->inlen)
        return 0;
    *out = br->in[br->pos++];
    return 1;
}

typedef struct {
    u16 counts[MAXBITS + 1];
    u16 symbols[288];
    int maxbits;
    int total;
} hufftab;

static int build_huff(hufftab *h, const u8 *lens, int n)
{
    int i, len, sum, left;
    u16 start[MAXBITS + 1];
    memset(h, 0, sizeof(*h));
    h->total = 0;
    for (i = 0; i < n; i++) {
        if (lens[i] > MAXBITS)
            return 0;
        h->counts[lens[i]]++;
        if (lens[i] > h->maxbits)
            h->maxbits = lens[i];
    }
    if (h->counts[0] == n)
        return 1;
    /* reject oversubscribed code */
    left = 1;
    for (len = 1; len <= MAXBITS; len++) {
        left <<= 1;
        left -= h->counts[len];
        if (left < 0)
            return 0;
    }
    sum = 0;
    for (len = 1; len <= MAXBITS; len++) {
        start[len] = (u16)sum;
        sum += h->counts[len];
    }
    for (i = 0; i < n; i++) {
        len = lens[i];
        if (len)
            h->symbols[start[len]++] = (u16)i;
    }
    h->total = sum;
    return 1;
}

static int decode_huff(bitreader *br, const hufftab *h)
{
    int len;
    int code = 0;
    int first = 0;
    int index = 0;
    if (h->maxbits == 0)
        return -1;
    for (len = 1; len <= h->maxbits; len++) {
        int count;
        int diff;
        code = (code << 1) | (int)br_get(br, 1);
        count = h->counts[len];
        diff = code - first;
        if (diff >= 0 && diff < count)
            return (int)h->symbols[index + diff];
        index += count;
        first = (first + count) << 1;
    }
    return -1;
}

static int inflate_block(bitreader *br, u8 *out, u32 outcap, u32 *outpos)
{
    static const u16 len_base[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const u8 len_extra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const u16 dist_base[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const u8 dist_extra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    u32 bfinal, btype;
    bfinal = br_get(br, 1);
    btype = br_get(br, 2);
    if (btype == 0) {
        u16 len, nlen;
        u32 i;
        br_align(br);
        len = (u16)br_get(br, 16);
        nlen = (u16)br_get(br, 16);
        if ((u16)(len ^ 0xffff) != nlen)
            return 0;
        for (i = 0; i < len; i++) {
            u8 c;
            if (*outpos >= outcap)
                return 0;
            if (!br_readbyte(br, &c))
                return 0;
            out[(*outpos)++] = c;
        }
    } else if (btype == 1 || btype == 2) {
        hufftab lit, dist;
        u8 litlens[288];
        u8 distlens[32];
        int nlit, ndist, i;
        memset(litlens, 0, sizeof(litlens));
        memset(distlens, 0, sizeof(distlens));
        if (btype == 1) {
            for (i = 0; i < 144; i++) litlens[i] = 8;
            for (i = 144; i < 256; i++) litlens[i] = 9;
            for (i = 256; i < 280; i++) litlens[i] = 7;
            for (i = 280; i < 288; i++) litlens[i] = 8;
            for (i = 0; i < 32; i++) distlens[i] = 5;
            nlit = 288;
            ndist = 32;
        } else {
            static const u8 order[19] = {
                16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
            };
            int hlit, hdist, hclen, total, idx;
            u8 cl_lens[19];
            hufftab clh;
            memset(cl_lens, 0, sizeof(cl_lens));
            hlit = (int)br_get(br, 5) + 257;
            hdist = (int)br_get(br, 5) + 1;
            hclen = (int)br_get(br, 4) + 4;
            if (hlit > 286 || hdist > 30)
                return 0;
            for (i = 0; i < hclen; i++)
                cl_lens[order[i]] = (u8)br_get(br, 3);
            if (!build_huff(&clh, cl_lens, 19))
                return 0;
            total = hlit + hdist;
            idx = 0;
            while (idx < total) {
                int sym = decode_huff(br, &clh);
                if (sym < 0)
                    return 0;
                if (sym < 16) {
                    if (idx < hlit) litlens[idx] = (u8)sym;
                    else distlens[idx - hlit] = (u8)sym;
                    idx++;
                } else if (sym == 16) {
                    int rep, prev;
                    if (idx == 0)
                        return 0;
                    rep = (int)br_get(br, 2) + 3;
                    prev = (idx < hlit) ? litlens[idx - 1] : distlens[idx - hlit - 1];
                    while (rep-- > 0) {
                        if (idx >= total)
                            return 0;
                        if (idx < hlit) litlens[idx] = (u8)prev;
                        else distlens[idx - hlit] = (u8)prev;
                        idx++;
                    }
                } else if (sym == 17) {
                    int rep = (int)br_get(br, 3) + 3;
                    while (rep-- > 0) {
                        if (idx >= total)
                            return 0;
                        if (idx < hlit) litlens[idx] = 0;
                        else distlens[idx - hlit] = 0;
                        idx++;
                    }
                } else if (sym == 18) {
                    int rep = (int)br_get(br, 7) + 11;
                    while (rep-- > 0) {
                        if (idx >= total)
                            return 0;
                        if (idx < hlit) litlens[idx] = 0;
                        else distlens[idx - hlit] = 0;
                        idx++;
                    }
                } else {
                    return 0;
                }
            }
            nlit = hlit;
            ndist = hdist;
        }
        if (!build_huff(&lit, litlens, nlit))
            return 0;
        if (!build_huff(&dist, distlens, ndist))
            return 0;
        for (;;) {
            int sym = decode_huff(br, &lit);
            if (sym < 0)
                return 0;
            if (sym < 256) {
                if (*outpos >= outcap)
                    return 0;
                out[(*outpos)++] = (u8)sym;
            } else if (sym == 256) {
                break;
            } else {
                int li = sym - 257;
                u32 length, distance, start;
                int di;
                if (li < 0 || li >= 29)
                    return 0;
                length = len_base[li] + br_get(br, len_extra[li]);
                di = decode_huff(br, &dist);
                if (di < 0 || di >= 30)
                    return 0;
                distance = dist_base[di] + br_get(br, dist_extra[di]);
                if (distance == 0 || distance > *outpos)
                    return 0;
                if (*outpos + length > outcap)
                    return 0;
                start = *outpos - distance;
                {
                    u32 k;
                    for (k = 0; k < length; k++)
                        out[*outpos + k] = out[start + k];
                }
                *outpos += length;
            }
        }
    } else {
        return 0;
    }
    return (int)(bfinal ? 2 : 1);
}

static int inflate_raw(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    bitreader br;
    u32 pos = 0;
    int r;
    br_init(&br, in, inlen);
    do {
        r = inflate_block(&br, out, outcap, &pos);
        if (r == 0)
            return 0;
    } while (r == 1);
    if (br.overrun)
        return 0;
    br_align(&br);
    /* skip any remaining bytes are handled by caller */
    *outlen = pos;
    return 1;
}

int hki_zlib_decompress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    u32 cmf, flg;
    u32 hdrlen = 2;
    if (inlen < 6)
        return 0;
    cmf = in[0];
    flg = in[1];
    if ((cmf & 0x0fU) != 8)
        return 0;
    if ((cmf >> 4) > 7)
        return 0;
    if (((cmf << 8) + flg) % 31U != 0)
        return 0;
    if (flg & 0x20U) {
        if (inlen < 10)
            return 0;
        hdrlen = 6;
    }
    /* For inflate we need to stop exactly at final block; our raw parser
       relies on bitreader position but doesn't report byte boundary. We use
       full remainder and validate trailer by finding Adler at end of our
       bitreader after final block; easier: parse with raw over in+hdrlen to
       inlen-4, since trailer always last 4 bytes. */
    {
        u32 dlen = 0;
        u32 trailer;
        if (!inflate_raw(in + hdrlen, inlen - hdrlen - 4, out, outcap, &dlen))
            return 0;
        trailer = ((u32)in[inlen - 4] << 24) | ((u32)in[inlen - 3] << 16) |
                  ((u32)in[inlen - 2] << 8) | (u32)in[inlen - 1];
        if (trailer != hki_adler32(out, dlen))
            return 0;
        *outlen = dlen;
    }
    return 1;
}

/* ---------------- compressor ---------------- */

typedef struct {
    u8 *out;
    u32 outcap;
    u32 outpos;
    u32 bitbuf;
    int bitcnt;
    int overflow;
} bitwriter;

static void bw_init(bitwriter *bw, u8 *out, u32 outcap)
{
    bw->out = out;
    bw->outcap = outcap;
    bw->outpos = 0;
    bw->bitbuf = 0;
    bw->bitcnt = 0;
    bw->overflow = 0;
}

static void bw_putbits(bitwriter *bw, u32 v, int n)
{
    while (n > 0) {
        int k = 8 - bw->bitcnt;
        if (k > n)
            k = n;
        bw->bitbuf |= (v & ((1U << k) - 1U)) << bw->bitcnt;
        v >>= k;
        bw->bitcnt += k;
        n -= k;
        if (bw->bitcnt == 8) {
            if (bw->outpos >= bw->outcap)
                bw->overflow = 1;
            else
                bw->out[bw->outpos++] = (u8)(bw->bitbuf & 0xffU);
            bw->bitbuf = 0;
            bw->bitcnt = 0;
        }
    }
}

static void bw_flush(bitwriter *bw)
{
    if (bw->bitcnt > 0) {
        if (bw->outpos >= bw->outcap)
            bw->overflow = 1;
        else
            bw->out[bw->outpos++] = (u8)(bw->bitbuf & 0xffU);
        bw->bitbuf = 0;
        bw->bitcnt = 0;
    }
}

static u32 reverse_bits(u32 v, int n)
{
    u32 r = 0;
    while (n-- > 0) {
        r = (r << 1) | (v & 1U);
        v >>= 1;
    }
    return r;
}

static void emit_fixed_lit(bitwriter *bw, int sym)
{
    u32 code;
    int len;
    if (sym <= 143) {
        code = 0x30U + (u32)sym;
        len = 8;
    } else if (sym <= 255) {
        code = 0x190U + (u32)(sym - 144);
        len = 9;
    } else if (sym <= 279) {
        code = (u32)(sym - 256);
        len = 7;
    } else {
        code = 0xC0U + (u32)(sym - 280);
        len = 8;
    }
    bw_putbits(bw, reverse_bits(code, len), len);
}

static void emit_fixed_dist(bitwriter *bw, int code)
{
    bw_putbits(bw, reverse_bits((u32)code, 5), 5);
}

static int zlib_compress_fixed(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    static const u16 len_base[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const u8 len_extra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const u16 dist_base[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const u8 dist_extra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    int *head = (int *)0;
    int *prev = (int *)0;
    bitwriter bw;
    u32 pos = 0;
    u32 crc;
    head = (int *)malloc(sizeof(int) * 32768);
    prev = (int *)malloc(sizeof(int) * 32768);
    if (!head || !prev) {
        if (head) free(head);
        if (prev) free(prev);
        return 0;
    }
    {
        int i;
        for (i = 0; i < 32768; i++)
            head[i] = -1;
    }
    bw_init(&bw, out, outcap);
    /* zlib header 0x78 0x9c */
    if (bw.outcap < 2) {
        free(head); free(prev);
        return 0;
    }
    bw.out[bw.outpos++] = 0x78;
    bw.out[bw.outpos++] = 0x9c;
    bw_putbits(&bw, 1, 1); /* BFINAL */
    bw_putbits(&bw, 1, 2); /* fixed huffman */
    while (pos < inlen) {
        u32 best_len = 0, best_dist = 0;
        int best_code = 0;
        int chain = 0;
        int cur;
        u32 h = 0;
        if (pos + 2 < inlen) {
            h = (((u32)in[pos] << 10) ^ ((u32)in[pos + 1] << 5) ^ (u32)in[pos + 2]) & 32767U;
            cur = head[h];
        } else {
            cur = -1;
        }
        while (cur >= 0 && chain < 128) {
            u32 clen;
            if ((u32)cur < pos && pos - (u32)cur <= 32768U) {
                u32 maxl = inlen - pos;
                if (maxl > 258)
                    maxl = 258;
                clen = 0;
                while (clen < maxl && in[(u32)cur + clen] == in[pos + clen])
                    clen++;
                if (clen >= 3 && clen > best_len) {
                    best_len = clen;
                    best_dist = pos - (u32)cur;
                    if (clen == 258)
                        break;
                }
            }
            {
                int nxt = prev[cur & 32767];
                if (nxt >= cur)
                    break;
                cur = nxt;
            }
            chain++;
        }
        if (best_len >= 3) {
            u32 l = best_len;
            int li = 0;
            int di = 0;
            while (li < 28 && len_base[li + 1] <= l)
                li++;
            while (di < 29 && dist_base[di + 1] <= best_dist)
                di++;
            best_code = li;
            emit_fixed_lit(&bw, 257 + best_code);
            bw_putbits(&bw, l - len_base[best_code], len_extra[best_code]);
            emit_fixed_dist(&bw, di);
            bw_putbits(&bw, best_dist - dist_base[di], dist_extra[di]);
        } else {
            best_len = 1;
            emit_fixed_lit(&bw, in[pos]);
        }
        /* insert positions */
        {
            u32 j;
            for (j = 0; j < best_len; j++) {
                u32 p = pos + j;
                if (p + 2 < inlen) {
                    u32 hh = (((u32)in[p] << 10) ^ ((u32)in[p + 1] << 5) ^ (u32)in[p + 2]) & 32767U;
                    prev[p & 32767] = head[hh];
                    head[hh] = (int)p;
                }
            }
        }
        pos += best_len;
    }
    emit_fixed_lit(&bw, 256);
    bw_flush(&bw);
    if (bw.overflow) {
        free(head); free(prev);
        return 0;
    }
    crc = hki_adler32(in, inlen);
    if (bw.outpos + 4 > bw.outcap) {
        free(head); free(prev);
        return 0;
    }
    bw.out[bw.outpos++] = (u8)((crc >> 24) & 0xffU);
    bw.out[bw.outpos++] = (u8)((crc >> 16) & 0xffU);
    bw.out[bw.outpos++] = (u8)((crc >> 8) & 0xffU);
    bw.out[bw.outpos++] = (u8)(crc & 0xffU);
    *outlen = bw.outpos;
    free(head);
    free(prev);
    return 1;
}

int hki_zlib_compress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    return zlib_compress_fixed(in, inlen, out, outcap, outlen);
}
