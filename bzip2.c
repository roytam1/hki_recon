#include "bzip2.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    const u8 *in;
    u32 inlen;
    u32 pos;
    u32 bitbuf;
    int bitcnt;
} bzr;

static void bz_init(bzr *r, const u8 *in, u32 inlen)
{
    r->in = in;
    r->inlen = inlen;
    r->pos = 0;
    r->bitbuf = 0;
    r->bitcnt = 0;
}

static u32 bz_get(bzr *r, int n)
{
    u32 v;
    if (n == 0)
        return 0;
    while (r->bitcnt < n) {
        u32 b = 0;
        if (r->pos < r->inlen)
            b = r->in[r->pos++];
        r->bitbuf = (r->bitbuf << 8) | b;
        r->bitcnt += 8;
    }
    r->bitcnt -= n;
    v = (r->bitbuf >> r->bitcnt) & ((1U << n) - 1U);
    return v;
}

typedef struct {
    u16 counts[21];
    u16 symbols[258];
    int maxbits;
    int total;
} bzhuff;

static int bz_build_huff(bzhuff *h, const u8 *lens, int n)
{
    int i, len, sum, left;
    u16 start[21];
    memset(h, 0, sizeof(*h));
    for (i = 0; i < n; i++) {
        if (lens[i] < 1 || lens[i] > 20)
            return 0;
        h->counts[lens[i]]++;
        if (lens[i] > h->maxbits)
            h->maxbits = lens[i];
    }
    left = 1;
    for (len = 1; len <= 20; len++) {
        left <<= 1;
        left -= h->counts[len];
        if (left < 0)
            return 0;
    }
    sum = 0;
    for (len = 1; len <= 20; len++) {
        start[len] = (u16)sum;
        sum += h->counts[len];
    }
    for (i = 0; i < n; i++) {
        len = lens[i];
        h->symbols[start[len]++] = (u16)i;
    }
    h->total = sum;
    return 1;
}

static int bz_decode_huff(bzr *r, const bzhuff *h)
{
    int len, code = 0, first = 0, idx = 0;
    for (len = 1; len <= h->maxbits; len++) {
        int count, diff;
        code = (code << 1) | (int)bz_get(r, 1);
        count = h->counts[len];
        diff = code - first;
        if (diff >= 0 && diff < count)
            return (int)h->symbols[idx + diff];
        idx += count;
        first = (first + count) << 1;
    }
    return -1;
}

static int bz_decode_block(bzr *r, int block100k, u8 *out, u32 outcap, u32 *outpos)
{
    u32 block_crc;
    int randomized;
    u32 orig_ptr;
    u16 inuse16;
    u8 used[256];
    u8 seq[256];
    int nInUse = 0;
    int nGroups, nSelectors;
    u8 *selectors = (u8 *)0;
    u8 gmtf[6];
    int i, j;
    bzhuff huffs[6];
    u8 lens[258];
    u8 mtf[256];
    u8 *bwt = (u8 *)0;
    u32 maxbwt;
    u32 nblock = 0;
    u32 run = 0;
    int runbit = 0;
    int groupNo = -1;
    int groupPos = 0;
    int EOB;
    u32 *tt = (u32 *)0;
    u32 ftab[257];
    u32 tPos;
    int ok = 0;

    (void)randomized;
    block_crc = bz_get(r, 32);
    (void)block_crc;
    randomized = (int)bz_get(r, 1);
    (void)randomized;
    orig_ptr = bz_get(r, 24);
    inuse16 = (u16)bz_get(r, 16);
    memset(used, 0, sizeof(used));
    for (i = 0; i < 16; i++) {
        if ((inuse16 >> (15 - i)) & 1) {
            u16 w = (u16)bz_get(r, 16);
            for (j = 0; j < 16; j++) {
                if ((w >> (15 - j)) & 1) {
                    used[i * 16 + j] = 1;
                }
            }
        }
    }
    for (i = 0; i < 256; i++) {
        if (used[i])
            seq[nInUse++] = (u8)i;
    }
    if (nInUse == 0)
        return 0;
    nGroups = (int)bz_get(r, 3);
    if (nGroups < 2 || nGroups > 6)
        return 0;
    nSelectors = (int)bz_get(r, 15);
    if (nSelectors < 1 || nSelectors > 18002)
        return 0;
    selectors = (u8 *)malloc((size_t)nSelectors + 1);
    if (!selectors)
        return 0;
    for (i = 0; i < nGroups; i++)
        gmtf[i] = (u8)i;
    for (i = 0; i < nSelectors; i++) {
        j = 0;
        while (bz_get(r, 1)) {
            j++;
            if (j >= nGroups) {
                free(selectors);
                return 0;
            }
        }
        if (j > 0) {
            u8 v = gmtf[j];
            int k;
            for (k = j; k > 0; k--)
                gmtf[k] = gmtf[k - 1];
            gmtf[0] = v;
        }
        selectors[i] = gmtf[0];
    }
    for (i = 0; i < nGroups; i++) {
        int curr = (int)bz_get(r, 5);
        if (curr < 1 || curr > 20) {
            free(selectors);
            return 0;
        }
        for (j = 0; j < nInUse + 2; j++) {
            while (bz_get(r, 1)) {
                if (bz_get(r, 1))
                    curr--;
                else
                    curr++;
                if (curr < 1 || curr > 20) {
                    free(selectors);
                    return 0;
                }
            }
            lens[j] = (u8)curr;
        }
        if (!bz_build_huff(&huffs[i], lens, nInUse + 2)) {
            free(selectors);
            return 0;
        }
    }
    maxbwt = (u32)block100k * 100000U + 100U;
    bwt = (u8 *)malloc(maxbwt);
    if (!bwt) {
        free(selectors);
        return 0;
    }
    EOB = nInUse + 1;
    memcpy(mtf, seq, (size_t)nInUse);
    for (;;) {
        int sym;
        if (groupPos == 0) {
            groupNo++;
            if (groupNo >= nSelectors) {
                free(selectors);
                free(bwt);
                return 0;
            }
            groupPos = 50;
        }
        groupPos--;
        sym = bz_decode_huff(r, &huffs[selectors[groupNo]]);
        if (sym < 0 || sym > EOB) {
            free(selectors);
            free(bwt);
            return 0;
        }
        if (sym == 0 || sym == 1) {
            if (runbit > 24) {
                free(selectors);
                free(bwt);
                return 0;
            }
            run += (u32)(sym + 1) << runbit;
            runbit++;
            if (run > maxbwt) {
                free(selectors);
                free(bwt);
                return 0;
            }
            continue;
        }
        if (runbit > 0) {
            if (nblock + run > maxbwt) {
                free(selectors);
                free(bwt);
                return 0;
            }
            memset(bwt + nblock, mtf[0], run);
            nblock += run;
            run = 0;
            runbit = 0;
        }
        if (sym == EOB)
            break;
        {
            int idx = sym - 1;
            u8 ch;
            if (idx < 1 || idx >= nInUse) {
                free(selectors);
                free(bwt);
                return 0;
            }
            ch = mtf[idx];
            for (j = idx; j > 0; j--)
                mtf[j] = mtf[j - 1];
            mtf[0] = ch;
            if (nblock >= maxbwt) {
                free(selectors);
                free(bwt);
                return 0;
            }
            bwt[nblock++] = ch;
        }
    }
    free(selectors);
    if (nblock == 0) {
        free(bwt);
        *outpos = 0;
        return 1;
    }
    if (orig_ptr >= nblock) {
        free(bwt);
        return 0;
    }
    tt = (u32 *)malloc((size_t)nblock * sizeof(u32));
    if (!tt) {
        free(bwt);
        return 0;
    }
    memset(ftab, 0, sizeof(ftab));
    for (i = 0; i < (int)nblock; i++)
        ftab[(int)bwt[i] + 1]++;
    for (i = 1; i <= 256; i++)
        ftab[i] += ftab[i - 1];
    for (i = 0; i < (int)nblock; i++) {
        int c = bwt[i];
        tt[ftab[c]++] = (u32)i;
    }
    tPos = tt[orig_ptr];
    /* inverse BWT + RLE1 expansion */
    {
        long last = -1;
        int rcount = 0;
        u32 k;
        for (k = 0; k < nblock; k++) {
            int ch;
            if (tPos >= nblock) {
                ok = 0;
                break;
            }
            ch = bwt[tPos];
            tPos = tt[tPos];
            if (*outpos >= outcap) {
                ok = 0;
                break;
            }
            out[(*outpos)++] = (u8)ch;
            if (ch == (int)last) {
                rcount++;
            } else {
                last = ch;
                rcount = 1;
            }
            if (rcount == 4) {
                int extra;
                if (tPos >= nblock) {
                    ok = 0;
                    break;
                }
                /* The extra run count byte is the next character in the
                   decoded stream, so fetch it through the same traversal. */
                extra = bwt[tPos];
                tPos = tt[tPos];
                k++;
                if (*outpos + (u32)extra > outcap) {
                    ok = 0;
                    break;
                }
                while (extra-- > 0)
                    out[(*outpos)++] = (u8)ch;
                last = -1;
                rcount = 0;
            }
        }
        if (k == nblock)
            ok = 1;
    }
    free(tt);
    free(bwt);
    return ok;
}

int hki_bzip2_decompress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    bzr r;
    int block100k;
    u32 outpos = 0;
    if (inlen < 4)
        return 0;
    if (in[0] != 'B' || in[1] != 'Z' || in[2] != 'h')
        return 0;
    if (in[3] < '1' || in[3] > '9')
        return 0;
    block100k = in[3] - '0';
    bz_init(&r, in, inlen);
    bz_get(&r, 32); /* BZh9 */
    for (;;) {
        u32 hi = bz_get(&r, 24);
        u32 lo = bz_get(&r, 24);
        if (hi == 0x177245U && lo == 0x385090U) {
            bz_get(&r, 32); /* combined CRC */
            break;
        }
        if (hi != 0x314159U || lo != 0x265359U)
            return 0;
        if (!bz_decode_block(&r, block100k, out, outcap, &outpos))
            return 0;
    }
    *outlen = outpos;
    return 1;
}

/* ---------------- bzip2 compressor ---------------- */

typedef struct {
    u8 *out;
    u32 cap;
    u32 pos;
    u32 buf;
    int cnt;
    int over;
} bzbw;

static void bzbw_init(bzbw *bw, u8 *out, u32 cap)
{
    bw->out = out;
    bw->cap = cap;
    bw->pos = 0;
    bw->buf = 0;
    bw->cnt = 0;
    bw->over = 0;
}

static void bzbw_bit(bzbw *bw, u32 bit)
{
    bw->buf = (bw->buf << 1) | (bit & 1U);
    bw->cnt++;
    if (bw->cnt == 8) {
        if (bw->pos >= bw->cap)
            bw->over = 1;
        else
            bw->out[bw->pos++] = (u8)(bw->buf & 0xffU);
        bw->buf = 0;
        bw->cnt = 0;
    }
}

static void bzbw_bits(bzbw *bw, u32 v, int n)
{
    int i;
    for (i = n - 1; i >= 0; i--)
        bzbw_bit(bw, (v >> i) & 1U);
}

static void bzbw_flush(bzbw *bw)
{
    if (bw->cnt > 0) {
        int i;
        for (i = bw->cnt; i < 8; i++)
            bzbw_bit(bw, 0);
    }
}

static u32 bz_crc(const u8 *data, u32 len)
{
    u32 crc = 0xffffffffU;
    u32 i;
    int k;
    for (i = 0; i < len; i++) {
        crc ^= (u32)data[i] << 24;
        for (k = 0; k < 8; k++) {
            if (crc & 0x80000000U)
                crc = (crc << 1) ^ 0x04c11db7U;
            else
                crc <<= 1;
        }
    }
    return crc ^ 0xffffffffU;
}

static int bz_bwt(const u8 *s, u32 n, u8 *last, u32 *orig)
{
    int *sa, *rank, *tmp, *newrank, *cnt, *pn;
    u32 i, len;
    int classes, maxc;

    if (n == 0) {
        *orig = 0;
        return 1;
    }
    maxc = (int)n + 1;
    if (maxc < 256)
        maxc = 256;
    sa = (int *)malloc(sizeof(int) * (size_t)n);
    rank = (int *)malloc(sizeof(int) * (size_t)n);
    tmp = (int *)malloc(sizeof(int) * (size_t)n);
    newrank = (int *)malloc(sizeof(int) * (size_t)n);
    pn = (int *)malloc(sizeof(int) * (size_t)n);
    cnt = (int *)malloc(sizeof(int) * (size_t)maxc);
    if (!sa || !rank || !tmp || !newrank || !pn || !cnt) {
        if (sa) free(sa);
        if (rank) free(rank);
        if (tmp) free(tmp);
        if (newrank) free(newrank);
        if (pn) free(pn);
        if (cnt) free(cnt);
        return 0;
    }
    memset(cnt, 0, sizeof(int) * 256);
    for (i = 0; i < n; i++)
        cnt[s[i]]++;
    {
        int sum = 0;
        for (i = 0; i < 256; i++) {
            int c = cnt[i];
            cnt[i] = sum;
            sum += c;
        }
    }
    for (i = 0; i < n; i++) {
        int c = s[i];
        sa[cnt[c]++] = (int)i;
    }
    classes = 1;
    rank[sa[0]] = 0;
    for (i = 1; i < n; i++) {
        if (s[sa[i]] != s[sa[i - 1]])
            classes++;
        rank[sa[i]] = classes - 1;
    }
    for (len = 1; len < n && classes < (int)n; len <<= 1) {
        int sum;
        memset(cnt, 0, sizeof(int) * (size_t)classes);
        for (i = 0; i < n; i++) {
            int p = sa[i] - (int)len;
            if (p < 0)
                p += (int)n;
            pn[i] = p;
            cnt[rank[p]]++;
        }
        sum = 0;
        for (i = 0; i < (u32)classes; i++) {
            int c = cnt[i];
            cnt[i] = sum;
            sum += c;
        }
        for (i = 0; i < n; i++) {
            int p = pn[i];
            tmp[cnt[rank[p]]++] = p;
        }
        memcpy(sa, tmp, sizeof(int) * (size_t)n);
        classes = 1;
        newrank[sa[0]] = 0;
        for (i = 1; i < n; i++) {
            int cur = sa[i];
            int prev = sa[i - 1];
            u32 cur2 = ((u32)cur + len) % n;
            u32 prev2 = ((u32)prev + len) % n;
            if (rank[cur] != rank[prev] || rank[cur2] != rank[prev2])
                classes++;
            newrank[cur] = classes - 1;
        }
        memcpy(rank, newrank, sizeof(int) * (size_t)n);
    }
    *orig = 0;
    for (i = 0; i < n; i++) {
        if (sa[i] == 0)
            *orig = i;
        last[i] = s[((u32)sa[i] + n - 1U) % n];
    }
    free(sa); free(rank); free(tmp); free(newrank); free(pn); free(cnt);
    return 1;
}

static void bz_heap_push(int *heap, int *hsize, int node, const int *weight)
{
    int i = (*hsize)++;
    heap[i] = node;
    while (i > 0) {
        int p = (i - 1) / 2;
        int a = heap[p], b = heap[i];
        if (weight[a] < weight[b] || (weight[a] == weight[b] && a < b))
            break;
        heap[p] = b;
        heap[i] = a;
        i = p;
    }
}

static int bz_heap_pop(int *heap, int *hsize, const int *weight)
{
    int ret = heap[0];
    int i = 0;
    int n = --(*hsize);
    if (n > 0) {
        heap[0] = heap[n];
        for (;;) {
            int l = i * 2 + 1, r = l + 1, best = i;
            if (l < n) {
                int a = heap[l], b = heap[best];
                if (weight[a] < weight[b] || (weight[a] == weight[b] && a < b))
                    best = l;
            }
            if (r < n) {
                int a = heap[r], b = heap[best];
                if (weight[a] < weight[b] || (weight[a] == weight[b] && a < b))
                    best = r;
            }
            if (best == i)
                break;
            {
                int t = heap[i];
                heap[i] = heap[best];
                heap[best] = t;
            }
            i = best;
        }
    }
    return ret;
}

static void bz_huff_lengths(const int *freq, int alpha, u8 *lens)
{
    int w[260];
    int weight[520];
    int parent[520];
    int heap[520];
    int i;
    for (i = 0; i < alpha; i++)
        w[i] = freq[i] > 0 ? freq[i] : 1;
    for (;;) {
        int n = alpha;
        int hsize = 0;
        int maxlen = 0;
        for (i = 0; i < 520; i++)
            parent[i] = -1;
        for (i = 0; i < alpha; i++) {
            weight[i] = w[i];
            bz_heap_push(heap, &hsize, i, weight);
        }
        while (hsize > 1) {
            int a = bz_heap_pop(heap, &hsize, weight);
            int b = bz_heap_pop(heap, &hsize, weight);
            weight[n] = weight[a] + weight[b];
            parent[a] = n;
            parent[b] = n;
            bz_heap_push(heap, &hsize, n, weight);
            n++;
        }
        for (i = 0; i < alpha; i++) {
            int d = 0;
            int p = i;
            while (parent[p] != -1) {
                p = parent[p];
                d++;
            }
            lens[i] = (u8)d;
            if (d > maxlen)
                maxlen = d;
        }
        if (maxlen <= 20)
            break;
        for (i = 0; i < alpha; i++) {
            if (w[i] > 1)
                w[i] = (w[i] + 1) >> 1;
            else
                w[i] = 1;
        }
    }
}

static int bzip2_encode_stream(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    const int blockSize = 5;
    const u32 maxRaw = 300000;
    bzbw bw;
    u32 combined = 0;
    u32 pos = 0;
    u8 *rle = (u8 *)0;
    u8 *last = (u8 *)0;
    int *vals = (int *)0;
    u32 rlecap = 0;

    bzbw_init(&bw, out, outcap);
    if (outcap < 4)
        return 0;
    out[0] = 'B'; out[1] = 'Z'; out[2] = 'h'; out[3] = (u8)('0' + blockSize);
    bw.pos = 4;

    if (inlen == 0) {
        bzbw_bits(&bw, 0x177245U, 24);
        bzbw_bits(&bw, 0x385090U, 24);
        bzbw_bits(&bw, 0, 32);
        bzbw_flush(&bw);
        if (bw.over)
            return 0;
        *outlen = bw.pos;
        return 1;
    }
    rlecap = maxRaw + maxRaw / 4 + 1000;
    rle = (u8 *)malloc(rlecap);
    last = (u8 *)malloc(maxRaw + maxRaw / 4 + 1000);
    vals = (int *)malloc(sizeof(int) * (size_t)(maxRaw + maxRaw / 4 + 2000));
    if (!rle || !last || !vals) {
        if (rle) free(rle);
        if (last) free(last);
        if (vals) free(vals);
        return 0;
    }
    while (pos < inlen) {
        u32 chunk = inlen - pos;
        u32 rlen = 0;
        u32 i;
        u32 orig;
        u8 used[256];
        u16 inuse16;
        u8 seq[256];
        int nInUse = 0;
        u8 mtf[256];
        int nvals = 0;
        int zPend = 0;
        u32 block_crc;
        int freq[260];
        u8 lens[260];
        u32 codes[260];
        u32 next_code[21];
        int bl_count[21];
        int alphaSize;
        int nGroups = 2;
        int nSelectors;
        int gi;
        u32 sel_i;
        int k;

        if (chunk > maxRaw)
            chunk = maxRaw;
        /* RLE1 encode chunk */
        i = 0;
        while (i < chunk) {
            u8 ch = in[pos + i];
            u32 run = 1;
            while (i + run < chunk && in[pos + i + run] == ch && run < 259)
                run++;
            if (run < 4) {
                u32 t;
                for (t = 0; t < run; t++)
                    rle[rlen++] = ch;
            } else {
                rle[rlen++] = ch;
                rle[rlen++] = ch;
                rle[rlen++] = ch;
                rle[rlen++] = ch;
                rle[rlen++] = (u8)(run - 4);
            }
            i += run;
        }
        block_crc = bz_crc(in + pos, chunk);
        if (!bz_bwt(rle, rlen, last, &orig)) {
            free(rle); free(last); free(vals);
            return 0;
        }
        /* build used map and MTF/RLE2 */
        memset(used, 0, sizeof(used));
        for (i = 0; i < rlen; i++)
            used[last[i]] = 1;
        for (i = 0; i < 256; i++)
            if (used[i])
                seq[nInUse++] = (u8)i;
        memcpy(mtf, seq, (size_t)nInUse);
        for (i = 0; i < rlen; i++) {
            u8 ch = last[i];
            int j = 0;
            int t;
            while (j < nInUse && mtf[j] != ch)
                j++;
            for (t = j; t > 0; t--)
                mtf[t] = mtf[t - 1];
            mtf[0] = ch;
            if (j == 0) {
                zPend++;
            } else {
                while (zPend > 0) {
                    zPend--;
                    if (zPend & 1)
                        vals[nvals++] = 1;
                    else
                        vals[nvals++] = 0;
                    zPend >>= 1;
                }
                vals[nvals++] = j + 1;
            }
        }
        while (zPend > 0) {
            zPend--;
            if (zPend & 1)
                vals[nvals++] = 1;
            else
                vals[nvals++] = 0;
            zPend >>= 1;
        }
        alphaSize = nInUse + 2;
        vals[nvals++] = nInUse + 1; /* EOB */
        /* Huffman lengths (same table for both groups) */
        memset(freq, 0, sizeof(freq));
        for (i = 0; i < (u32)nvals; i++)
            freq[vals[i]]++;
        bz_huff_lengths(freq, alphaSize, lens);
        memset(bl_count, 0, sizeof(bl_count));
        for (i = 0; i < (u32)alphaSize; i++)
            bl_count[lens[i]]++;
        {
            u32 code = 0;
            for (k = 1; k <= 20; k++) {
                code = (code + (u32)bl_count[k - 1]) << 1;
                next_code[k] = code;
            }
            for (i = 0; i < (u32)alphaSize; i++)
                codes[i] = next_code[lens[i]]++;
        }
        nSelectors = (nvals + 49) / 50;
        /* block header */
        bzbw_bits(&bw, 0x314159U, 24);
        bzbw_bits(&bw, 0x265359U, 24);
        bzbw_bits(&bw, block_crc, 32);
        bzbw_bit(&bw, 0);
        bzbw_bits(&bw, orig, 24);
        inuse16 = 0;
        for (k = 0; k < 16; k++) {
            int any = 0;
            int j;
            for (j = 0; j < 16; j++)
                if (used[k * 16 + j])
                    any = 1;
            if (any)
                inuse16 |= (u16)(1U << (15 - k));
        }
        bzbw_bits(&bw, inuse16, 16);
        for (k = 0; k < 16; k++) {
            if ((inuse16 >> (15 - k)) & 1) {
                u16 mask = 0;
                int j;
                for (j = 0; j < 16; j++)
                    if (used[k * 16 + j])
                        mask |= (u16)(1U << (15 - j));
                bzbw_bits(&bw, mask, 16);
            }
        }
        bzbw_bits(&bw, (u32)nGroups, 3);
        bzbw_bits(&bw, (u32)nSelectors, 15);
        for (sel_i = 0; sel_i < (u32)nSelectors; sel_i++)
            bzbw_bit(&bw, 0);
        for (gi = 0; gi < nGroups; gi++) {
            int curr = lens[0];
            bzbw_bits(&bw, (u32)curr, 5);
            for (k = 0; k < alphaSize; k++) {
                while (curr < (int)lens[k]) {
                    bzbw_bit(&bw, 1);
                    bzbw_bit(&bw, 0);
                    curr++;
                }
                while (curr > (int)lens[k]) {
                    bzbw_bit(&bw, 1);
                    bzbw_bit(&bw, 1);
                    curr--;
                }
                bzbw_bit(&bw, 0);
            }
        }
        for (i = 0; i < (u32)nvals; i++) {
            int sym = vals[i];
            bzbw_bits(&bw, codes[sym], lens[sym]);
        }
        combined = (combined << 1) | (combined >> 31);
        combined ^= block_crc;
        pos += chunk;
        if (bw.over) {
            free(rle); free(last); free(vals);
            return 0;
        }
    }
    bzbw_bits(&bw, 0x177245U, 24);
    bzbw_bits(&bw, 0x385090U, 24);
    bzbw_bits(&bw, combined, 32);
    bzbw_flush(&bw);
    free(rle); free(last); free(vals);
    if (bw.over)
        return 0;
    *outlen = bw.pos;
    return 1;
}

int hki_bzip2_compress(const u8 *in, u32 inlen, u8 *out, u32 outcap, u32 *outlen)
{
    return bzip2_encode_stream(in, inlen, out, outcap, outlen);
}
