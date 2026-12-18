#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "common.h"
#include "deflate.h"
#include "bzip2.h"
#include "ppmd.h"
#include "crypto.h"

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#endif

#define HKI_LOCAL_SIG   0x05045c61U
#define HKI_LOCAL_NEW   0x01494b48U
#define HKI_CENTRAL_SIG 0x03025c61U
#define HKI_EOCD_SIG    0x06054141U
#define ZIP_LOCAL_SIG   0x04034b50U
#define ZIP_CENTRAL_SIG 0x02014b50U
#define ZIP_EOCD_SIG    0x06054b50U
#define HKI_CHUNK_SIZE  0x00100000U
#define HKI_VERSION     0x4114U
/* FlexCompress encrypts HKI filenames (flags bit 0) with Rijndael-256 and
   this fixed decimal password derived from the HKI EOCD signature. */
#define HKI_NAME_PASSWORD "101007681"

typedef struct {
    char *name;
    u32 name_len;
    u32 crc;
    u32 comp_size;
    u32 uncomp_size;
    u32 local_off;
    u16 method;
    u16 flags;
    u16 dtime;
    u16 ddate;
} hki_entry;

typedef struct {
    u8 *data;
    u32 len;
    u32 cap;
} dynbuf;

static int db_reserve(dynbuf *b, u32 need)
{
    u8 *nd;
    u32 nc;
    if (need <= b->cap)
        return 1;
    nc = b->cap ? b->cap : 4096;
    while (nc < need) {
        if (nc > 0x40000000U) {
            nc = need;
            break;
        }
        nc *= 2;
    }
    nd = (u8 *)realloc(b->data, nc);
    if (!nd)
        return 0;
    b->data = nd;
    b->cap = nc;
    return 1;
}

static int db_append(dynbuf *b, const u8 *p, u32 n)
{
    if (!db_reserve(b, b->len + n))
        return 0;
    memcpy(b->data + b->len, p, n);
    b->len += n;
    return 1;
}

static void db_free(dynbuf *b)
{
    if (b->data)
        free(b->data);
    b->data = (u8 *)0;
    b->len = 0;
    b->cap = 0;
}

static u8 *read_whole_file(const char *fn, u32 *outlen)
{
    FILE *f;
    long sz;
    u8 *buf;
    size_t got;
    f = fopen(fn, "rb");
    if (!f)
        return (u8 *)0;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return (u8 *)0;
    }
    sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return (u8 *)0;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return (u8 *)0;
    }
    buf = (u8 *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return (u8 *)0;
    }
    got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) {
        free(buf);
        return (u8 *)0;
    }
    *outlen = (u32)sz;
    return buf;
}

static void dos_time_now(u16 *dtime, u16 *ddate)
{
    time_t t = time((time_t *)0);
    struct tm *tmv = localtime(&t);
    int year, mon, day, hour, min, sec;
    if (!tmv) {
        *dtime = 0;
        *ddate = 0;
        return;
    }
    year = tmv->tm_year + 1900;
    mon = tmv->tm_mon + 1;
    day = tmv->tm_mday;
    hour = tmv->tm_hour;
    min = tmv->tm_min;
    sec = tmv->tm_sec;
    if (year < 1980)
        year = 1980;
    if (year > 2107)
        year = 2107;
    *dtime = (u16)((hour << 11) | (min << 5) | (sec / 2));
    *ddate = (u16)(((year - 1980) << 9) | (mon << 5) | day);
}

static char *norm_name(const char *s)
{
    size_t n = strlen(s);
    char *r;
    size_t i, j = 0;
    int absolute = 0;
    if (n >= 2 && s[1] == ':')
        absolute = 1;
    if (n > 0 && (s[0] == '/' || s[0] == '\\'))
        absolute = 1;
    if (absolute) {
        size_t k = n;
        while (k > 0 && s[k - 1] != '/' && s[k - 1] != '\\')
            k--;
        s += k;
        n = strlen(s);
    }
    r = (char *)malloc(n + 1);
    if (!r)
        return (char *)0;
    i = 0;
    while (i < n && (s[i] == '/' || s[i] == '\\'))
        i++;
    while (i < n) {
        char c = s[i++];
        if (c == '\\')
            c = '/';
        if (c == '.' && (i >= n || s[i] == '/' || s[i] == '\\')) {
            if (j == 0 || r[j - 1] == '/') {
                if (i < n)
                    i++;
                continue;
            }
        }
        if (c == '/' && j > 0 && r[j - 1] == '/')
            continue;
        r[j++] = c;
    }
    r[j] = '\0';
    return r;
}

static u16 method_for_type(int type)
{
    if (type == 1)
        return 253;
    if (type == 2)
        return 252;
    if (type == 3)
        return 254;
    return 255;
}

static u8 algo_for_type(int type)
{
    if (type == 1)
        return 1;
    if (type == 2)
        return 2;
    return 0;
}

static int compress_block(int type, const u8 *src, u32 slen, dynbuf *out)
{
    u32 cap;
    u32 olen = 0;
    u8 *tmp;
    int ok;
    if (type == 3) {
        cap = slen * 2 + 4096;
        tmp = (u8 *)malloc(cap);
        if (!tmp)
            return 0;
        ok = hki_zlib_compress(src, slen, tmp, cap, &olen);
        if (ok && db_append(out, tmp, olen)) {
            free(tmp);
            return 1;
        }
        free(tmp);
        return 0;
    }
    if (type == 2) {
        cap = slen + slen / 8 + 1024;
        tmp = (u8 *)malloc(cap);
        if (tmp) {
            ok = hki_ppmd_compress(src, slen, tmp, cap, &olen);
            if (ok) {
                if (db_append(out, tmp, olen)) {
                    free(tmp);
                    return 1;
                }
            }
            free(tmp);
        }
        return 0;
    }
    if (type == 1) {
        cap = slen + slen / 100 + 1024;
        tmp = (u8 *)malloc(cap);
        if (tmp) {
            ok = hki_bzip2_compress(src, slen, tmp, cap, &olen);
            if (ok) {
                if (db_append(out, tmp, olen)) {
                    free(tmp);
                    return 1;
                }
            }
            free(tmp);
        }
        return 0;
    }
    return 0;
}

static int write_local_header(FILE *f, const u8 *name, u32 name_len,
                              u16 method, u16 flags,
                              u16 dtime, u16 ddate, u32 crc, u32 comp_size,
                              u32 uncomp_size)
{
    u8 h[30];
    u16 nl = (u16)name_len;
    memset(h, 0, sizeof(h));
    w32(h + 0, HKI_LOCAL_SIG);
    w16(h + 4, HKI_VERSION);
    w16(h + 6, flags);
    w16(h + 8, method);
    w16(h + 10, dtime);
    w16(h + 12, ddate);
    w32(h + 14, crc);
    w32(h + 18, comp_size);
    w32(h + 22, uncomp_size);
    w16(h + 26, nl);
    w16(h + 28, 0);
    if (fwrite(h, 1, 30, f) != 30)
        return 0;
    if (nl && fwrite(name, 1, nl, f) != nl)
        return 0;
    return 1;
}

static int write_central_header(FILE *f, const hki_entry *e)
{
    u8 c[46];
    u16 nl = (u16)e->name_len;
    memset(c, 0, sizeof(c));
    w32(c + 0, HKI_CENTRAL_SIG);
    w16(c + 4, 20);
    w16(c + 6, HKI_VERSION);
    w16(c + 8, e->flags);
    w16(c + 10, e->method);
    w16(c + 12, e->dtime);
    w16(c + 14, e->ddate);
    w32(c + 16, e->crc);
    w32(c + 20, e->comp_size);
    w32(c + 24, e->uncomp_size);
    w16(c + 28, nl);
    w16(c + 30, 0);
    w16(c + 32, 0);
    w16(c + 34, 0);
    w16(c + 36, 0);
    w32(c + 38, 32);
    w32(c + 42, e->local_off);
    if (fwrite(c, 1, 46, f) != 46)
        return 0;
    if (fwrite(e->name, 1, nl, f) != nl)
        return 0;
    return 1;
}

static void fill_random_bytes(u8 *buf, u32 len)
{
    u32 i;
    for (i = 0; i < len; i++) {
        u32 r = ((u32)rand() << 15) ^ (u32)rand();
        buf[i] = (u8)(r >> 7);
    }
}

static int add_file(FILE *f, const char *diskpath, const char *arcname, int type,
                    const char *password, int crypto_algo,
                    hki_entry **entries, u32 *count, u32 *cap)
{
    u8 *data;
    u32 len = 0;
    u32 crc;
    u32 local_off;
    u32 blob_size;
    u32 block_count;
    u16 dtime, ddate, method;
    u16 flags;
    u8 hdr50[50];
    u8 *namebytes;
    u32 name_len;
    int compressed;
    int encrypted = (password != (const char *)0 && password[0] != '\0');
    hki_entry *ne;

    data = read_whole_file(diskpath, &len);
    if (!data) {
        fprintf(stderr, "cannot read file: %s\n", diskpath);
        return 0;
    }
    crc = hki_crc32(data, len);
    dos_time_now(&dtime, &ddate);
    method = method_for_type(type);
    compressed = (type == 3 || type == 2 || type == 1);
    if (type == 0)
        compressed = 0;
    flags = (u16)(encrypted ? 1 : 0);
    name_len = (u32)strlen(arcname);
    namebytes = (u8 *)malloc(name_len ? name_len : 1);
    if (!namebytes) {
        free(data);
        return 0;
    }
    memcpy(namebytes, arcname, name_len);
    if (encrypted &&
        !hki_crypt_buffer(1, HKI_NAME_PASSWORD, 0, namebytes, name_len)) {
        free(namebytes);
        free(data);
        return 0;
    }

    if (fseek(f, 0, SEEK_END) != 0) {
        free(namebytes);
        free(data);
        return 0;
    }
    local_off = (u32)ftell(f);
    if (!write_local_header(f, namebytes, name_len, method, flags, dtime, ddate, crc, 0, len)) {
        free(namebytes);
        free(data);
        return 0;
    }
    memset(hdr50, 0, sizeof(hdr50));
    w32(hdr50 + 0, HKI_CHUNK_SIZE);
    w32(hdr50 + 8, len);
    w32(hdr50 + 12, crc);
    hdr50[20] = algo_for_type(type);
    hdr50[21] = (u8)(compressed ? 1 : 0);
    if (encrypted) {
        u8 verifier[16];
        u32 vcrc;
        w16(hdr50 + 22, (u16)crypto_algo);
        fill_random_bytes(verifier, 16);
        vcrc = hki_crc32(verifier, 16);
        w32(hdr50 + 24, vcrc);
        if (!hki_crypt_buffer(crypto_algo, password, 0, verifier, 16)) {
            free(namebytes);
            free(data);
            return 0;
        }
        memcpy(hdr50 + 28, verifier, 16);
    } else {
        w16(hdr50 + 22, 0xffff);
    }
    if (fwrite(hdr50, 1, 50, f) != 50) {
        free(namebytes);
        free(data);
        return 0;
    }
    blob_size = 50;
    block_count = 0;
    {
        u32 off = 0;
        while (off < len) {
            u32 chunk = len - off;
            dynbuf cb;
            u8 lb[4];
            if (chunk > HKI_CHUNK_SIZE)
                chunk = HKI_CHUNK_SIZE;
            memset(&cb, 0, sizeof(cb));
            if (compressed) {
                int ok = compress_block(type, data + off, chunk, &cb);
                if (!ok) {
                    free(namebytes);
                    free(data);
                    db_free(&cb);
                    return 0;
                }
                if (encrypted && !hki_crypt_buffer(crypto_algo, password, 0, cb.data, cb.len)) {
                    db_free(&cb);
                    free(namebytes);
                    free(data);
                    return 0;
                }
                w32(lb, cb.len);
                if (fwrite(lb, 1, 4, f) != 4 || fwrite(cb.data, 1, cb.len, f) != cb.len) {
                    db_free(&cb);
                    free(namebytes);
                    free(data);
                    return 0;
                }
                blob_size += 4 + cb.len;
                db_free(&cb);
            } else {
                u8 *tmp = (u8 *)malloc(chunk ? chunk : 1);
                if (!tmp) {
                    free(namebytes);
                    free(data);
                    return 0;
                }
                memcpy(tmp, data + off, chunk);
                if (encrypted && !hki_crypt_buffer(crypto_algo, password, 0, tmp, chunk)) {
                    free(tmp);
                    free(namebytes);
                    free(data);
                    return 0;
                }
                w32(lb, chunk);
                if (fwrite(lb, 1, 4, f) != 4 || fwrite(tmp, 1, chunk, f) != chunk) {
                    free(tmp);
                    free(namebytes);
                    free(data);
                    return 0;
                }
                free(tmp);
                blob_size += 4 + chunk;
            }
            off += chunk;
            block_count++;
        }
    }
    /* rewrite 50-byte header with final blob info */
    w32(hdr50 + 4, blob_size);
    w32(hdr50 + 16, block_count);
    {
        long after = ftell(f);
        long hdrpos = (long)local_off + 30 + (long)name_len;
        if (fseek(f, hdrpos, SEEK_SET) != 0 ||
            fwrite(hdr50, 1, 50, f) != 50) {
            free(namebytes);
            free(data);
            return 0;
        }
        if (fseek(f, after, SEEK_SET) != 0) {
            free(namebytes);
            free(data);
            return 0;
        }
    }
    /* rewrite local header with final comp size */
    {
        long after = ftell(f);
        if (fseek(f, (long)local_off, SEEK_SET) != 0 ||
            !write_local_header(f, namebytes, name_len, method, flags, dtime,
                                ddate, crc, blob_size, len)) {
            free(namebytes);
            free(data);
            return 0;
        }
        if (fseek(f, after, SEEK_SET) != 0) {
            free(namebytes);
            free(data);
            return 0;
        }
    }
    free(data);

    if (*count >= *cap) {
        u32 nc = *cap ? *cap * 2 : 16;
        hki_entry *ne2 = (hki_entry *)realloc(*entries, nc * sizeof(hki_entry));
        if (!ne2) {
            free(namebytes);
            return 0;
        }
        *entries = ne2;
        *cap = nc;
    }
    ne = &(*entries)[*count];
    ne->name = (char *)malloc(name_len + 1);
    if (!ne->name) {
        free(namebytes);
        return 0;
    }
    memcpy(ne->name, namebytes, name_len);
    ne->name[name_len] = '\0';
    ne->name_len = name_len;
    free(namebytes);
    ne->crc = crc;
    ne->comp_size = blob_size;
    ne->uncomp_size = len;
    ne->local_off = local_off;
    ne->method = method;
    ne->flags = flags;
    ne->dtime = dtime;
    ne->ddate = ddate;
    (*count)++;
    return 1;
}

#ifdef _WIN32
static int is_dir_win(const char *p)
{
    DWORD a = GetFileAttributesA(p);
    return a != 0xffffffffU && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}
#endif

static int add_path_rec(FILE *f, const char *diskpath, const char *arcpath, int type,
                        const char *password, int crypto_algo,
                        hki_entry **entries, u32 *count, u32 *cap)
{
#ifdef _WIN32
    if (is_dir_win(diskpath)) {
        char pat[1024];
        WIN32_FIND_DATAA fd;
        HANDLE hfind;
        size_t n = strlen(diskpath);
        if (n + 3 >= sizeof(pat)) {
            fprintf(stderr, "path too long: %s\n", diskpath);
            return 0;
        }
        strcpy(pat, diskpath);
        if (n > 0 && pat[n - 1] != '\\' && pat[n - 1] != '/')
            strcat(pat, "\\");
        strcat(pat, "*");
        hfind = FindFirstFileA(pat, &fd);
        if (hfind == INVALID_HANDLE_VALUE)
            return 1;
        do {
            char dp[1024];
            char *ap;
            size_t dn, an;
            if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0)
                continue;
            dn = strlen(diskpath);
            an = strlen(arcpath);
            if (dn + 1 + strlen(fd.cFileName) >= sizeof(dp))
                continue;
            strcpy(dp, diskpath);
            if (dn > 0 && dp[dn - 1] != '\\' && dp[dn - 1] != '/')
                strcat(dp, "\\");
            strcat(dp, fd.cFileName);
            ap = (char *)malloc(an + 1 + strlen(fd.cFileName) + 1);
            if (!ap) {
                FindClose(hfind);
                return 0;
            }
            strcpy(ap, arcpath);
            if (an > 0 && ap[an - 1] != '/')
                strcat(ap, "/");
            strcat(ap, fd.cFileName);
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                if (!add_path_rec(f, dp, ap, type, password, crypto_algo,
                                  entries, count, cap)) {
                    free(ap);
                    FindClose(hfind);
                    return 0;
                }
            } else {
                if (!add_file(f, dp, ap, type, password, crypto_algo,
                              entries, count, cap)) {
                    free(ap);
                    FindClose(hfind);
                    return 0;
                }
            }
            free(ap);
        } while (FindNextFileA(hfind, &fd));
        FindClose(hfind);
        return 1;
    }
#else
    /* POSIX recursive directory support */
    {
        struct stat st;
        if (stat(diskpath, &st) == 0 && S_ISDIR(st.st_mode)) {
            DIR *d = opendir(diskpath);
            struct dirent *de;
            if (!d)
                return 1;
            while ((de = readdir(d)) != (struct dirent *)0) {
                char dp[1024];
                char *ap;
                size_t dn, an;
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                    continue;
                dn = strlen(diskpath);
                an = strlen(arcpath);
                if (dn + 1 + strlen(de->d_name) >= sizeof(dp))
                    continue;
                strcpy(dp, diskpath);
                strcat(dp, "/");
                strcat(dp, de->d_name);
                ap = (char *)malloc(an + 1 + strlen(de->d_name) + 1);
                if (!ap) { closedir(d); return 0; }
                strcpy(ap, arcpath);
                if (an > 0 && ap[an - 1] != '/')
                    strcat(ap, "/");
                strcat(ap, de->d_name);
                if (!add_path_rec(f, dp, ap, type, password, crypto_algo,
                                  entries, count, cap)) {
                    free(ap);
                    closedir(d);
                    return 0;
                }
                free(ap);
            }
            closedir(d);
            return 1;
        }
    }
#endif
    return add_file(f, diskpath, arcpath, type, password, crypto_algo,
                    entries, count, cap);
}

static int parse_crypto_algo(const char *s)
{
    if (!s || !*s)
        return -1;
    if (s[0] >= '0' && s[0] <= '7' && s[1] == '\0')
        return s[0] - '0';
    if (strcmp(s, "aes128") == 0 || strcmp(s, "rijndael128") == 0 ||
        strcmp(s, "rijndael_128") == 0 || strcmp(s, "aes-128") == 0)
        return 0;
    if (strcmp(s, "aes256") == 0 || strcmp(s, "rijndael256") == 0 ||
        strcmp(s, "rijndael_256") == 0 || strcmp(s, "aes-256") == 0)
        return 1;
    if (strcmp(s, "des") == 0 || strcmp(s, "des-single") == 0 ||
        strcmp(s, "des_single") == 0)
        return 2;
    if (strcmp(s, "3des") == 0 || strcmp(s, "des3") == 0 ||
        strcmp(s, "des-triple") == 0 || strcmp(s, "des_triple") == 0)
        return 3;
    if (strcmp(s, "blowfish") == 0 || strcmp(s, "bf") == 0)
        return 4;
    if (strcmp(s, "twofish128") == 0 || strcmp(s, "twofish_128") == 0 ||
        strcmp(s, "twofish-128") == 0)
        return 5;
    if (strcmp(s, "twofish256") == 0 || strcmp(s, "twofish_256") == 0 ||
        strcmp(s, "twofish-256") == 0)
        return 6;
    if (strcmp(s, "square") == 0)
        return 7;
    return -1;
}

static int cmd_create(int argc, char **argv)
{
    const char *archive = (const char *)0;
    const char *password = (const char *)0;
    const char *fileargs[256];
    int nfiles = 0;
    int crypto_algo = 4;
    int type = 1;
    int i;
    FILE *f;
    hki_entry *entries = (hki_entry *)0;
    u32 count = 0, cap = 0;
    u32 cd_off, cd_size;
    u8 eocd[22];
    int ok = 1;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-1") == 0 || strcmp(a, "--hki1") == 0 || strcmp(a, "-t1") == 0)
            type = 1;
        else if (strcmp(a, "-2") == 0 || strcmp(a, "--hki2") == 0 || strcmp(a, "-t2") == 0)
            type = 2;
        else if (strcmp(a, "-3") == 0 || strcmp(a, "--hki3") == 0 || strcmp(a, "-t3") == 0)
            type = 3;
        else if (strcmp(a, "-0") == 0 || strcmp(a, "--store") == 0)
            type = 0;
        else if (strcmp(a, "-t") == 0 || strcmp(a, "--type") == 0) {
            if (i + 1 < argc) {
                const char *v = argv[++i];
                if (strcmp(v, "1") == 0) type = 1;
                else if (strcmp(v, "2") == 0) type = 2;
                else if (strcmp(v, "3") == 0) type = 3;
                else if (strcmp(v, "0") == 0) type = 0;
                else { fprintf(stderr, "invalid type: %s\n", v); return 1; }
            }
        } else if (strcmp(a, "-o") == 0 || strcmp(a, "--output") == 0) {
            if (i + 1 < argc)
                archive = argv[++i];
        } else if (strcmp(a, "-p") == 0 || strcmp(a, "--password") == 0) {
            if (i + 1 < argc)
                password = argv[++i];
            else {
                fprintf(stderr, "missing password\n");
                return 1;
            }
        } else if (strcmp(a, "-E") == 0 || strcmp(a, "--encrypt-algo") == 0 ||
                   strcmp(a, "--crypto") == 0) {
            if (i + 1 < argc) {
                int v = parse_crypto_algo(argv[++i]);
                if (v < 0) {
                    fprintf(stderr, "invalid encryption algorithm: %s\n", argv[i]);
                    return 1;
                }
                crypto_algo = v;
            } else {
                fprintf(stderr, "missing encryption algorithm\n");
                return 1;
            }
        } else if (a[0] == '-' && a[1] != '\0') {
            if (strncmp(a, "-t", 2) == 0 && a[2] >= '0' && a[2] <= '3' && a[3] == '\0')
                type = a[2] - '0';
            else if (strncmp(a, "--hki", 5) == 0 && a[5] >= '0' && a[5] <= '3' && a[6] == '\0')
                type = a[5] - '0';
            else {
                fprintf(stderr, "unknown option: %s\n", a);
                return 1;
            }
        } else if (!archive) {
            archive = a;
        } else if (nfiles < (int)(sizeof(fileargs) / sizeof(fileargs[0]))) {
            fileargs[nfiles++] = a;
        }
    }
    if (!archive || nfiles == 0) {
        fprintf(stderr, "usage: hki c [-1|-2|-3] [-p password] [-E algo] archive.hki files...\n");
        return 1;
    }
    if (password && password[0])
        srand((unsigned)time((time_t *)0) ^ (unsigned)clock());
    f = fopen(archive, "wb+");
    if (!f) {
        fprintf(stderr, "cannot create archive: %s\n", archive);
        return 1;
    }
    for (i = 0; i < nfiles; i++) {
        const char *arg = fileargs[i];
        char *arc;
        arc = norm_name(arg);
        if (!arc) {
            ok = 0;
            break;
        }
        if (!arc[0]) {
            free(arc);
            continue;
        }
        if (!add_path_rec(f, arg, arc, type, password, crypto_algo,
                          &entries, &count, &cap)) {
            free(arc);
            ok = 0;
            break;
        }
        free(arc);
    }
    if (!ok) {
        fclose(f);
        remove(archive);
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 1;
    }
    cd_off = (u32)ftell(f);
    for (i = 0; i < (int)count; i++) {
        if (!write_central_header(f, &entries[i])) {
            fclose(f);
            return 1;
        }
        free(entries[i].name);
    }
    free(entries);
    cd_size = (u32)ftell(f) - cd_off;
    memset(eocd, 0, sizeof(eocd));
    w32(eocd + 0, HKI_EOCD_SIG);
    w16(eocd + 4, 0);
    w16(eocd + 6, 0);
    w16(eocd + 8, (u16)(count > 0xfffeU ? 0xffffU : count));
    w16(eocd + 10, (u16)(count > 0xfffeU ? 0xffffU : count));
    w32(eocd + 12, cd_size);
    w32(eocd + 16, cd_off);
    w16(eocd + 20, 0);
    if (fwrite(eocd, 1, 22, f) != 22) {
        fclose(f);
        return 1;
    }
    fclose(f);
    return 0;
}

typedef struct {
    u8 *data;
    u32 len;
    hki_entry *entries;
    u32 count;
    u32 cd_off;
    u32 cd_size;
} hki_archive;

static void free_archive(hki_archive *ar)
{
    u32 i;
    if (ar->entries) {
        for (i = 0; i < ar->count; i++)
            free(ar->entries[i].name);
        free(ar->entries);
    }
    if (ar->data)
        free(ar->data);
    memset(ar, 0, sizeof(*ar));
}

static int parse_archive(const char *fn, hki_archive *ar)
{
    u32 i, pos;
    u32 eocd = 0;
    u32 total, cd_size, cd_off;
    memset(ar, 0, sizeof(*ar));
    ar->data = read_whole_file(fn, &ar->len);
    if (!ar->data) {
        fprintf(stderr, "cannot open archive: %s\n", fn);
        return 0;
    }
    if (ar->len < 22) {
        fprintf(stderr, "not a valid archive (too short)\n");
        return 0;
    }
    for (i = ar->len - 22;; i--) {
        u32 sig = rd32(ar->data + i);
        if ((sig == HKI_EOCD_SIG || sig == ZIP_EOCD_SIG) &&
            i + 22 + (u32)rd16(ar->data + i + 20) <= ar->len) {
            eocd = i;
            break;
        }
        if (i == 0)
            break;
    }
    if (!eocd && rd32(ar->data) != HKI_EOCD_SIG && rd32(ar->data) != ZIP_EOCD_SIG) {
        fprintf(stderr, "not a valid HKI archive\n");
        return 0;
    }
    if (rd32(ar->data + eocd) != HKI_EOCD_SIG && rd32(ar->data + eocd) != ZIP_EOCD_SIG) {
        fprintf(stderr, "not a valid HKI archive\n");
        return 0;
    }
    total = rd16(ar->data + eocd + 10);
    cd_size = rd32(ar->data + eocd + 12);
    cd_off = rd32(ar->data + eocd + 16);
    if (cd_off + cd_size > ar->len) {
        fprintf(stderr, "corrupt archive directory\n");
        return 0;
    }
    if (total == 0xffffU) {
        /* zip64 not supported */
        fprintf(stderr, "too many entries\n");
        return 0;
    }
    ar->entries = (hki_entry *)calloc(total ? total : 1, sizeof(hki_entry));
    if (!ar->entries)
        return 0;
    ar->count = total;
    ar->cd_off = cd_off;
    ar->cd_size = cd_size;
    pos = cd_off;
    for (i = 0; i < total; i++) {
        hki_entry *e = &ar->entries[i];
        u16 nl, xl, cl;
        u32 sig;
        if (pos + 46 > ar->len) {
            fprintf(stderr, "corrupt central directory\n");
            return 0;
        }
        sig = rd32(ar->data + pos);
        if (sig != HKI_CENTRAL_SIG && sig != ZIP_CENTRAL_SIG) {
            fprintf(stderr, "bad central directory signature\n");
            return 0;
        }
        e->flags = rd16(ar->data + pos + 8);
        e->method = rd16(ar->data + pos + 10);
        e->dtime = rd16(ar->data + pos + 12);
        e->ddate = rd16(ar->data + pos + 14);
        e->crc = rd32(ar->data + pos + 16);
        e->comp_size = rd32(ar->data + pos + 20);
        e->uncomp_size = rd32(ar->data + pos + 24);
        nl = rd16(ar->data + pos + 28);
        xl = rd16(ar->data + pos + 30);
        cl = rd16(ar->data + pos + 32);
        e->local_off = rd32(ar->data + pos + 42);
        if (pos + 46 + (u32)nl + xl + cl > ar->len)
            return 0;
        e->name_len = nl;
        e->name = (char *)malloc((size_t)nl + 1);
        if (!e->name)
            return 0;
        memcpy(e->name, ar->data + pos + 46, nl);
        e->name[nl] = '\0';
        if (e->flags & 1U) {
            if (!hki_crypt_buffer(1, HKI_NAME_PASSWORD, 1,
                                  (u8 *)e->name, e->name_len))
                return 0;
        }
        pos += 46 + nl + xl + cl;
    }
    return 1;
}

static int safe_name(const char *s)
{
    const char *p = s;
    if (!s || !*s)
        return 0;
    if (s[0] == '/' || s[0] == '\\')
        return 0;
    if (s[0] && s[1] == ':')
        return 0;
    while (*p) {
        const char *q = p;
        while (*q && *q != '/' && *q != '\\')
            q++;
        if ((q - p) == 2 && p[0] == '.' && p[1] == '.')
            return 0;
        p = q;
        while (*p == '/' || *p == '\\')
            p++;
    }
    return 1;
}

static int join_path(char *dst, size_t dstsz, const char *a, const char *b)
{
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la + 1 + lb + 1 > dstsz)
        return 0;
    memcpy(dst, a, la);
    dst[la] = '/';
    memcpy(dst + la + 1, b, lb + 1);
    return 1;
}

static int make_parent_dirs(const char *path)
{
    char tmp[1024];
    size_t n = strlen(path);
    size_t i;
    if (n >= sizeof(tmp))
        return 0;
    strcpy(tmp, path);
    for (i = 1; i < n; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char save = tmp[i];
            tmp[i] = '\0';
            if (tmp[i - 1] != ':') {
#ifdef _WIN32
                CreateDirectoryA(tmp, (LPSECURITY_ATTRIBUTES)0);
#else
                mkdir(tmp, 0777);
#endif
            }
            tmp[i] = save;
        }
    }
    return 1;
}

static int ensure_dir(const char *path)
{
#ifdef _WIN32
    return CreateDirectoryA(path, (LPSECURITY_ATTRIBUTES)0) ||
           GetFileAttributesA(path) != 0xffffffffU;
#else
    return mkdir(path, 0777) == 0;
#endif
}

static int extract_entry_data(const hki_archive *ar, const hki_entry *e,
                              const char *password, u8 **outdata)
{
    const u8 *buf = ar->data;
    u32 len = ar->len;
    u32 lo = e->local_off;
    u32 sig;
    u16 nl, xl;
    u32 data_off;
    u8 *out = (u8 *)0;
    u32 produced = 0;

    *outdata = (u8 *)0;
    if (lo + 30 > len)
        return 0;
    sig = rd32(buf + lo);
    if (sig != HKI_LOCAL_SIG && sig != HKI_LOCAL_NEW && sig != ZIP_LOCAL_SIG)
        return 0;
    nl = rd16(buf + lo + 26);
    xl = rd16(buf + lo + 28);
    data_off = lo + 30 + nl + xl;
    if (data_off > len)
        return 0;
    if (e->method == 0) {
        if (data_off + e->uncomp_size > len)
            return 0;
        out = (u8 *)malloc(e->uncomp_size ? e->uncomp_size : 1);
        if (!out)
            return 0;
        if (e->uncomp_size)
            memcpy(out, buf + data_off, e->uncomp_size);
        if (hki_crc32(out, e->uncomp_size) != e->crc) {
            free(out);
            return 0;
        }
        *outdata = out;
        return 1;
    }
    /* HKI chunked data format */
    {
        u8 hdr[50];
        u32 chunk_size, blocks, p;
        u8 algo, compflag;
        u16 enc;
        u32 c;
        if (data_off + 50 > len)
            return 0;
        memcpy(hdr, buf + data_off, 50);
        chunk_size = rd32(hdr + 0);
        (void)chunk_size;
        blocks = rd32(hdr + 16);
        algo = hdr[20];
        compflag = hdr[21];
        enc = rd16(hdr + 22);
        if (enc != 0xffffU) {
            int enc_algo = (int)enc;
            if (enc_algo < 0 || enc_algo > 7) {
                fprintf(stderr, "unsupported encryption algorithm %u\n",
                        (unsigned)enc);
                return 0;
            }
            if (!password || !password[0]) {
                fprintf(stderr, "encrypted HKI entry requires a password: %s\n",
                        e->name);
                return 0;
            }
            {
                u8 ver[16];
                memcpy(ver, hdr + 28, 16);
                if (!hki_crypt_buffer(enc_algo, password, 1, ver, 16)) {
                    fprintf(stderr, "cannot decrypt verifier for %s\n", e->name);
                    return 0;
                }
                if (hki_crc32(ver, 16) != rd32(hdr + 24)) {
                    fprintf(stderr, "wrong password for %s\n", e->name);
                    return 0;
                }
            }
        }
        if (e->uncomp_size > 0x7fffffffU) {
            fprintf(stderr, "entry too large\n");
            return 0;
        }
        out = (u8 *)malloc(e->uncomp_size ? e->uncomp_size : 1);
        if (!out)
            return 0;
        p = data_off + 50;
        produced = 0;
        for (c = 0; c < blocks; c++) {
            u32 clen;
            u8 *encbuf = (u8 *)0;
            const u8 *chunkptr;
            if (p + 4 > len) {
                free(out);
                return 0;
            }
            clen = rd32(buf + p);
            p += 4;
            if (p + clen > len) {
                free(out);
                return 0;
            }
            chunkptr = buf + p;
            if (enc != 0xffffU && clen) {
                encbuf = (u8 *)malloc(clen);
                if (!encbuf) {
                    free(out);
                    return 0;
                }
                memcpy(encbuf, buf + p, clen);
                if (!hki_crypt_buffer((int)enc, password, 1, encbuf, clen)) {
                    free(encbuf);
                    free(out);
                    return 0;
                }
                chunkptr = encbuf;
            }
            if (compflag == 0) {
                if (produced + clen > e->uncomp_size) {
                    free(encbuf);
                    free(out);
                    return 0;
                }
                if (clen)
                    memcpy(out + produced, chunkptr, clen);
                produced += clen;
            } else {
                u32 cap = e->uncomp_size - produced;
                u32 got = 0;
                int ok = 0;
                if (algo == 0)
                    ok = hki_zlib_decompress(chunkptr, clen, out + produced, cap, &got);
                else if (algo == 1)
                    ok = hki_bzip2_decompress(chunkptr, clen, out + produced, cap, &got);
                else if (algo == 2)
                    ok = hki_ppmd_decompress(chunkptr, clen, out + produced, cap, &got);
                if (!ok || produced + got > e->uncomp_size) {
                    free(encbuf);
                    free(out);
                    return 0;
                }
                produced += got;
            }
            if (encbuf)
                free(encbuf);
            p += clen;
        }
        if (produced != e->uncomp_size) {
            free(out);
            return 0;
        }
        if (hki_crc32(out, e->uncomp_size) != e->crc) {
            fprintf(stderr, "CRC mismatch for %s\n", e->name);
            free(out);
            return 0;
        }
        *outdata = out;
        return 1;
    }
}

static int cmd_list(const char *archive)
{
    hki_archive ar;
    u32 i;
    if (!parse_archive(archive, &ar)) {
        free_archive(&ar);
        return 1;
    }
    printf("Filename|Compressed size|Uncompressed size|Path\n");
    for (i = 0; i < ar.count; i++) {
        hki_entry *e = &ar.entries[i];
        char *slash = strrchr(e->name, '/');
        if (slash) {
            char path[1024];
            size_t plen = (size_t)(slash - e->name);
            if (plen >= sizeof(path))
                plen = sizeof(path) - 1;
            memcpy(path, e->name, plen);
            path[plen] = '\0';
            printf("%s|%lu|%lu|%s\n", slash + 1, (unsigned long)e->comp_size,
                   (unsigned long)e->uncomp_size, path);
        } else {
            printf("%s|%lu|%lu|\n", e->name, (unsigned long)e->comp_size,
                   (unsigned long)e->uncomp_size);
        }
    }
    free_archive(&ar);
    return 0;
}

static int cmd_extract(int argc, char **argv, int test_only)
{
    const char *archive = (const char *)0;
    const char *outdir = ".";
    const char *password = (const char *)0;
    int outdir_set = 0;
    int i;
    int ok = 1;
    hki_archive ar;
    u32 ci;
    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-C") == 0 || strcmp(a, "-d") == 0 || strcmp(a, "--dir") == 0) {
            if (i + 1 < argc) {
                outdir = argv[++i];
                outdir_set = 1;
            }
        } else if (strcmp(a, "-p") == 0 || strcmp(a, "--password") == 0) {
            if (i + 1 < argc)
                password = argv[++i];
            else {
                fprintf(stderr, "missing password\n");
                return 1;
            }
        } else if (!archive) {
            archive = a;
        } else if (!outdir_set && a[0] != '-') {
            outdir = a;
            outdir_set = 1;
        }
    }
    if (!archive) {
        fprintf(stderr, "usage: hki x archive.hki [-C dir] [-p password]\n");
        return 1;
    }
    if (!parse_archive(archive, &ar)) {
        free_archive(&ar);
        return 1;
    }
    if (!test_only) {
        make_parent_dirs(outdir);
        ensure_dir(outdir);
    }
    for (ci = 0; ci < ar.count; ci++) {
        hki_entry *e = &ar.entries[ci];
        u8 *data = (u8 *)0;
        char outpath[2048];
        size_t n = strlen(e->name);
        if (n == 0)
            continue;
        if (e->name[n - 1] == '/' || e->name[n - 1] == '\\') {
            if (!test_only) {
                if (!safe_name(e->name)) {
                    fprintf(stderr, "unsafe path skipped: %s\n", e->name);
                    ok = 0;
                    continue;
                }
                if (!join_path(outpath, sizeof(outpath), outdir, e->name)) {
                    fprintf(stderr, "output path too long\n");
                    ok = 0;
                    continue;
                }
                make_parent_dirs(outpath);
                ensure_dir(outpath);
            }
            continue;
        }
        if (!safe_name(e->name)) {
            fprintf(stderr, "unsafe path skipped: %s\n", e->name);
            ok = 0;
            continue;
        }
        if (!extract_entry_data(&ar, e, password, &data)) {
            fprintf(stderr, "failed to extract: %s\n", e->name);
            ok = 0;
            continue;
        }
        if (!test_only) {
            FILE *of;
            if (!join_path(outpath, sizeof(outpath), outdir, e->name)) {
                fprintf(stderr, "output path too long\n");
                free(data);
                ok = 0;
                continue;
            }
            make_parent_dirs(outpath);
            of = fopen(outpath, "wb");
            if (!of) {
                fprintf(stderr, "cannot create: %s\n", outpath);
                free(data);
                ok = 0;
                continue;
            }
            if (e->uncomp_size && fwrite(data, 1, e->uncomp_size, of) != e->uncomp_size) {
                fprintf(stderr, "write error: %s\n", outpath);
                ok = 0;
            }
            fclose(of);
        }
        if (data)
            free(data);
    }
    free_archive(&ar);
    return ok ? 0 : 1;
}

static void usage(void)
{
    printf("HKI archiver\n");
    printf("Usage:\n");
    printf("  hki c [-1|-2|-3] [-p pass] [-E algo] archive.hki file...\n");
    printf("                                         create HKI1/HKI2/HKI3 archive\n");
    printf("  hki x archive.hki [-C dir] [-p pass]   extract archive\n");
    printf("  hki l archive.hki                      list archive\n");
    printf("  hki t archive.hki [-p pass]            test archive\n");
    printf("  algorithms: 0=aes128 1=aes256 2=des 3=3des 4=blowfish 5=twofish128\n");
    printf("              6=twofish256 7=square (default 4=blowfish)\n");
}

int main(int argc, char **argv)
{
    const char *cmd;
    int idx = 1;
    char *opts[64];
    char *newargv[256];
    int nopts = 0;
    int nnew = 0;
    int i;
    if (argc < 2) {
        usage();
        return 1;
    }
    /* Collect leading global options before the command. */
    while (idx < argc && argv[idx][0] == '-' && argv[idx][1] != '\0') {
        if (strcmp(argv[idx], "-h") == 0 || strcmp(argv[idx], "--help") == 0) {
            usage();
            return 0;
        }
        if (strcmp(argv[idx], "-c") == 0 || strcmp(argv[idx], "--create") == 0)
            break;
        if (strcmp(argv[idx], "-x") == 0 || strcmp(argv[idx], "--extract") == 0)
            break;
        if (strcmp(argv[idx], "-l") == 0 || strcmp(argv[idx], "--list") == 0)
            break;
        if (strcmp(argv[idx], "--test") == 0)
            break;
        if (strcmp(argv[idx], "-C") == 0 || strcmp(argv[idx], "-d") == 0 ||
            strcmp(argv[idx], "--dir") == 0 || strcmp(argv[idx], "-o") == 0 ||
            strcmp(argv[idx], "--output") == 0 || strcmp(argv[idx], "-t") == 0 ||
            strcmp(argv[idx], "--type") == 0 || strcmp(argv[idx], "-p") == 0 ||
            strcmp(argv[idx], "--password") == 0 || strcmp(argv[idx], "-E") == 0 ||
            strcmp(argv[idx], "--encrypt-algo") == 0 ||
            strcmp(argv[idx], "--crypto") == 0) {
            if (idx + 1 < argc) {
                if (nopts < 62) {
                    opts[nopts++] = argv[idx];
                    opts[nopts++] = argv[idx + 1];
                }
                idx += 2;
                continue;
            }
        }
        if (nopts < 64)
            opts[nopts++] = argv[idx];
        idx++;
    }
    if (idx >= argc) {
        usage();
        return 1;
    }
    cmd = argv[idx];
    if (strcmp(cmd, "-c") == 0)
        cmd = "c";
    else if (strcmp(cmd, "--create") == 0)
        cmd = "c";
    else if (strcmp(cmd, "-x") == 0)
        cmd = "x";
    else if (strcmp(cmd, "--extract") == 0)
        cmd = "x";
    else if (strcmp(cmd, "-l") == 0)
        cmd = "l";
    else if (strcmp(cmd, "--list") == 0)
        cmd = "l";
    else if (strcmp(cmd, "--test") == 0)
        cmd = "t";
    for (i = 0; i < nopts; i++)
        newargv[nnew++] = opts[i];
    for (i = idx + 1; i < argc && nnew < 255; i++)
        newargv[nnew++] = argv[i];
    if (strcmp(cmd, "c") == 0 || strcmp(cmd, "create") == 0 || strcmp(cmd, "a") == 0 || strcmp(cmd, "add") == 0)
        return cmd_create(nnew, newargv);
    if (strcmp(cmd, "x") == 0 || strcmp(cmd, "extract") == 0 || strcmp(cmd, "e") == 0)
        return cmd_extract(nnew, newargv, 0);
    if (strcmp(cmd, "l") == 0 || strcmp(cmd, "list") == 0) {
        const char *arc = (const char *)0;
        for (i = 0; i < nnew; i++) {
            if (newargv[i][0] != '-') {
                arc = newargv[i];
                break;
            }
        }
        if (!arc) { usage(); return 1; }
        return cmd_list(arc);
    }
    if (strcmp(cmd, "t") == 0 || strcmp(cmd, "test") == 0)
        return cmd_extract(nnew, newargv, 1);
    fprintf(stderr, "unknown command: %s\n", cmd);
    usage();
    return 1;
}
