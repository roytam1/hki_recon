# HKI Archiver (C89)

A self-contained command line archiver for the WinHKI HKI archive format,
supporting creation and extraction of all three native HKI compression types:

| Type | Central method | Data algorithm | Compression |
|------|----------------|----------------|-------------|
| HKI1 | 253 | 1 | bzip2 |
| HKI2 | 252 | 2 | PPMd (var. H) |
| HKI3 | 254 | 0 | zlib deflate |

Password-based encryption/decryption of all eight WinHKI cipher types is
included (Rijndael/AES-128/256, DES, Triple-DES, Blowfish, Twofish-128/256 and
Square) with RipeMD-128/RipeMD-256 key derivation.

No external libraries are required. The implementation is strict C89 and
builds with MinGW GCC (`mingw32-make`) and with MSVC 6 (`cl /TC`).

## Building

With MinGW:

```sh
set PATH=C:\msys64\mingw64\bin;%PATH%
mingw32-make
```

This produces `hki.exe` (and `hki` on non-Windows hosts).

With MSVC 6:

```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT"
cl /nologo /TC /O2 hki.c common.c deflate.c bzip2.c ppmd.c crypto.c ripemd.c ^
   aes.c des.c blowfish.c twofish.c square.c /Fehki.exe
```

## Usage

```text
hki c [-1|-2|-3] [-p password] [-E algo] archive.hki file...
hki x archive.hki [dir] [-C dir] [-p password]
hki l archive.hki
hki t archive.hki [-p password]
```

Options may be placed before or after the command:

* `-1`, `--hki1`, `-t 1`, `-t1` - create HKI1 (bzip2), default
* `-2`, `--hki2`, `-t 2`, `-t2` - create HKI2 (PPMd)
* `-3`, `--hki3`, `-t 3`, `-t3` - create HKI3 (deflate)
* `-0`, `--store` - store entries without compression (method 255)
* `-o file`, `--output file` - specify output archive name
* `-C dir`, `-d dir`, `--dir dir` - specify extraction directory
* `-p password`, `--password password` - encrypt on create / decrypt on extract
* `-E algo`, `--encrypt-algo algo`, `--crypto algo` - choose cipher for `c`:
  `0`/`aes128`, `1`/`aes256`, `2`/`des`, `3`/`3des`, `4`/`blowfish`
  (default), `5`/`twofish128`, `6`/`twofish256`, `7`/`square`

Directories passed to `c` are added recursively. Files are stored with their
relative paths using `/` separators; absolute input paths are stored under
their base name. Extraction rejects absolute paths and `..` components.

Examples:

```sh
hki c -1 test.hki readme.txt src
hki c -2 -o test2.hki photo.jpg notes.txt
hki -3 c test3.hki data.bin
hki l test.hki
hki x test.hki outdir
hki t test.hki
hki x test.hki -C outdir
hki c -3 -p secret -E aes256 protected.hki secret.txt
hki x protected.hki -C outdir -p secret
```

## Archive format summary

The container is WinHKI's ZIP-like format:

* Local header signature: `61 5C 04 05` (`"a\\\x04\x05"`, old/standard) or
  `48 4B 49 01` (`"HKI\x01"`, accepted when reading WinHKI 1.84 archives)
* Central directory signature: `61 5C 02 03`
* End of central directory signature: `41 41 05 06` (`"AA\x05\x06"`)
* Version needed in HKI records: `0x4114`
* Central header is the standard 46-byte PKZIP-style record followed by the name.
* Entry data begins with a 50-byte HKI data header:
  * +0: `u32` chunk size (0x100000 in archives written here)
  * +4: `u32` total stored data size including this 50-byte header
  * +8: `u32` uncompressed size
  * +12: `u32` CRC-32 of the uncompressed data
  * +16: `u32` number of chunks
  * +20: `u8` compression algorithm (0=deflate/zlib, 1=bzip2, 2=PPMd)
  * +21: `u8` compressed flag (0=stored raw chunks, 1=compressed chunks)
  * +22: `u16` encryption method (0xFFFF = none)
  * +24: `u32` header verifier (0 for unencrypted entries)
  * +28..43: 16-byte IV/random block (zero for unencrypted entries)
  * +44..49: reserved zero bytes
* Each chunk is stored as `u32 compressed_length` followed by that many bytes.
  Compressed chunks are independent zlib, bzip2 or PPMd streams; PPMd streams
  start with the 4-byte `0x6000 | ((mem_mb-1)<<4) | (order-1)` properties word.
* End of central directory is the standard 22-byte record with the HKI
  signature (and optional comment).

When an archive entry has flags bit 0 / an HKI encryption method ID, the
filename is encrypted with FlexCompress's fixed filename password
(`101007681`) using Rijndael-256; this is handled transparently. Chunk bodies
and the 16-byte header verifier are encrypted with the user password and the
algorithm ID from HKI header offset +22. See `FORMAT.md` for details.
