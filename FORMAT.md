# HKI Archive Format

This document describes the WinHKI `.hki` container format as reconstructed from
`orig/WinHKI.exe` and `orig/unhki.exe` (WinHKI V1.84 / UnHKI V1.2a, FlexCompress
archive engine).

All multi-byte integers are little-endian unless noted otherwise.

## 1. Overall layout

An HKI archive is a ZIP-like container using modified signatures:

```
+---------------------------+
| Local file header 1       |
| filename                  |
| HKI chunked data 1        |
+---------------------------+
| Local file header 2       |
| filename                  |
| HKI chunked data 2        |
+---------------------------+
| ...                       |
+---------------------------+
| Central directory entries |
+---------------------------+
| End of central directory  |
+---------------------------+
```

There is no archive-level header or prefix in archives written by this tool.

### Signatures

| Structure              | Signature (hex)      | ASCII rendering       |
|------------------------|----------------------|-----------------------|
| Local file header (old)| `61 5C 04 05`        | `a\\\x04\x05`         |
| Local file header (new)| `48 4B 49 01`        | `HKI\x01`             |
| Central directory file | `61 5C 02 03`        | `a\\\x02\x03`         |
| End of central dir     | `41 41 05 06`        | `AA\x05\x06`          |

* `UnHKI V1.2a` recognizes the old local signature `61 5C 04 05` (and also
  ordinary ZIP records where applicable).
* `WinHKI V1.84` writes the new local signature `48 4B 49 01` for HKI entries.
* The central directory and EOCD signatures are the same in both versions.
* Readers should accept both local signatures. This archiver writes the old
  `61 5C 04 05` local signature for maximum interoperability with `unhki.exe`.

For reference, ordinary ZIP signatures used by the same component are:

| Structure              | Signature (hex)      |
|------------------------|----------------------|
| ZIP local file header  | `50 4B 03 04`        |
| ZIP central directory  | `50 4B 01 02`        |
| ZIP end of central dir | `50 4B 05 06`        |

## 2. Local file header

The local file header is 30 bytes, followed by `name_len` filename bytes and
`extra_len` extra bytes:

| Offset | Size | Field |
|--------|------|-------|
| 0  | 4 | Signature (`61 5C 04 05` or `48 4B 49 01`) |
| 4  | 2 | Version needed (`0x4114` for HKI, `0x412D` for some encrypted/zip64 cases) |
| 6  | 2 | General purpose flags |
| 8  | 2 | Compression method (see below) |
| 10 | 2 | DOS modification time |
| 12 | 2 | DOS modification date |
| 14 | 4 | CRC-32 of uncompressed file data |
| 18 | 4 | Compressed size (size of the complete HKI chunked data block, including its 50-byte header) |
| 22 | 4 | Uncompressed size |
| 26 | 2 | Filename length |
| 28 | 2 | Extra field length |

The file data follows immediately after the filename and extra field.

### HKI compression method values

The method field in the local and central headers identifies the HKI
compression type:

| Method value | HKI type | Meaning |
|--------------|----------|---------|
| 252 (`0xFC`) | HKI2 | PPMd variant H |
| 253 (`0xFD`) | HKI1 | bzip2 |
| 254 (`0xFE`) | HKI3 | zlib deflate |
| 255 (`0xFF`) | stored | No compression (still uses HKI chunked data wrapper) |

`0` (stored) and `8` (deflate) belong to the ZIP branch of FlexCompress rather
than the HKI chunked-data branch.

## 3. HKI chunked data block

The data area referenced by the local header starts with a fixed 50-byte HKI
header, followed by `chunk_count` chunks:

```
+----------------------------------+
| HKI data header (50 bytes)       |
+----------------------------------+
| u32 compressed_chunk_length 1     |
| compressed_chunk_data 1           |
+----------------------------------+
| u32 compressed_chunk_length 2     |
| compressed_chunk_data 2           |
+----------------------------------+
| ...                               |
+----------------------------------+
```

### 50-byte HKI data header

| Offset | Size | Field |
|--------|------|-------|
| 0  | 4 | Maximum uncompressed chunk size (`0x100000` in archives written here) |
| 4  | 4 | Total stored data size, including this 50-byte header and all chunk length fields/data |
| 8  | 4 | Uncompressed size |
| 12 | 4 | CRC-32 of the uncompressed data |
| 16 | 4 | Number of chunks |
| 20 | 1 | Compression algorithm: `0` = deflate/zlib, `1` = bzip2, `2` = PPMd |
| 21 | 1 | Chunk compression flag: `0` = chunks are stored raw, `1` = chunks are compressed using algorithm at +20 |
| 22 | 2 | Encryption algorithm ID, or `0xFFFF` when not encrypted |
| 24 | 4 | CRC-32 of the 16-byte plaintext verifier/IV block (when encrypted); 0 otherwise |
| 28 | 16 | 16-byte random verifier/IV block, encrypted with the password key when encrypted; zero otherwise |
| 44 | 6 | Reserved (zero) |

### Chunk records

Each chunk is:

```
u32 stored_length
u8  stored_data[stored_length]
```

* For an empty file, `chunk_count = 0` and the data area is just the 50-byte
  header (compressed size = 50).
* For stored entries (`header+21 == 0`), each chunk body is the raw
  uncompressed bytes of that chunk.
* For compressed entries (`header+21 == 1`), each chunk body is an independent
  stream compressed with the algorithm in `header+20`:
  * `0`: standard zlib stream (2-byte zlib header, deflate data, Adler-32 big-endian trailer).
  * `1`: standard bzip2 stream (`BZh`, block size digit `1`..`9`, blocks, end-of-stream magic + combined CRC).
  * `2`: FlexCompress PPMd var. H stream. It starts with a 4-byte properties
    word `0x6000 | ((memory_mb - 1) << 4) | (order - 1)`, followed by the
    range-coded PPMd payload. `memory_mb` is 1..256, `order` is 1..16.
* The uncompressed size of each non-final chunk is at most the header chunk
  size; concatenating all decompressed chunks yields the file.
* The final combined uncompressed data must match the CRC-32 in the HKI header
  and in the central directory.

The 50-byte header is written at the start of the data area, and its stored
size fields are patched after all chunk data have been written.

## 4. Central directory

Each entry is a standard 46-byte PKZIP-style central directory record (with an
HKI signature) followed by the filename:

| Offset | Size | Field |
|--------|------|-------|
| 0  | 4 | Signature `61 5C 02 03` |
| 4  | 2 | Version made by (20 = `0x14` in archives written here) |
| 6  | 2 | Version needed (`0x4114` for HKI) |
| 8  | 2 | General purpose flags (bit 0 = encrypted password set in some writers) |
| 10 | 2 | Compression method (252/253/254/255) |
| 12 | 2 | DOS modification time |
| 14 | 2 | DOS modification date |
| 16 | 4 | CRC-32 of uncompressed data |
| 20 | 4 | Compressed size (same value as local header and HKI header +4) |
| 24 | 4 | Uncompressed size |
| 28 | 2 | Filename length |
| 30 | 2 | Extra field length |
| 32 | 2 | File comment length |
| 34 | 2 | Disk number start |
| 36 | 2 | Internal file attributes |
| 38 | 4 | External file attributes |
| 42 | 4 | Relative offset of local file header |
| 46 | ... | Filename bytes (not NUL-terminated) |

Optional extra fields and file comments follow the filename.

## 5. End of central directory

The EOCD record is the standard 22-byte ZIP end record with the HKI signature:

| Offset | Size | Field |
|--------|------|-------|
| 0  | 4 | Signature `41 41 05 06` |
| 4  | 2 | Number of this disk |
| 6  | 2 | Disk where central directory starts |
| 8  | 2 | Entries in central directory on this disk |
| 10 | 2 | Total entries in central directory |
| 12 | 4 | Size of central directory in bytes |
| 16 | 4 | Offset of start of central directory |
| 20 | 2 | Comment length |
| 22 | ... | Optional archive comment |

Extraction locates the EOCD by scanning backwards for the signature and then
walks the central directory using its offset and entry count.

## 6. Encryption

HKI encryption is per-entry and chunk-level. The implementation matches the
FlexCompress cipher framework used by WinHKI 1.84 and UnHKI 1.2a.

### 6.1 Encrypted fields and filenames

* An encrypted entry has `header+22` set to an algorithm ID (table below);
  unencrypted entries use `0xFFFF`.
* When a password is set, WinHKI writes flags bit 0 in the local header and
  central directory, and encrypts the **filename bytes** (both local-header
  filename and central-directory filename) with algorithm ID 1 (Rijndael-256)
  using the fixed password string `101007681`. The filename length is
  unchanged. The fixed password is the decimal formatting of the HKI EOCD
  signature value `0x06054141` (101007681).
* `header+24` is the standard CRC-32 (zlib polynomial, reflected, initial/final
  complement as in `common.c`) of the 16-byte plaintext random verifier.
* `header+28..43` is that 16-byte random block encrypted in place with the
  entry's chosen algorithm ID and the user password.
* Chunk bodies are encrypted after compression (or raw in stored mode) using
  the same algorithm ID and user password. The 4-byte chunk length remains
  plaintext. Each chunk is encrypted independently with a freshly initialized
  cipher state (the same initial state as the verifier).
* The HKI header CRC-32 at `header+12` remains the CRC-32 of the uncompressed
  file data.

### 6.2 Algorithm IDs

| ID | FlexCompress name | Cipher | Password hash | Max key size |
|----|-------------------|--------|---------------|--------------|
| 0  | `caRijndael_128`  | Rijndael/AES-128 | RipeMD-128 | 32 |
| 1  | `caRijndael_256`  | Rijndael/AES-256 | RipeMD-256 | 32 |
| 2  | `caDES_Single`    | DES (8-byte block) | RipeMD-128 | 8 |
| 3  | `caDES_Triple`    | 3TDES (24-byte block) | RipeMD-128 | 24 |
| 4  | `caBlowfish`      | Blowfish | RipeMD-256 | 56 (digest is 32) |
| 5  | `caTwofish_128`   | Twofish-128 | RipeMD-128 | 32 |
| 6  | `caTwofish_256`   | Twofish-256 | RipeMD-256 | 32 |
| 7  | `caSquare`        | Square | RipeMD-128 | 16 |

The password is hashed as raw AnsiString bytes (no terminator). The cipher key
is the first `min(hash_digest_length, max_key_size)` bytes of the digest; for
ciphers expecting a fixed larger key (for example 3TDES with a 16-byte hash
digest, or AES-128 with a 32-byte digest) the cipher's own key setup uses the
truncated length / zero pads as appropriate.

### 6.3 Chaining mode and initialization

FlexCompress resets the working buffers on every key setup. The wrapper passes
the `+0x30` buffer as an IV argument during its second key setup, leaving both
the current state and IV buffers at `0xFF` repeated for the cipher block size.
Consequently each verifier/chunk operation starts with `S = FF...FF` (block
size bytes) and mode 0 is used:

* Full block encryption: `C = E(P XOR S)`, then `S = C XOR S`.
* Partial final block (`r < block_size`, encryption): `T = E(S)`,
  `C[0..r-1] = P[0..r-1] XOR T[0..r-1]`, then `S = T XOR S`.
* Full block decryption: `P = D(C) XOR S`, then `S = C XOR S`.
* Partial final block decryption is the same XOR stream operation as partial
  encryption: `T = E(S)`, `P[0..r-1] = C[0..r-1] XOR T[0..r-1]`,
  `S = T XOR S`.

Cipher block sizes are 16 (Rijndael/Twofish/Square), 8 (Blowfish/1DES), and
24 (3TDES).

### 6.4 Cipher interoperability details

The WinHKI/UnHKI cipher code is largely standard, with a few implementation
specifics required for interoperability:

* **Rijndael-256**: the FlexCompress key expansion contains an extra XOR pass
  around the AES-256 mid-expansion `SubWord` step (it computes cumulative
  words `B[1..7]` from old words, XORs `SubWord(B[3])` into `B[4]`, then
  cumulatively XORs `B[5..7]` again). Rijndael-128 expansion is standard AES.
* **3TDES**: the cipher processes three 8-byte DES blocks in parallel on each
  stage. Encryption applies `E(K0)`, swaps bytes 4..7 with bytes 8..11,
  applies `D(K1)`, repeats the same swap, then applies `E(K2)`. Decryption
  reverses this with `D(K2)`, same swap, `E(K1)`, same swap, `D(K0)`. The
  swap routine intends to swap dwords 1/2 and 3/4, but the second dword swap
  is a no-op due to a code bug, so each swap call only exchanges bytes
  4..7 with bytes 8..11. Keys are bytes 0..7 = K0, 8..15 = K1, 16..23 = K2
  (zero-padded for a 16-byte digest).
* **Twofish**: key expansion uses
  `K[2i+1] = ROL32(A + (B >> 1), 9)` instead of the standard
  `ROL32(A + 2*B, 9)` (where `B = ROL32(h((2i+1)*rho, Mo), 8)`); this matches
  WinHKI/UnHKI output. The remaining Twofish h/g/S-box/key schedule constants
  are standard.
* **Blowfish, DES, Square** use their standard algorithms and tables.

A reader verifies `CRC32(decrypt(header+28..43)) == header+24` before
decrypting and decompressing any chunks.
