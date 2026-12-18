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

## 6. Encryption fields (overview)

HKI encryption is per-entry and chunk-level:

* Local/central flags bit 0 and the HKI data header indicate password usage.
* `header+22` holds the encryption algorithm ID; `0xFFFF` means plaintext.
* When encrypted, field `header+24` is the CRC-32 of the 16-byte plaintext
  random block stored encrypted in `header+28..43`. A reader decrypts that
  16-byte block with the password-derived key and verifies its CRC before
  decrypting chunks.
* Chunk bodies are encrypted after compression (or raw if stored mode) using
  the same cipher and key. Chunk length fields remain in plaintext.
* The cipher algorithm IDs map to the FlexCompress `TFXCCryptoAlgorithm`
  cipher implementations (DES/3DES/Blowfish/Rijndael/Twofish families).
* Passwords are converted into keys by the FlexCompress cipher framework; the
  exact key derivation and per-cipher block/chaining details are described in
  the source implementation when encryption support is enabled.

Encrypted archives are not supported by this build at the time of this
document's initial revision.
