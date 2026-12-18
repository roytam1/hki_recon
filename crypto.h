#ifndef HKI_CRYPTO_H
#define HKI_CRYPTO_H

#include "common.h"

/* HKI encryption algorithm IDs (header+22):
   0 Rijndael-128, 1 Rijndael-256, 2 DES Single, 3 DES Triple,
   4 Blowfish, 5 Twofish-128, 6 Twofish-256, 7 Square.
   Transforms data in place. Returns 1 on success. */
int hki_crypt_buffer(int algo, const char *password, int decrypt,
                     u8 *data, u32 len);

#endif
