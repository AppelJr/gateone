#ifndef GATEONE_MLKEM1024_FFI_H
#define GATEONE_MLKEM1024_FFI_H

#include <stddef.h>
#include <stdint.h>

#define GATEONE_MLKEM1024_PK_BYTES 1568U
#define GATEONE_MLKEM1024_SK_BYTES 3168U
#define GATEONE_MLKEM1024_CT_BYTES 1568U
#define GATEONE_MLKEM1024_SS_BYTES 32U
#define GATEONE_MLKEM1024_KEYPAIR_COINS_BYTES 64U
#define GATEONE_MLKEM1024_ENC_COINS_BYTES 32U

int gateone_mlkem1024_keypair(
    const uint8_t *coins, size_t coins_len,
    uint8_t *public_key, size_t public_key_len,
    uint8_t *secret_key, size_t secret_key_len);

int gateone_mlkem1024_encapsulate(
    const uint8_t *public_key, size_t public_key_len,
    const uint8_t *coins, size_t coins_len,
    uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *shared_secret, size_t shared_secret_len);

int gateone_mlkem1024_decapsulate(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *secret_key, size_t secret_key_len,
    uint8_t *shared_secret, size_t shared_secret_len);

#endif
