/*
 * GateOne ML-KEM-768 C ABI shim.
 * Third-party core: mlkem-native, pinned in third_party/PQ_UPSTREAM_LOCK.json.
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 *
 * This file is GateOne integration glue, not upstream mlkem-native source.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "mlkem_native.h"

#define GATEONE_PK_BYTES 1184U
#define GATEONE_SK_BYTES 2400U
#define GATEONE_CT_BYTES 1088U
#define GATEONE_SS_BYTES 32U
#define GATEONE_KEYPAIR_COINS_BYTES 64U
#define GATEONE_ENC_COINS_BYTES 32U

int gateone_mlkem768_keypair(
    const uint8_t *coins, size_t coins_len,
    uint8_t *public_key, size_t public_key_len,
    uint8_t *secret_key, size_t secret_key_len)
{
    if (coins == NULL || public_key == NULL || secret_key == NULL ||
        coins_len != GATEONE_KEYPAIR_COINS_BYTES ||
        public_key_len != GATEONE_PK_BYTES ||
        secret_key_len != GATEONE_SK_BYTES) {
        if (public_key != NULL && public_key_len == GATEONE_PK_BYTES)
            memset(public_key, 0, public_key_len);
        if (secret_key != NULL && secret_key_len == GATEONE_SK_BYTES)
            memset(secret_key, 0, secret_key_len);
        return -100;
    }
    memset(public_key, 0, public_key_len);
    memset(secret_key, 0, secret_key_len);
    return gateone_mlkem_keypair_derand(public_key, secret_key, coins);
}

int gateone_mlkem768_encapsulate(
    const uint8_t *public_key, size_t public_key_len,
    const uint8_t *coins, size_t coins_len,
    uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *shared_secret, size_t shared_secret_len)
{
    if (public_key == NULL || coins == NULL || ciphertext == NULL ||
        shared_secret == NULL || public_key_len != GATEONE_PK_BYTES ||
        coins_len != GATEONE_ENC_COINS_BYTES ||
        ciphertext_len != GATEONE_CT_BYTES || shared_secret_len != GATEONE_SS_BYTES) {
        if (ciphertext != NULL && ciphertext_len == GATEONE_CT_BYTES)
            memset(ciphertext, 0, ciphertext_len);
        if (shared_secret != NULL && shared_secret_len == GATEONE_SS_BYTES)
            memset(shared_secret, 0, shared_secret_len);
        return -100;
    }
    memset(ciphertext, 0, ciphertext_len);
    memset(shared_secret, 0, shared_secret_len);
    return gateone_mlkem_enc_derand(ciphertext, shared_secret, public_key, coins);
}

int gateone_mlkem768_decapsulate(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *secret_key, size_t secret_key_len,
    uint8_t *shared_secret, size_t shared_secret_len)
{
    if (ciphertext == NULL || secret_key == NULL || shared_secret == NULL ||
        ciphertext_len != GATEONE_CT_BYTES ||
        secret_key_len != GATEONE_SK_BYTES ||
        shared_secret_len != GATEONE_SS_BYTES) {
        if (shared_secret != NULL && shared_secret_len == GATEONE_SS_BYTES)
            memset(shared_secret, 0, shared_secret_len);
        return -100;
    }
    memset(shared_secret, 0, shared_secret_len);
    return gateone_mlkem_dec(shared_secret, ciphertext, secret_key);
}
