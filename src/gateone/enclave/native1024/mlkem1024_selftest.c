#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "mlkem1024_ffi.h"

int main(void)
{
    uint8_t keypair_coins[GATEONE_MLKEM1024_KEYPAIR_COINS_BYTES];
    uint8_t encapsulation_coins[GATEONE_MLKEM1024_ENC_COINS_BYTES];
    uint8_t public_key[GATEONE_MLKEM1024_PK_BYTES];
    uint8_t secret_key[GATEONE_MLKEM1024_SK_BYTES];
    uint8_t ciphertext[GATEONE_MLKEM1024_CT_BYTES];
    uint8_t shared_secret_enc[GATEONE_MLKEM1024_SS_BYTES];
    uint8_t shared_secret_dec[GATEONE_MLKEM1024_SS_BYTES];
    size_t i;
    int rc;

    for (i = 0; i < sizeof(keypair_coins); i++)
        keypair_coins[i] = (uint8_t)(i + 1U);
    for (i = 0; i < sizeof(encapsulation_coins); i++)
        encapsulation_coins[i] = (uint8_t)(i + 17U);

    rc = gateone_mlkem1024_keypair(
        keypair_coins, sizeof(keypair_coins),
        public_key, sizeof(public_key),
        secret_key, sizeof(secret_key));
    if (rc != 0)
        return 10;

    rc = gateone_mlkem1024_encapsulate(
        public_key, sizeof(public_key),
        encapsulation_coins, sizeof(encapsulation_coins),
        ciphertext, sizeof(ciphertext),
        shared_secret_enc, sizeof(shared_secret_enc));
    if (rc != 0)
        return 20;

    rc = gateone_mlkem1024_decapsulate(
        ciphertext, sizeof(ciphertext),
        secret_key, sizeof(secret_key),
        shared_secret_dec, sizeof(shared_secret_dec));
    if (rc != 0)
        return 30;

    if (memcmp(shared_secret_enc, shared_secret_dec,
               GATEONE_MLKEM1024_SS_BYTES) != 0)
        return 40;

    memset(public_key, 0xA5, sizeof(public_key));
    rc = gateone_mlkem1024_keypair(
        keypair_coins, sizeof(keypair_coins) - 1U,
        public_key, sizeof(public_key),
        secret_key, sizeof(secret_key));
    if (rc != -100)
        return 50;
    for (i = 0; i < sizeof(public_key); i++) {
        if (public_key[i] != 0)
            return 60;
    }

    memset(secret_key, 0, sizeof(secret_key));
    memset(shared_secret_enc, 0, sizeof(shared_secret_enc));
    memset(shared_secret_dec, 0, sizeof(shared_secret_dec));
    return 0;
}
