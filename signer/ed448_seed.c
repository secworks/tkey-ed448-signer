// Fixed-profile KMAC256 key derivation for the TKey Ed448 signer.
#include "ed448_seed.h"

#include <stddef.h>
#include <string.h>

#include "keccak_internal.h"
#include <decaf/shake.h>

// Compute KMAC256(CDI, empty message, 456 bits, customization).
void ed448_seed_from_cdi(uint8_t seed[ED448_SEED_BYTES],
                         const uint8_t cdi[CDI_BYTES]) {
    enum { RATE = 136 };
    static const char customization[] = "tkey-ed448-signer/seed/v1";
    struct decaf_kparams_s cshake256 = DECAF_SHAKE256_params_s;
    cshake256.pad = 0x04;
    // bytepad(encode_string("KMAC") || encode_string(customization), 136).
    uint8_t prefix[RATE] = {
        1, RATE, 1, 32, 'K', 'M', 'A', 'C', 1,
        8 * (sizeof(customization) - 1)
    };
    static const uint8_t output_bits[] = {0x01, 0xc8, 0x02}; // right_encode(456)
    decaf_keccak_sponge_t sponge;
    memcpy(prefix + 10, customization, sizeof(customization) - 1);
    decaf_sha3_init(sponge, &cshake256);
    decaf_sha3_update(sponge, prefix, sizeof(prefix));

    // bytepad(encode_string(CDI), 136). The CDI has 256 bits.
    memset(prefix, 0, sizeof(prefix));
    prefix[0] = 1;
    prefix[1] = RATE;
    prefix[2] = 2;
    prefix[3] = 1;
    memcpy(prefix + 5, cdi, CDI_BYTES);
    decaf_sha3_update(sponge, prefix, sizeof(prefix));
    decaf_sha3_update(sponge, output_bits, sizeof(output_bits));
    decaf_sha3_output(sponge, seed, ED448_SEED_BYTES);
    decaf_bzero(prefix, sizeof(prefix));
    decaf_sha3_destroy(sponge);
}
