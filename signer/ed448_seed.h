#ifndef TKEY_ED448_SEED_H
#define TKEY_ED448_SEED_H

#include <stdint.h>

enum { CDI_BYTES = 32, ED448_SEED_BYTES = 57 };

// Derive the Ed448 seed using the device's CDI as the KMAC256 key.
void ed448_seed_from_cdi(uint8_t seed[ED448_SEED_BYTES],
                         const uint8_t cdi[CDI_BYTES]);

#endif
