// Known-answer checks for the host and RV32 signer crypto.
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <decaf/ed448.h>
#include <decaf/shake.h>

#include "ed448_seed.h"
#include "vectors.h"

#ifdef TKEY_RV32_TEST
// Count only the instructions retired around one selected operation.
static uint32_t instruction_count(void) {
    uint32_t value;
    __asm__ volatile ("csrr %0, minstret" : "=r"(value) :: "memory");
    return value;
}

// Send one hexadecimal count over QEMU's UART.
static void report(uint32_t value) {
    volatile uint8_t *uart = (volatile uint8_t *)0x10000000;
    for (uint32_t i = 32; i != 0; i -= 4) {
        *uart = (uint8_t)"0123456789abcdef"[(value >> (i - 4)) & 15];
    }
    *uart = '\n';
}
#else
#include <stdio.h>
#endif

// Compare bytes without depending on a target libc memcmp.
static int equal(const uint8_t *actual, const uint8_t *expected, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (actual[i] != expected[i]) {
            return 0;
        }
    }
    return 1;
}

// Check public-key derivation and the distinct RFC signing modes separately.
static int check_vector(const uint8_t *seed, const uint8_t *public_key,
                        const uint8_t *signature, const uint8_t *data,
                        size_t length, uint8_t ph, const uint8_t *context,
                        uint8_t context_length) {
    decaf_eddsa_448_keypair_t key;
    uint8_t actual_public[57];
    uint8_t actual_signature[114];
    decaf_ed448_derive_keypair(key, seed);
    decaf_ed448_keypair_extract_public_key(actual_public, key);
    if (!equal(actual_public, public_key, sizeof(actual_public))) {
        return 1;
    }
    decaf_ed448_keypair_sign(actual_signature, key, data, length, ph,
                            context, context_length);
    return equal(actual_signature, signature, sizeof(actual_signature)) ? 0 : 2;
}

// Exercise empty input and a message that spans the SHAKE256 rate boundary.
static int check_shake(void) {
    uint8_t digest[64];
    uint8_t a3[200];
    memset(a3, 0xa3, sizeof(a3));
    decaf_shake256_hash(digest, sizeof(digest), a3, 0);
    if (!equal(digest, fips202_shake256_empty_64, sizeof(digest))) {
        return 0;
    }
    decaf_shake256_hash(digest, sizeof(digest), a3, sizeof(a3));
    return equal(digest, fips202_shake256_a3_1600_bit_64, sizeof(digest));
}

// Recreate the key with a fresh context and check deterministic signatures.
static int check_cdi(int emit) {
    uint8_t cdi[CDI_BYTES];
    uint8_t seed[ED448_SEED_BYTES];
    uint8_t second_seed[ED448_SEED_BYTES];
    uint8_t pub[57];
    uint8_t second_pub[57];
    uint8_t sig[114];
    uint8_t second_sig[114];
    decaf_eddsa_448_keypair_t key;
    for (size_t i = 0; i < sizeof(cdi); i++) {
        cdi[i] = (uint8_t)i;
    }
#ifdef TKEY_RV32_TEST
    uint32_t started = instruction_count();
#endif
    ed448_seed_from_cdi(seed, cdi);
#ifdef TKEY_RV32_TEST
    report(instruction_count() - started);
#endif
    ed448_seed_from_cdi(second_seed, cdi);
    if (!equal(seed, openssl_kmac256_cdi_00_to_1f_seed_456_bit, sizeof(seed)) ||
        !equal(seed, second_seed, sizeof(seed))) {
        return 0;
    }
#ifdef TKEY_RV32_TEST
    started = instruction_count();
#endif
    decaf_ed448_derive_keypair(key, seed);
#ifdef TKEY_RV32_TEST
    report(instruction_count() - started);
#endif
    decaf_ed448_keypair_extract_public_key(pub, key);
#ifdef TKEY_RV32_TEST
    started = instruction_count();
#endif
    decaf_ed448_keypair_sign(sig, key, rfc8032_ed448ph_prehash_1,
                            sizeof(rfc8032_ed448ph_prehash_1), 1, NULL, 0);
#ifdef TKEY_RV32_TEST
    report(instruction_count() - started);
#endif
    decaf_bzero(key, sizeof(key));
    decaf_ed448_derive_keypair(key, second_seed);
    decaf_ed448_keypair_extract_public_key(second_pub, key);
    decaf_ed448_keypair_sign(second_sig, key, rfc8032_ed448ph_prehash_1,
                            sizeof(rfc8032_ed448ph_prehash_1), 1, NULL, 0);
    if (!equal(pub, second_pub, sizeof(pub)) ||
        !equal(sig, second_sig, sizeof(sig))) {
        return 0;
    }
    cdi[0] ^= 1;
    ed448_seed_from_cdi(second_seed, cdi);
    if (equal(seed, second_seed, sizeof(seed))) {
        return 0;
    }
#ifndef TKEY_RV32_TEST
    if (emit) {
        return fwrite(pub, 1, sizeof(pub), stdout) == sizeof(pub) &&
               fwrite(sig, 1, sizeof(sig), stdout) == sizeof(sig);
    }
#else
    (void)emit;
#endif
    return 1;
}

// Run the same cryptographic checks on both host and RV32.
static int run_tests(int emit) {
    if (!check_shake()) {
        return 1;
    }
    int result = check_vector(rfc8032_ed448_seed_1,
                              rfc8032_ed448_public_key_1,
                              rfc8032_ed448_signature_1,
                              rfc8032_ed448_message_1, 0, 0,
                              rfc8032_ed448_context_1, 0);
    if (result != 0) {
        return 2 + result;
    }
    result = check_vector(rfc8032_ed448ph_seed_1,
                          rfc8032_ed448ph_public_key_1,
                          rfc8032_ed448ph_signature_1,
                          rfc8032_ed448ph_prehash_1,
                          sizeof(rfc8032_ed448ph_prehash_1), 1,
                          rfc8032_ed448ph_context_1, 0);
    if (result != 0) {
        return 4 + result;
    }
    result = check_vector(rfc8032_ed448ph_seed_2,
                          rfc8032_ed448ph_public_key_2,
                          rfc8032_ed448ph_signature_2,
                          rfc8032_ed448ph_prehash_2,
                          sizeof(rfc8032_ed448ph_prehash_2), 1,
                          rfc8032_ed448ph_context_2,
                          sizeof(rfc8032_ed448ph_context_2));
    if (result != 0) {
        return 6 + result;
    }
    return check_cdi(emit) ? 0 : 9;
}

#ifdef TKEY_RV32_TEST
int main(void) {
    return run_tests(0);
}
#else
int main(int argc, char **argv) {
    const int emit = argc == 2 && strcmp(argv[1], "--emit") == 0;
    const int result = run_tests(emit);
    if (result != 0) {
        fprintf(stderr, "Crypto test failed (%d)\n", result);
    } else if (!emit) {
        puts("SHAKE256, KMAC256, CDI and RFC 8032 tests passed");
    }
    return result;
}
#endif
