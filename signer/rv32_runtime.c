// Runtime helpers needed when building the signer for RV32 without division.
#include <stdint.h>

// Used for public buffer lengths in libdecaf's scalar decoder.
uint32_t __umodsi3(uint32_t value, uint32_t divisor) {
    uint32_t remainder = 0;
    for (uint32_t i = 0; i < 32; i++) {
        const uint32_t carry = remainder >> 31;
        remainder = (remainder << 1) | (value >> 31);
        value <<= 1;
        const uint32_t subtract = carry | (uint32_t)(remainder >= divisor);
        remainder -= divisor & (0 - subtract);
    }
    return remainder;
}

// Fail closed if libdecaf detects overlapping arguments.
void abort(void) {
    __builtin_trap();
}
