// Minimal C runtime for the bare-metal QEMU tests.
#include <stddef.h>
void *memcpy(void *restrict dst, const void *restrict src, size_t len) {
    unsigned char *p = dst;
    const unsigned char *q = src;
    for (size_t i = 0; i < len; i++) p[i] = q[i];
    return dst;
}
void *memset(void *dst, int value, size_t len) {
    unsigned char *p = dst;
    for (size_t i = 0; i < len; i++) p[i] = (unsigned char)value;
    return dst;
}
size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != 0) n++;
    return n;
}
