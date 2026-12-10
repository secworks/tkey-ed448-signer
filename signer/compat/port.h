// Both the iCE40 target and this freestanding backend are little-endian.
#ifndef __ASSEMBLER__
#include <stddef.h>
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "The TKey Keccak port requires a little-endian target."
#endif
#define __PORTABLE_ENDIAN_H__
#define htole64(x) (x)
#define le64toh(x) (x)
#endif
