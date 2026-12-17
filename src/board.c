#include "board.h"

#define FLASH_KEY REG(0x40023c04u)
#define SR REG(0x40023c0cu)
#define CR REG(0x40023c10u)
#define LOCK (1u << 31)
#define BUSY (1u << 16)
#define ERRORS 0x1f2u

static void trap(void)
{
    for (;;) {}
}

extern uint32_t stack_top;
__attribute__((section(".vectors"), used))
const uintptr_t vectors[16] = {
    (uintptr_t)&stack_top, (uintptr_t)reset, [2 ... 15] = (uintptr_t)trap
};

// Run from reset with flash caches disabled. Word programming requires 2.7–3.6 V.
int program(uint32_t address, uint32_t value)
{
    if (REG(address) != ERASED || (SR & BUSY))
        return 0;
    if (CR & LOCK) {
        FLASH_KEY = 0x45670123u;
        FLASH_KEY = 0xcdef89abu;
    }
    if (CR & LOCK)
        return 0;
    SR = ERRORS | 1u;
    CR = (2u << 8) | 1u;
    REG(address) = value;
    __asm volatile("dsb" ::: "memory");
    while (SR & BUSY) {}
    CR = LOCK;
    return !(SR & ERRORS) && REG(address) == value;
}

// GCC can lower aggregate initialization to memset even in freestanding builds.
void *memset(void *dst, int byte, __SIZE_TYPE__ size)
{
    unsigned char *p = dst;
    while (size--)
        *p++ = (unsigned char)byte;
    return dst;
}
