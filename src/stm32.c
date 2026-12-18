#include "boot.h"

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
static int unlock(void)
{
    if (SR & BUSY)
        return 0;
    if (CR & LOCK) {
        FLASH_KEY = 0x45670123u;
        FLASH_KEY = 0xcdef89abu;
    }
    if (CR & LOCK)
        return 0;
    SR = ERRORS | 1u;
    return 1;
}

static int finish(void)
{
    __asm volatile("dsb" ::: "memory");
    while (SR & BUSY) {}
    CR = LOCK;
    return !(SR & ERRORS);
}

int erase_first_sector(uint32_t base)
{
    if ((base != SLOT_A && base != SLOT_B) || !unlock())
        return 0;
    // RM0090: physical sector 17 uses SNB 21 in bank 2.
    uint32_t sector = base == SLOT_A ? 5 : 21;
    CR = (2u << 8) | (sector << 3) | 2u;
    CR |= 1u << 16;
    return finish();
}

int program(uint32_t address, uint32_t value)
{
    if (REG(address) != ERASED || !unlock())
        return 0;
    CR = (2u << 8) | 1u;
    REG(address) = value;
    return finish() && REG(address) == value;
}

// GCC can lower aggregate initialization to memset even in freestanding builds.
void *memset(void *dst, int byte, __SIZE_TYPE__ size)
{
    volatile unsigned char *p = dst;
    while (size--)
        *p++ = (unsigned char)byte;
    return dst;
}
