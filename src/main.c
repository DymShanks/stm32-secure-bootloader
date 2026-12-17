#include "board.h"
#include "public.h"

static void watchdog(void)
{
    KR = 0xcccc;
    KR = 0x5555;
    REG(0x40003004u) = 6;  // LSI / 256
    REG(0x40003008u) = 4095;
    while (REG(0x4000300cu)) {}
    KR = 0xaaaa;
}

void reset(void)
{
    struct image a = inspect((const uint8_t *)SLOT_A, SLOT_A, key);
    struct image b = inspect((const uint8_t *)SLOT_B, SLOT_B, key);
    if (install_pending(a, b, key)) {
        a = inspect((const uint8_t *)SLOT_A, SLOT_A, key);
        b = inspect((const uint8_t *)SLOT_B, SLOT_B, key);
    }
    uint32_t base = select_boot(a, b, program);
    if (!base)
        for (;;) {}  // Recovery via SWD only.
    watchdog();
    uint32_t table = base + HEADER;
    VTOR = table;
    __asm volatile("dsb\n isb\n msr msp, %0\n bx %1"
                   :: "r"(REG(table)), "r"(REG(table + 4)) : "memory");
    __builtin_unreachable();
}
