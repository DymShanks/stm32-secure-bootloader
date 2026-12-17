#include "board.h"

// NUCLEO-F429ZI LD1 (PB0) identifies A, LD2 (PB7) identifies B.
void reset(void)
{
    uint32_t base = VTOR - HEADER;
    unsigned pin = base == SLOT_A ? 0 : 7;
    REG(0x40023830u) |= 2u;
    (void)REG(0x40023830u);
    REG(0x40020400u) |= 1u << (2 * pin);
    REG(0x40020418u) = 1u << pin;
#ifndef FAIL_TRIAL
    // Replace this board sanity check with product-specific health checks.
    if (!(REG(0x40020414u) & (1u << pin)))
        for (;;) {}
    if (REG(base + 4) != GOOD && !program(base + 4, GOOD))
        for (;;) {}
    for (;;)
        KR = 0xaaaa;
#else
    for (;;) {}  // Let the watchdog exercise rollback.
#endif
}
