#pragma once
#include "boot.h"
#define REG(addr) (*(volatile uint32_t *)(addr))
#define VTOR REG(0xe000ed08u)
#define KR REG(0x40003000u)
int program(uint32_t address, uint32_t value);
void reset(void);
int erase_first_sector(uint32_t base);
int install_pending(struct image a, struct image b, const uint8_t public_key[32]);
