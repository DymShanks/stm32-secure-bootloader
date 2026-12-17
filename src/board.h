#pragma once
#include "boot.h"
#define REG(addr) (*(volatile uint32_t *)(addr))
#define VTOR REG(0xe000ed08u)
#define KR REG(0x40003000u)
int program(uint32_t address, uint32_t value);
void reset(void);
