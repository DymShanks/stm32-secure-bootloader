#pragma once
#include <stdint.h>

#define SLOT_A 0x08020000u
#define SLOT_B 0x08120000u
#define SLOT_BYTES 0xe0000u
#define HEADER 512u
enum field { MAGIC = 72, DESTINATION = 76, VERSION = 80, LENGTH = 84 };
#define ERASED UINT32_MAX
#define TRIED 0x54524945u
#define GOOD 0x474f4f44u

enum state { INVALID, FRESH, CONFIRMED };
struct image {
    enum state state;
    uint32_t version;
};

struct image inspect(const uint8_t *slot, uint32_t base, const uint8_t key[32]);
typedef int (*mark_fn)(uint32_t address, uint32_t value);
uint32_t select_boot(struct image a, struct image b, mark_fn mark);
int can_install(struct image a, struct image b, uint32_t dst, struct image candidate);

#define REG(addr) (*(volatile uint32_t *)(addr))
#define VTOR REG(0xe000ed08u)
#define KR REG(0x40003000u)
int program(uint32_t address, uint32_t value);
void reset(void);
int erase_first_sector(uint32_t base);
