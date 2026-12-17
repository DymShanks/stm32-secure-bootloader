#pragma once
#include <stdint.h>

#define SLOT_A 0x08020000u
#define SLOT_B 0x08120000u
#define SLOT_BYTES 0xe0000u
#define HEADER 512u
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
