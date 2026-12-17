#include "boot.h"
#include "monocypher-ed25519.h"

static uint32_t word(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

struct image inspect(const uint8_t *p, uint32_t base, const uint8_t key[32])
{
    const struct image bad = {0};
    uint32_t attempt = word(p), confirm = word(p + 4);
    enum state state;
    if (attempt == ERASED && confirm == ERASED)
        state = FRESH;
    else if (attempt == TRIED && confirm == GOOD)
        state = CONFIRMED;
    else
        return bad;  // Includes interrupted writes and failed trials.

    uint32_t version = word(p + 80), size = word(p + 84);
    if ((base != SLOT_A && base != SLOT_B) || word(p + 72) != 0x31423446u ||
        word(p + 76) != base || !version || size < 10 || size > SLOT_BYTES - HEADER)
        return bad;

    uint32_t sp = word(p + HEADER), pc = word(p + HEADER + 4);
    if ((sp & 7) || sp <= 0x20000000u || sp > 0x20030000u ||
        !(pc & 1) || pc < base + HEADER + 8 || pc >= base + HEADER + size)
        return bad;

    if (crypto_ed25519_check(p + 8, key, p + 72, HEADER - 72 + size))
        return bad;
    return (struct image){state, version};
}

uint32_t select_boot(struct image a, struct image b, mark_fn mark)
{
    const struct image images[] = {a, b};
    const uint32_t bases[] = {SLOT_A, SLOT_B};
    uint32_t stable = 0, trial = 0, floor = 0, newest = 0;
    for (unsigned i = 0; i < 2; ++i) {
        if (images[i].state == CONFIRMED && images[i].version > floor) {
            stable = bases[i];
            floor = images[i].version;
        }
        if (images[i].state == FRESH && images[i].version > newest) {
            trial = bases[i];
            newest = images[i].version;
        }
    }
    if (newest > floor && mark(trial, TRIED))
        return trial;
    return stable;
}
