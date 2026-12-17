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

int can_install(struct image a, struct image b, uint32_t dst, struct image candidate)
{
    if (dst != SLOT_A && dst != SLOT_B)
        return 0;
    struct image keep = dst == SLOT_A ? b : a;
    if (candidate.state != FRESH || keep.state != CONFIRMED ||
        candidate.version <= a.version || candidate.version <= b.version)
        return 0;
    // A valid older image is insufficient if the destination is the active one.
    struct image old = dst == SLOT_A ? a : b;
    if (old.state == CONFIRMED && old.version >= keep.version)
        return 0;
    return 1;
}

#ifdef TARGET_STM32
#include "public.h"
#include "monocypher.h"

#define STAGE 0x08100000u
#define DEVICE_KEY ((const uint8_t *)0x08010000u)
#define SCRATCH ((uint8_t *)0x20000000u)
#define CAPACITY (128u * 1024u)
#define OVERHEAD 52u

static int provisioned(void)
{
    unsigned nonzero = 0, nonblank = 0;
    for (unsigned i = 0; i < 32; ++i) {
        nonzero |= DEVICE_KEY[i];
        nonblank |= DEVICE_KEY[i] ^ 255u;
    }
    return nonzero && nonblank;
}

static void install(struct image a, struct image b, const uint8_t public_key[32])
{
    const uint8_t *p = (const uint8_t *)STAGE;
    uint32_t n = REG(STAGE + 8);
    if (n < HEADER + 10 || n > CAPACITY - OVERHEAD || !provisioned())
        return;
    if (crypto_aead_unlock(SCRATCH, p + 36 + n, DEVICE_KEY, p + 12,
                           p + 4, 8, p + 36, n))
        return;

    // Constrain the inner length before inspect() reads the signed region.
    if (REG(0x20000000u + 84) != n - HEADER)
        return;
    uint32_t dst = REG(0x20000000u + 76);
    struct image candidate = inspect(SCRATCH, dst, public_key);
    if (!can_install(a, b, dst, candidate))
        return;

    // Consume before erase. A reset requires restaging, never automatic replay.
    if (!program(STAGE, 0) || !erase_first_sector(dst))
        return;
    // Commit magic last. Round the final partial word up with erased bytes.
    for (uint32_t i = n; i % 4; ++i)
        SCRATCH[i] = 0xff;
    for (uint32_t i = 8; i < n; i += 4) {
        uint32_t word = REG(0x20000000u + i);
        if (i != 72 && word != ERASED && !program(dst + i, word))
            return;
    }
    program(dst + 72, REG(0x20000000u + 72));
    // reset() re-verifies both flash images before allowing a trial.
}

static int install_pending(struct image a, struct image b, const uint8_t public_key[32])
{
    int pending = REG(STAGE) == ERASED && REG(STAGE + 4) == 0x31453446u;
    if (pending)
        install(a, b, public_key);
    // Also clear any workspace left by a reset during installation.
    crypto_wipe(SCRATCH, CAPACITY);
    return pending;
}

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
#endif
