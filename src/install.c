#include "board.h"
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
    struct image keep = dst == SLOT_A ? b : a;
    if (candidate.state != FRESH || keep.state != CONFIRMED ||
        candidate.version <= a.version || candidate.version <= b.version)
        return;
    // A valid older image is insufficient if the destination is the active one.
    struct image old = dst == SLOT_A ? a : b;
    if (old.state == CONFIRMED && old.version >= keep.version)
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

int install_pending(struct image a, struct image b, const uint8_t public_key[32])
{
    int pending = REG(STAGE) == ERASED && REG(STAGE + 4) == 0x31453446u;
    if (pending)
        install(a, b, public_key);
    // Also clear any workspace left by a reset during installation.
    crypto_wipe(SCRATCH, CAPACITY);
    return pending;
}
