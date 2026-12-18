#include "boot.h"
#include "monocypher-ed25519.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t slot[SLOT_BYTES + 1], sk[64], pk[32];
static uint32_t written;
static int allow;

static int mark(uint32_t address, uint32_t value)
{
    assert(!written && value == TRIED);
    written = address;
    return allow;
}

static void policy(void)
{
    struct image cases[] = {{INVALID, 0}, {FRESH, 1}, {FRESH, 2},
                            {CONFIRMED, 1}, {CONFIRMED, 2}};
    // Rows are A, columns B. Lowercase means a trial must be recorded.
    const char *expected[] = {"-bbBB", "aabBB", "aaaaB", "AAbAB", "AAAAA"};
    for (unsigned i = 0; i < 5; ++i)
        for (unsigned j = 0; j < 5; ++j) {
            for (unsigned v = 1; v <= 3; ++v) {
                struct image next = {FRESH, v};
                uint32_t va = i >= 3 ? cases[i].version : 0;
                uint32_t vb = j >= 3 ? cases[j].version : 0;
                int newer = v > cases[i].version && v > cases[j].version;
                assert(can_install(cases[i], cases[j], SLOT_A, next) == (newer && vb > va));
                assert(can_install(cases[i], cases[j], SLOT_B, next) == (newer && va && va >= vb));
                assert(!can_install(cases[i], cases[j], 0, next));
                next.state = CONFIRMED;
                assert(!can_install(cases[i], cases[j], SLOT_B, next));
            }
            char c = expected[i][j];
            written = 0;
            allow = 1;
            uint32_t target = c == '-' ? 0 : (c == 'a' || c == 'A') ? SLOT_A : SLOT_B;
            assert(select_boot(cases[i], cases[j], mark) == target);
            assert(written == (c == 'a' || c == 'b' ? target : 0));
            written = 0;
            allow = 0;
            if (c == 'a' || c == 'b') {
                uint32_t fallback = i >= 3 ? SLOT_A : j >= 3 ? SLOT_B : 0;
                assert(select_boot(cases[i], cases[j], mark) == fallback);
            }
        }
}

static void put(unsigned offset, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        slot[offset + i] = (uint8_t)(value >> (8 * i));
}

static void sign_image(unsigned size)
{
    put(84, size);
    crypto_ed25519_sign(slot + 8, sk, slot + 72, HEADER - 72 + size);
}

static enum state check(void)
{
    return inspect(slot, SLOT_A, pk).state;
}

int main(void)
{
    policy();
    uint8_t seed[32] = {1}, other[32] = {2};
    crypto_ed25519_key_pair(sk, pk, seed);
    memset(slot, 0xff, sizeof slot);
    assert(check() == INVALID);
    memcpy(slot + 72, "F4B1", 4);
    put(76, SLOT_A);
    put(80, UINT32_MAX);
    put(512, 0x20030000);
    put(516, SLOT_A + 521);
    sign_image(10);
    assert(check() == FRESH);
    assert(inspect(slot, SLOT_B, pk).state == INVALID);
    assert(inspect(slot, SLOT_A, other).state == INVALID);
    for (unsigned i = 0; i < HEADER + 10; ++i) {
        slot[i] ^= 1;
        assert(check() == INVALID);
        slot[i] ^= 1;
    }
    put(512, 0x20030008);  // aligned, above main SRAM
    sign_image(10);
    assert(check() == INVALID);
    put(512, 0x20030000);
    put(516, SLOT_A + HEADER + 11);  // odd PC exactly at exclusive end
    sign_image(11);
    assert(check() == INVALID);
    put(516, SLOT_A + HEADER + 9);
    sign_image(10);
    put(0, TRIED);
    assert(check() == INVALID);
    put(4, GOOD | 1);
    assert(check() == INVALID);
    put(4, GOOD);
    assert(check() == CONFIRMED);
    put(0, ERASED);
    assert(check() == INVALID);
    put(4, ERASED);
    put(84, UINT32_MAX);
    assert(check() == INVALID);
    sign_image(9);
    assert(check() == INVALID);
    put(516, SLOT_A + 522);
    sign_image(12);
    assert(check() == INVALID);
    put(516, SLOT_A + 525);
    sign_image(12);
    assert(check() == INVALID);
    put(516, SLOT_A + 521);
    put(512, 0x20000004);
    sign_image(12);
    assert(check() == INVALID);
    put(512, 0x20030000);
    put(80, 0);
    sign_image(12);
    assert(check() == INVALID);
    put(80, 1);
    sign_image(SLOT_BYTES - HEADER + 1);  // guard byte permits a real signature
    assert(check() == INVALID);
    sign_image(SLOT_BYTES - HEADER);
    assert(check() == FRESH);
    slot[SLOT_BYTES - 1] ^= 1;
    assert(check() == INVALID);
    puts("PASS: selection matrix, write failures, image bounds, markers and signatures");
}
