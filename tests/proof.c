// CBMC harness over the actual C policy. Authentication is a precondition.
#include "boot.h"
#include <assert.h>

extern unsigned nondet_uint(void);
static uint32_t attempted;
static _Bool writable;

static int mark(uint32_t dst, uint32_t value)
{
    assert(!attempted && value == TRIED);
    attempted = dst;
    return writable;
}

static struct image image(void)
{
    unsigned state = nondet_uint(), version = nondet_uint();
    __CPROVER_assume(state <= CONFIRMED);
    __CPROVER_assume((state == INVALID) == (version == 0));
    return (struct image){state, version};
}

int main(void)
{
    struct image a = image(), b = image(), update = image();
    writable = nondet_uint() != 0;
    uint32_t selected = select_boot(a, b, mark);
    uint32_t va = a.state == CONFIRMED ? a.version : 0;
    uint32_t vb = b.state == CONFIRMED ? b.version : 0;
    uint32_t stable = va || vb ? (va >= vb ? SLOT_A : SLOT_B) : 0;
    uint32_t floor = va >= vb ? va : vb;
    _Bool try_a = a.state == FRESH && a.version > floor;
    _Bool try_b = b.state == FRESH && b.version > floor;

    assert(selected == 0 || selected == SLOT_A || selected == SLOT_B);
    assert(selected != SLOT_A || a.state != INVALID);
    assert(selected != SLOT_B || b.state != INVALID);
    assert(!stable || selected);
    assert((attempted != 0) == (try_a || try_b));
    if (attempted) {
        assert(attempted == ((try_a && (!try_b || a.version >= b.version)) ? SLOT_A : SLOT_B));
        assert(selected == (writable ? attempted : stable));
    } else {
        assert(selected == stable);
    }

    uint32_t dst = nondet_uint();
    int allowed = can_install(a, b, dst, update);
    _Bool inactive = (dst == SLOT_A && vb > va) || (dst == SLOT_B && va && va >= vb);
    _Bool newer = update.version > a.version && update.version > b.version;
    assert(!allowed || (stable && dst != stable));
    assert(allowed == (inactive && newer && update.state == FRESH));

    // On a failed trial inspect() maps the attempted image to INVALID.
    if (stable && attempted && writable) {
        struct image bad = {INVALID, 0};
        uint32_t failed = attempted;
        attempted = 0;
        assert(select_boot(failed == SLOT_A ? bad : a, failed == SLOT_B ? bad : b, mark) == stable);
        assert(!attempted);
    }
}

// No cryptographic assumption about the input. Signature success is symbolic.
static int signature_result;
static _Bool checked;
int crypto_ed25519_check(const uint8_t sig[64], const uint8_t key[32],
                         const uint8_t *msg, __SIZE_TYPE__ n)
{
    assert(__CPROVER_r_ok(sig, 64) && __CPROVER_r_ok(key, 32));
    assert(__CPROVER_r_ok(msg, n));
    checked = 1;
    return signature_result;
}

static uint32_t read_le(const uint8_t *p)
{
    return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[1] << 8) | p[0];
}

void parser(void)
{
    uint8_t slot[SLOT_BYTES], key[32];
    __CPROVER_havoc_object(slot);
    uint32_t base = nondet_uint();
    signature_result = nondet_uint() & 1;
    struct image result = inspect(slot, base, key);
    if (result.state != INVALID) {
        uint32_t sp = read_le(slot + HEADER), pc = read_le(slot + HEADER + 4);
        uint32_t n = read_le(slot + LENGTH);
        assert(checked && signature_result == 0);
        assert(base == SLOT_A || base == SLOT_B);
        assert(result.version && result.version == read_le(slot + VERSION));
        assert(n >= 10 && n <= SLOT_BYTES - HEADER);
        assert(sp > 0x20000000 && sp <= 0x20030000 && !(sp & 7));
        assert((pc & 1) && pc >= base + HEADER + 8 && pc < base + HEADER + n);
        assert(result.state != CONFIRMED ||
               (read_le(slot) == TRIED && read_le(slot + 4) == GOOD));
    }
}
