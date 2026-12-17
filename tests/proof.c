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
    _Bool inactive = (dst == SLOT_A && vb > va) || (dst == SLOT_B && va > vb);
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
