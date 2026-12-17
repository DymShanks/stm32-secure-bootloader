"""Execute release binaries on a Cortex-M4 with minimal register models."""
from pathlib import Path
from struct import unpack_from

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_M4

FLASH, A, B = 0x08000000, 0x08020000, 0x08120000
SR, CR, KR, VTOR = 0x40023C0C, 0x40023C10, 0x40003000, 0xE000ED08
boot = Path("build/boot.bin").read_bytes()
a, b, fail = (Path(f"build/{name}.img").read_bytes() for name in ("A", "B", "fail"))


def run(left, right, expected, healthy=True):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
    for addr, size in [(FLASH, 0x200000), (0x20000000, 0x30000),
                       (0x40000000, 0x30000), (0xE000E000, 0x1000)]:
        cpu.mem_map(addr, size)
    cpu.mem_write(FLASH, boot)
    cpu.mem_write(A, left)
    cpu.mem_write(B, right)
    writes, keys = [], []

    def read(uc, access, addr, size, value, data):
        if addr in (SR, CR):
            uc.mem_write(addr, bytes(4))  # ready, no errors, unlocked
        if addr == 0x40020414:
            uc.mem_write(addr, bytes(uc.mem_read(0x40020418, 4)))

    def write(uc, access, addr, size, value, data):
        if addr == KR:
            keys.append(value)
            if len(keys) == 4:
                uc.emu_stop()
        if FLASH <= addr < FLASH + 0x200000:
            assert size == 4 and uc.mem_read(addr, 4) == b"\xff" * 4
            writes.append((addr, value))

    cpu.hook_add(UC_HOOK_MEM_READ, read, begin=0x40000000, end=0x4002FFFF)
    cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=KR, end=KR)
    cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=FLASH, end=FLASH + 0x1FFFFF)
    sp, pc = unpack_from("<II", boot)
    cpu.reg_write(UC_ARM_REG_SP, sp)
    cpu.emu_start(pc, 0, count=12_000_000)
    table = int.from_bytes(cpu.mem_read(VTOR, 4), "little")
    assert table == (expected + 512 if expected else 0), hex(table)
    assert keys == ([0xCCCC, 0x5555, 0xAAAA] + [0xAAAA] * healthy if expected else [])
    if expected:
        pin = 1 if expected == A else 128
        assert int.from_bytes(cpu.mem_read(0x40020418, 4), "little") == pin
    fresh = expected and (left if expected == A else right)[:8] == b"\xff" * 8
    changes = [(expected, 0x54524945), (expected + 4, 0x474F4F44)]
    assert writes == (changes[:1 + healthy] if fresh else [])
    return bytes(cpu.mem_read(A, len(left))), bytes(cpu.mem_read(B, len(right)))


blank = b"\xff" * 512
run(blank, blank, 0)
stable, _ = run(a, blank, A)
run(stable, blank, A)
_, rejected = run(stable, fail, B, False)
run(stable, rejected, A)
_, updated = run(stable, b, B)
run(stable, updated, B)
run(stable, updated[:-1] + bytes([updated[-1] ^ 1]), A)
run(stable, b[:540], A)
run(b, a, 0)
print("PASS: 10 Cortex-M4 boots including failed trial, rollback and torn update")
