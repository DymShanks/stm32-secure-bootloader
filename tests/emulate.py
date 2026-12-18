"""Execute release binaries on a Cortex-M4 with minimal register models."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from image import pack, seal, Ed25519PrivateKey
from origin import transfer
from struct import unpack_from

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_M4

FLASH, A, B = 0x08000000, 0x08020000, 0x08120000
SR, CR, KR, VTOR = 0x40023C0C, 0x40023C10, 0x40003000, 0xE000ED08
boot = Path("build/boot.bin").read_bytes()
a, b, fail = (Path(f"build/{name}.img").read_bytes() for name in ("A", "B", "fail"))


STAGE = 0x08100000
device = Path("build/device.key").read_bytes()
signer = Ed25519PrivateKey.from_private_bytes(Path("build/dev.key").read_bytes())


def run(left, right, expected, healthy=True, package=b"", installed=None, cut=None,
        benchmark=None, fault=None, reject=None):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
    for addr, size in [(FLASH, 0x200000), (0x20000000, 0x30000),
                       (0x40000000, 0x30000), (0xE000E000, 0x1000)]:
        cpu.mem_map(addr, size)
    cpu.mem_write(FLASH, b"\xff" * 0x200000)
    cpu.mem_write(FLASH, boot)
    cpu.mem_write(0x20000000, b"\xaa" * 131072)
    cpu.mem_write(A, left)
    cpu.mem_write(B, right)
    cpu.mem_write(STAGE, package)
    cpu.mem_write(0x08010000, device)
    writes, keys, erases = [], [], []
    target = None if installed is None else unpack_from("<I", installed, 76)[0]

    def read(uc, access, addr, size, value, data):
        if addr == SR:
            failed = (fault == "erase" and erases) or (fault == "program" and len(writes) == 3)
            uc.mem_write(SR, (0x10 if failed else 0).to_bytes(4, "little"))
        if addr == CR and uc.mem_read(CR, 4)[3] & 128:
            uc.mem_write(CR, bytes(4))  # Model successful unlock.
        if addr == 0x40020414:
            uc.mem_write(addr, bytes(uc.mem_read(0x40020418, 4)))

    def write(uc, access, addr, size, value, data):
        if addr == CR and value & (1 << 16):
            assert value & 2 and not value & 4
            base = {5: A, 21: B}[(value >> 3) & 31]
            assert base == target and writes == [(STAGE, 0)]
            erases.append(base)
            if fault != "erase":
                uc.mem_write(base, b"\xff" * 131072)
        if addr == KR:
            keys.append(value)
            if len(keys) == 4:
                uc.emu_stop()
        if FLASH <= addr < FLASH + 0x200000:
            assert size == 4 and uc.mem_read(addr, 4) == b"\xff" * 4
            writes.append((addr, value))
            if len(writes) == cut:
                uc.emu_stop()

    cpu.hook_add(UC_HOOK_MEM_READ, read, begin=0x40000000, end=0x4002FFFF)
    cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=CR, end=CR)
    cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=KR, end=KR)
    cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=FLASH, end=FLASH + 0x1FFFFF)
    sp, pc = unpack_from("<II", boot)
    cpu.reg_write(UC_ARM_REG_SP, sp)
    if benchmark is not None:
        # Stop on the first application watchdog refresh. Count in 10k quanta.
        for blocks in range(1, 30001):
            cpu.emu_start(pc, 0, count=10_000)
            if len(keys) == 4:
                break
            pc = cpu.reg_read(UC_ARM_REG_PC) | 1
        assert len(keys) == 4
        benchmark.update(instruction_ceiling=blocks * 10_000, writes=len(writes),
                         erases=len(erases), boot_bytes=len(boot))
    else:
        cpu.emu_start(pc, 0, count=300_000_000 if len(package) > 65536 else 40_000_000)
    if cut:
        assert len(writes) == cut and not keys
        assert cpu.mem_read(A, len(left)) == left
        torn = bytes(cpu.mem_read(B, len(installed)))
        return run(left, torn, A, package=bytes(cpu.mem_read(STAGE, len(package))))
    assert cpu.mem_read(0x20000000, 131072) == bytes(131072)
    if fault:
        assert erases == [B] and len(writes) == (1 if fault == "erase" else 3)
        assert cpu.mem_read(A, len(left)) == left and keys[-1] == 0xaaaa
        assert int.from_bytes(cpu.mem_read(VTOR, 4), "little") == A + 512
        return
    if reject is not None:
        assert writes == [(STAGE, reject)] and not erases
        writes.clear()
    if installed:
        assert erases == [target] and expected == target
        assert cpu.mem_read(target + 8, len(installed) - 8) == installed[8:]
        assert writes[-2 - healthy][0] == target + 72
        assert all(target + 8 <= addr < target + len(installed)
                   for addr, _ in writes[1:-1 - healthy])
        writes = writes[-1 - healthy:]
        if target == B:
            right = installed
        else:
            left = installed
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
if __name__ == "__main__":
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
    # Partial words with some zero bits still erased must never confirm B.
    for offset in (0, 4):
        torn = bytearray(updated)
        torn[offset] |= 0x10
        run(stable, bytes(torn), A)
    run(stable, b"\xff" * 90 + updated[90:], A)
    print("PASS: trial, rollback, partial erase and torn attempt/confirmation markers")

    pkg = transfer(Path("build/B.pkg").read_bytes())
    _, confirmed = run(stable, blank, B, package=pkg, installed=b)
    print("PASS: HTTPS to emulated inbox and confirmation, plus six rejected downloads")
    run(stable, confirmed, B, package=pkg, reject=2)
    run(stable, confirmed, B, package=(2).to_bytes(4, "little") + pkg[4:])
    v3 = pack(signer, A, 3, a[512:])
    run(stable, confirmed, A, package=seal(device, v3), installed=v3)
    run(stable, blank, B, False, Path("build/fail.pkg").read_bytes(), fail)
    for fault in ("erase", "program"):
        run(stable, blank, A, package=pkg, installed=b, fault=fault)
    for cut in (1, 2, 15, 25):
        run(stable, blank, A, package=pkg, installed=b, cut=cut)
    print("PASS: encrypted A/B installs, replay, flash errors, failed trial and four power cuts")

    for index in (4, 8, 12, 36, len(pkg) - 1):
        corrupt = bytearray(pkg)
        corrupt[index] ^= 1
        run(stable, blank, A, package=bytes(corrupt), reject=None if index == 4 else 1)
    for invalid in (pkg[:-20], seal(bytes(range(32)), b)):
        run(stable, blank, A, package=invalid, reject=1)
    for invalid in (
                    seal(device, b[:8] + bytes(64) + b[72:]),
                    seal(device, b + b"extra"), seal(device, v3),
                    seal(device, pack(signer, B, 1, b[512:]))):
        run(stable, blank, A, package=invalid, reject=2)
    print("PASS: tampering, truncation, wrong device, invalid signature, length, active slot and version")

    largest = pack(signer, B, 4, b[512:].ljust(130508, b"\x55"))
    full = seal(device, largest)
    assert len(full) == 131072 and full != seal(device, largest)
    run(stable, blank, B, package=full, installed=largest)
    for key, image in ((device, largest + b"x"), (bytes(32), b), (b"\xff" * 32, b)):
        try:
            seal(key, image)
        except ValueError:
            continue
        raise AssertionError("Invalid package accepted")
    print("PASS: full 128 KiB encrypted inbox, nonce freshness and packaging bounds")
