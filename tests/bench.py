"""Same signed workloads under two compiler profiles and MCUboot packaging."""
import json
import subprocess
import tempfile
from importlib.metadata import version
from pathlib import Path

import emulate as m


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def reference(payload):
    with tempfile.TemporaryDirectory() as tmp:
        key, raw, ref = (Path(tmp, name) for name in ("ref.pem", "app.bin", "ref.img"))
        raw.write_bytes(payload)
        command("imgtool", "keygen", "-t", "ed25519", "-k", key)
        command("imgtool", "sign", "-k", key, "--version", "2.0.0", "--pure",
                "--header-size", "512", "--pad-header", "--slot-size", "917504",
                "--align", "4", raw, ref)
        command("imgtool", "verify", "-k", key, ref)
        assert ref.read_bytes()[512:512 + len(payload)] == payload
        return ref.stat().st_size


payload = m.b[512:].ljust(65536, b"\x55")
signed = m.pack(m.signer, m.B, 2, payload)
package = m.seal(m.device, signed)
stable, _ = m.run(m.a, m.blank, m.A)
report = {
    "gcc": command("arm-none-eabi-gcc", "-dumpfullversion"),
    "unicorn": version("unicorn"), "imgtool": version("imgtool"),
    "bytes": {"payload": len(payload), "mcuboot_signed": reference(payload),
              "f4_signed": len(signed), "f4_encrypted": len(package)},
}


def pair(size):
    markers = stable[:8]
    return tuple(markers + m.pack(m.signer, base, version,
                 image[512:].ljust(size, b"\x55"))[8:]
                 for base, version, image in ((m.A, 1, m.a), (m.B, 2, m.b)))


pairs = {n: pair(n) for n in (len(m.b) - 512, 65536, 130508, 0xe0000 - 512)}
for opt, binary in (("-Os", "boot"), ("-O2", "speed")):
    m.boot = Path(f"build/{binary}.bin").read_bytes()
    report[opt] = {}
    for name, right, target, kwargs in (
        ("single_demo", m.blank, m.A, {}),
        ("install", m.blank, m.B, dict(package=package, installed=signed)),
    ):
        row = {"scenario": name}
        m.run(stable, right, target, benchmark=row, **kwargs)
        report[opt][name] = row
    for size, (left, right) in pairs.items():
        row = {}
        m.run(left, right, m.B, benchmark=row)
        report[opt][f"dual_{size}"] = row
print(json.dumps(report, indent=2))
Path("build/benchmark.json").write_text(json.dumps(report, indent=2) + "\n")
