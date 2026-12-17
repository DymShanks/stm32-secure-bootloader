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
for opt, binary in (("-Os", "boot"), ("-O2", "speed")):
    m.boot = Path(f"build/{binary}.bin").read_bytes()
    report[opt] = {}
    for name, right, target, kwargs in (
        ("boot", m.blank, m.A, {}),
        ("install", m.blank, m.B, dict(package=package, installed=signed)),
        ("rollback", (0x54524945).to_bytes(4, "little") + m.fail[4:], m.A, {}),
    ):
        row = {"scenario": name}
        m.run(stable, right, target, benchmark=row, **kwargs)
        report[opt][name] = row
print(json.dumps(report, indent=2))
Path("build/benchmark.json").write_text(json.dumps(report, indent=2) + "\n")
