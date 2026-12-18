"""Pull one pinned encrypted release on a trusted, probe-attached gateway."""
import argparse
import hashlib
import http.client
import ssl
import struct
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit


def fetch(url, digest, cafile=None):
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username is not None or u.fragment:
        raise ValueError("Expected an HTTPS release URL without credentials or fragment")
    context = ssl.create_default_context(cafile=cafile)
    conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=15, context=context)
    try:
        conn.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""))
        with conn.getresponse() as reply:
            if reply.status != 200 or reply.getheader("Transfer-Encoding"):
                raise ValueError("Expected a fixed-length 200 response")
            size = int(reply.getheader("Content-Length", "0"))
            if not 574 <= size <= 131072:
                raise ValueError("Invalid package size")
            data = reply.read(size)
    finally:
        conn.close()
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest.lower():
        raise ValueError("Incomplete transfer or release digest mismatch")
    if data[:12] != struct.pack("<I4sI", 0xffffffff, b"F4E1", size - 52):
        raise ValueError("Invalid encrypted envelope")
    return data


def stage(data):
    script = Path(__file__).resolve().with_name("stage.tcl")
    with tempfile.TemporaryDirectory() as work:
        Path(work, "update.pkg").write_bytes(data)
        subprocess.run(["openocd", "-f", "board/st_nucleo_f4.cfg", "-c",
                        "set image update.pkg", "-f", str(script)], cwd=work,
                       check=True, timeout=120)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("sha256", help="Digest from an independent trusted release channel")
    parser.add_argument("--ca", help="Optional private CA certificate")
    parser.add_argument("--stage", action="store_true", help="Erase inbox, write and reset via SWD")
    args = parser.parse_args()
    data = fetch(args.url, args.sha256, args.ca)
    print(f"Verified download ({len(data)} bytes)")
    if args.stage:
        stage(data)
        print("Staged. Check the device for application confirmation.")
