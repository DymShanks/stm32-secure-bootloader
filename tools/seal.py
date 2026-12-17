"""Wrap an already signed F4B1 image for one device."""
import argparse
import os
import struct
from pathlib import Path

from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as encrypt


def seal(key, image):
    if len(key) != 32 or key in (bytes(32), b"\xff" * 32):
        raise ValueError("Expected a provisioned 32-byte device key")
    if not 522 <= len(image) <= 131072 - 52:
        raise ValueError("Image does not fit the staging area")
    if image[:8] != b"\xff" * 8 or image[72:76] != b"F4B1":
        raise ValueError("Expected a fresh F4B1 image")
    nonce = os.urandom(24)
    header = struct.pack("<4sI", b"F4E1", len(image))
    return b"\xff" * 4 + header + nonce + encrypt(image, header, nonce, key)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("device_key", "image", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with args.output.open("xb") as out:
        out.write(seal(args.device_key.read_bytes(), args.image.read_bytes()))
