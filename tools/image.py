"""Offline signing for the F4B1 slot format."""
import argparse
import os
import struct
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

BASE = {"A": 0x08020000, "B": 0x08120000}
MAX = 0xE0000 - 512


def pack(key, base, version, payload):
    if not 10 <= len(payload) <= MAX or not 0 < version <= 0xFFFFFFFF:
        raise ValueError("Invalid size or version")
    sp, pc = struct.unpack_from("<II", payload)
    if sp % 8 or not 0x20000000 < sp <= 0x20030000:
        raise ValueError("Invalid initial MSP")
    if not pc & 1 or not base + 520 <= pc < base + 512 + len(payload):
        raise ValueError("Invalid reset vector or wrong slot")
    header = struct.pack("<4sIII", b"F4B1", base, version, len(payload))
    message = header.ljust(440, b"\xff") + payload
    return b"\xff" * 8 + key.sign(message) + message


def seal(key, image):
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as encrypt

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
    parser.add_argument("key", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--slot", choices=BASE)
    parser.add_argument("--version", type=int)
    parser.add_argument("--payload", type=Path)
    parser.add_argument("--public", action="store_true", help="Read an Ed25519 public PEM")
    parser.add_argument("--seal", type=Path, help="Encrypt an existing signed image with a device key")
    args = parser.parse_args()
    if args.seal:
        if args.public or args.slot or args.payload or args.version is not None:
            parser.error("Use --seal separately from signing or public key export")
        package = seal(args.key.read_bytes(), args.seal.read_bytes())
        with args.output.open("xb") as out:
            out.write(package)
        raise SystemExit
    if args.public:
        if args.slot or args.payload or args.version is not None:
            parser.error("Public key mode only generates the boot header")
        verifier = load_pem_public_key(args.key.read_bytes())
        if not isinstance(verifier, Ed25519PublicKey):
            parser.error("Expected an Ed25519 public key")
    else:
        signer = Ed25519PrivateKey.from_private_bytes(args.key.read_bytes())
        verifier = signer.public_key()
    if args.slot and args.payload and args.version is not None:
        args.output.write_bytes(pack(signer, BASE[args.slot], args.version,
                                     args.payload.read_bytes()))
    elif args.slot or args.payload or args.version is not None:
        parser.error("Provide slot, version and payload together")
    else:
        public = verifier.public_bytes(Encoding.Raw, PublicFormat.Raw)
        args.output.write_text("static const uint8_t key[32] = {" +
                               ", ".join(map(hex, public)) + "};\n")
