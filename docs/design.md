# Boot contract

## Flash layout

Addresses assume the standard, unswapped 2 MiB mapping in [RM0090, table 6](https://www.st.com/resource/en/reference_manual/DM00031020.pdf). Each slot starts on a 128 KiB sector boundary. Sector numbers are physical flash sectors.

| Bank | Sectors | Range inclusive | Owner |
| --- | --- | --- | --- |
| 1 | 0–4 | 0x08000000–0x0801FFFF | Bootloader and embedded public key |
| 1 | 5–11 | 0x08020000–0x080FFFFF | Slot A |
| 2 | 12–16 | 0x08100000–0x0811FFFF | Reserved |
| 2 | 17–23 | 0x08120000–0x081FFFFF | Slot B |

Each 896 KiB slot has a 512-byte header followed by at most 916,992 payload bytes. All integers are little-endian. The Ed25519 signature covers bytes 72 through the end of the declared payload, including the padding. Bytes outside the signed payload are never valid entry points.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0, 4 | 4 each | Attempt and confirmation markers, initially erased |
| 8 | 64 | Ed25519 signature |
| 72 | 4 | ASCII F4B1 |
| 76 | 4 | Physical slot base |
| 80 | 4 | Unsigned release number, 1 through 4294967295 |
| 84 | 4 | Payload length |
| 88 | 424 | Signed padding, signer fills with 0xFF |
| 512 | variable | Application vectors and code |

## Reset and persistence

```mermaid
stateDiagram-v2
    [*] --> Fresh: Signed image staged
    Fresh --> Tried: Program attempt before branch
    Tried --> Confirmed: Application health check
    Tried --> Rejected: Reset before confirmation
    Fresh --> Rejected: Torn attempt
    Confirmed --> Rejected: Signature fails
    Rejected --> Fresh: Erase and restage
```

The bootloader accepts only erased/erased or TRIED/GOOD pairs with a valid signature. A torn marker that does not exactly match an accepted pair disqualifies that slot. A trial must beat the highest valid confirmed version. Equal versions favor confirmed images, then A. A failed attempt write falls back to the confirmed image. With no usable slot, service must restore a valid image over SWD.

Updates leave the other bank intact. The staging script checks the part family, density, marker words, destination, length and version before erasing. It trusts the service operator and the current markers. Verify the running release is healthy and the destination is inactive before staging. Signature verification occurs on reset. A failed transfer may require a manual reset.

## Integrating an application

Link separately at 0x08020200 or 0x08120200. Set the initial stack to an 8-byte aligned top in main SRAM and use a Thumb reset handler within the image. Preserve VTOR in system initialization. The bootloader leaves the reset clock configuration intact, sets VTOR and MSP, and branches with the watchdog running. The demo uses only core exception vectors and enables no peripheral interrupts. Supply a full device vector table and C runtime for a real application.

For a custom B release with a lab key stored outside the checkout, use the same 32-byte Ed25519 seed to build the bootloader and sign the application.

```sh
make KEY=/secure/lab.key build/boot.bin
python3 tools/image.py /secure/lab.key build/release.img --slot B --version 42 --payload app-B.bin
```

Replace the LED latch check in `src/demo.c` with bounded startup diagnostics. Confirm once, after critical services are healthy. Use `program` before enabling flash caches or implement cache maintenance and interrupt coordination. Feed the watchdog only when the application is making progress. Once confirmed, later crashes alone do not trigger fallback.

## Security boundary and release gates

- Trust starts with the bootloader and its public key. Provision write protection for sectors 0–4 and review debug access, boot pins, option bytes and recovery procedures before deployment. The demo makes no irreversible option-byte changes. Locking debug can disable this service path.
- Signatures protect authenticity and integrity. Payloads remain readable. Writable markers provide crash recovery only. An attacker with flash access can replay a signed release or alter selection. A protected monotonic counter is required for enforced anti-rollback. Signed applications are privileged and must be trusted.
- The lab signer reads a raw private seed. For deployment, isolate signing, export only the public key to the build, separate keys by product, and plan revocation and recovery.
- Unicorn executes the linked Arm code with modeled status registers. It does not validate real erase behavior, voltage margins, brownouts, interrupt timing or watchdog expiry. The failed trial test supplies the next reset explicitly.
- Before release, measure stack high-water mark and verification time for two full slots, check watchdog timing across temperature, and cut power during erase, payload transfer and both marker writes. Confirm the previous image remains bootable. Check both update directions, recovery from two invalid slots and actual protection settings on reserved test hardware.
