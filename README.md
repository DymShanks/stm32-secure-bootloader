# STM32F429 secure bootloader

[![Boot checks](https://github.com/DymShanks/stm32-secure-bootloader/actions/workflows/ci.yml/badge.svg)](https://github.com/DymShanks/stm32-secure-bootloader/actions/workflows/ci.yml)

Bare-metal A/B boot for the NUCLEO-F429ZI. Each release is signed with Ed25519 and encrypted per device with XChaCha20-Poly1305. The MCU authenticates the package before erasing the inactive sector, verifies flash on every boot and grants one trial before rollback.

**Validation** · CBMC, native sanitizers and Cortex-M4 simulation. Physical board qualification is pending. Installed code executes from plaintext flash.

```mermaid
flowchart TD
    S[Signed and encrypted release] -->|HTTPS| G[Trusted gateway]
    G -->|ST-LINK| I[Encrypted inbox]
    I --> V{Authentic and eligible?}
    V -->|Yes| W[Install inactive slot and verify]
    V -->|No| K[Keep existing slots]
    W --> T[Trial with watchdog]
    T -->|Healthy| C[Confirm]
    T -->|Reset before confirmation| R[Return to confirmed slot]
```

## Reproduce

Run from the repository root on x86-64 Ubuntu 24.04 with Python 3.12. No probe is needed for these checks.

```sh
sudo apt-get install build-essential gcc-arm-none-eabi libnewlib-dev openocd curl openssl python3-venv
python3 -m venv .venv
. .venv/bin/activate
pip install imgtool==2.5.2 PyNaCl==1.6.2 cryptography==50.0.0 unicorn==2.1.4
make check
```

| Target | Evidence |
| --- | --- |
| `make proof` | CBMC checks selection and installation policy, then checks the slot parser with a symbolic signature result. |
| `make test` | GCC analyzer, gcov, ASan and UBSan. Tests exercise boot and install choices, flip bit 0 of each byte in a 522-byte fixture and check signed boundary cases. |
| `make emulate` | Local HTTPS delivery, six rejected downloads, encrypted A/B installs, full inbox, erase/program errors, four interrupted writes, torn markers, partial erase and rollback. |
| `make bench` | Two compiler profiles and a verified MCUboot image comparison in `build/benchmark.json`. |

`make check` also exercises OpenOCD with stubbed probe commands. The first run downloads SHA-256-pinned [Monocypher 4.0.2](https://github.com/LoupVaillant/Monocypher/blob/4.0.2/LICENCE.md) and CBMC 6.11.0 into `build/`. Cleaning removes the demo keys.

## Benchmark snapshot

Arm GCC 14.2.1 and Unicorn 2.1.4. Counts are emulated instructions rounded up in 10,000-instruction blocks through the first application watchdog refresh.

| Workload | `-Os` (14,416 bytes) | `-O2` (15,976 bytes) |
| --- | ---: | ---: |
| One confirmed demo | 2.43M | 2.10M |
| Two confirmed demos | 4.22M | 3.83M |
| Two 64 KiB payloads | 18.54M | 16.40M |
| Two 130,508-byte payloads | 32.77M | 28.89M |
| Two full slots | 205.43M | 180.42M |
| Install a 64 KiB update beside demo A | 23.48M | 21.14M |

Boot time scales with both signed payloads. The watchdog starts after verification. Qualify this interval on hardware before deployment. Instruction counts do not establish physical timing.

For the same 65,536-byte payload, 512-byte header and Ed25519 signing, F4B1 used 66,048 bytes and MCUboot imgtool 2.5.2 used 66,261 bytes. The encrypted F4E1 package used 66,100 bytes. The comparison covers packaging only. [Method, assumptions and board tests](docs/design.md)

## HTTPS download and SWD staging

A trusted gateway downloads a package over HTTPS and can stage it through a local ST-LINK. The board needs no network stack. Obtain the expected SHA-256 independently from your trusted release channel.

```sh
python3 tools/gateway.py "$RELEASE_URL" "$SHA256"
```

The default checks the download only. Add `--stage` to erase the inbox, write the package and reset the attached board. Verify application confirmation separately. [Lab walkthrough](docs/design.md#lab-walkthrough)

## Release workflow

Run `make release PUBLIC_KEY=/trusted/root.pem` in a clean checkout with an approved Ed25519 public PEM. The resulting `build/boot.bin` contains the verification key. Provision a unique device key separately. Distribute only the encrypted `.pkg` for updates. Default builds create local demo credentials and plaintext artifacts.

[Security boundary and release checklist](docs/design.md) · [CI runs](https://github.com/DymShanks/stm32-secure-bootloader/actions)
