# STM32F429 secure bootloader

A small, freestanding Cortex-M4 bootloader for the **NUCLEO-F429ZI**. It verifies Ed25519 signatures directly in flash, tries a newer image once, and falls back to the last valid confirmed release after an unsuccessful trial. Both applications execute in place. No bank swap, image copy, heap or RTOS is required.

**Validation status** · Host tests and Cortex-M4 emulation passed. Physical board validation is pending. Updates use a trusted ST-LINK/SWD service connection. This is a reference implementation for integration and review.

```mermaid
flowchart TD
    S[Offline signer] -->|Signed slot image| U[OpenOCD via ST-LINK]
    U -->|Inactive slot only| F[Dual-bank flash]
    R[Reset] --> V[Verify signatures and vectors]
    F --> V
    V --> D{Newer trial available?}
    D -->|Yes| T[Record attempt and read back]
    T -->|Success| N[Watchdog and trial app]
    N -->|Health check passes| C[Confirm in flash]
    N -->|Crash or timeout| R
    D -->|No| K{Valid confirmed image?}
    T -->|Write failure| K
    K -->|Yes| A[Watchdog and confirmed app]
    K -->|No| H[Halt for service]
```

## Build and test

On Ubuntu with Python 3.10+ and GNU Make, run the following from the repository root.

```sh
sudo apt-get install build-essential gcc-arm-none-eabi libnewlib-dev openocd curl openssl python3-venv
python3 -m venv .venv
. .venv/bin/activate
pip install cryptography unicorn==2.1.4
make test
make emulate
openocd -f tests/stage.tcl
```

The first build downloads [Monocypher 4.0.2](https://github.com/LoupVaillant/Monocypher/tree/4.0.2) and checks its archive SHA-256 before extraction. See its [licence](https://github.com/LoupVaillant/Monocypher/blob/4.0.2/LICENCE.md). The default build generates a random development key in `build/dev.key`. **Cleaning the build deletes this key** and the next build produces a different trust root. Keep keys out of Git.

| Command | Evidence |
| --- | --- |
| `make test` | Native C under ASan and UBSan. Exercises 25 slot combinations, marker write failures, 522 single-byte mutations, wrong keys, maximum payload and malformed vectors. |
| `make emulate` | Builds the target binaries and executes ten reset scenarios in Unicorn, including a failed B trial, fallback to A, successful B confirmation and later corruption. |
| `openocd -f tests/stage.tcl` | Exercises the actual staging script with stubbed probe commands. Checks slot, version, erase range and operation order. |

The boot binary measured **11,392 bytes** with Arm GNU GCC 14.2.1 at `-Os`. The linker rejects writable static storage. Stack usage and boot latency require measurement on hardware.

## Board walkthrough

Use a spare 2 MiB F429ZI at 3.3 V with normal bank mapping, software-start IWDG and boot from main flash. The following commands **erase flash**. Back up the board first. Start with both slots blank. Use the same key throughout.

1. Provision the bootloader and A v1 on a blank device. Expect green LD1. Confirm the two marker words at `0x08020000` are `0x54524945` and `0x474f4f44` before continuing.

   ```sh
   openocd -f board/st_nucleo_f4.cfg -c 'init; reset halt; program build/boot.bin verify 0x08000000; program build/A.img verify 0x08020000; reset run; shutdown'
   ```

2. Stage a deliberately failing B v2. Expect blue LD2, then green LD1 after the independent watchdog resets the MCU. Disconnect any debugger that freezes the IWDG. The timeout is roughly 33 seconds at 32 kHz LSI.

   ```sh
   openocd -f board/st_nucleo_f4.cfg -c 'set slot B; set image build/fail.img' -f tools/stage.tcl
   ```

3. Replace the rejected image with healthy B v2. Expect LD2 to stay on across a power cycle. For the next update, run `make A_VERSION=3` and stage `build/A.img` with `set slot A`.

   ```sh
   openocd -f board/st_nucleo_f4.cfg -c 'set slot B; set image build/B.img' -f tools/stage.tcl
   ```

[Image format, integration and security limits](docs/design.md) · [CI runs](https://github.com/DymShanks/stm32-secure-bootloader/actions)
