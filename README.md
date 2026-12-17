# STM32F429 secure bootloader

A freestanding Cortex-M4 bootloader for the **NUCLEO-F429ZI** with encrypted update packages, signed A/B images and watchdog rollback. The bootloader verifies Ed25519 signatures on every boot. A new image gets one trial to pass its health check and confirm itself.

**Release status** · Host tests and Cortex-M4 emulation passed. Hardware qualification is pending. The update package is confidential in transit and in the staging area. Installed firmware executes from plaintext flash. The service interface uses trusted ST-LINK/SWD access.

```mermaid
flowchart TD
    S[Offline Ed25519 signer] --> E[Encrypt for one device]
    E -->|F4E1 package| I[128 KiB staging area]
    I --> V[Authenticate and decrypt into SRAM]
    V --> D{Signature, slot and version valid?}
    D -->|No| K[Keep existing slots]
    D -->|Yes| W[Consume package and install inactive image]
    W --> B[Verify flash and select image]
    K --> B
    B --> T[Trial with watchdog]
    T -->|Health check passes| C[Confirm]
    T -->|Reset before confirmation| R[Boot previous confirmed image]
```

## Build and verify

On Ubuntu with Python 3.10+ run these commands from the repository root.

```sh
sudo apt-get install build-essential gcc-arm-none-eabi libnewlib-dev openocd curl openssl python3-venv
python3 -m venv .venv
. .venv/bin/activate
pip install PyNaCl==1.6.2 cryptography unicorn==2.1.4
make test
make emulate
openocd -f tests/stage.tcl
```

| Check | Coverage |
| --- | --- |
| Native C with ASan and UBSan | 25 boot choices, marker write failures, 522 single-byte mutations, invalid vectors, signature and size checks |
| Cortex-M4 in Unicorn | Both installation directions, full inbox, power cuts at four write boundaries, rollback, tampering, stale versions, wrong key and workspace clearing |
| OpenOCD with stubbed probe commands | Rejects plaintext and wrong device geometry, verifies staging address and operation order |
| Public-key release build | Cross-compiles without generating signing or device secrets |

The build verifies the archive SHA-256 for [Monocypher 4.0.2](https://github.com/LoupVaillant/Monocypher/tree/4.0.2) before extraction. See its [licence](https://github.com/LoupVaillant/Monocypher/blob/4.0.2/LICENCE.md). Arm GCC 14.2.1 at `-Os` produced **14,280 bytes** of boot code. The installer reserves 128 KiB of main SRAM and leaves 64 KiB for the stack. No heap is used.

## Lab walkthrough

Use a blank, spare 2 MiB F429ZI at 3.3 V with normal bank mapping, software-start IWDG and boot from main flash. These commands **erase flash**. Back up existing equipment before use. Run `make emulate` first. Keep the generated lab keys throughout the experiment. `make clean` deletes them.

1. Provision the bootloader, 32-byte lab device key and initial signed A v1 over trusted SWD. Expect green LD1. Verify marker words 0x54524945 and 0x474f4f44 at 0x08020000 before continuing.

   ```sh
   openocd -f board/st_nucleo_f4.cfg -c 'init; reset halt; program build/boot.bin verify 0x08000000; program build/device.key verify 0x08010000; program build/A.img verify 0x08020000; reset run; shutdown'
   ```

2. Stage a deliberately failing encrypted B v2. Expect blue LD2 followed by green LD1 after the watchdog resets the MCU. Disconnect debuggers that freeze IWDG. Timeout is roughly 33 seconds at 32 kHz LSI.

   ```sh
   openocd -f board/st_nucleo_f4.cfg -c 'set image build/fail.pkg' -f tools/stage.tcl
   ```

3. Stage healthy B v2. Expect LD2 to stay on across a power cycle. To return to A, run `make A_VERSION=3` and stage `build/A.pkg`. OpenOCD verifies only the inbox transfer. Confirm the running version and health markers separately.

   ```sh
   openocd -f board/st_nucleo_f4.cfg -c 'set image build/B.pkg' -f tools/stage.tcl
   ```

## Release workflow

Run `make release PUBLIC_KEY=/trusted/root.pem` in a clean checkout with an approved Ed25519 public PEM. The resulting `build/boot.bin` contains the verification key. Provision a unique device key separately. Distribute only the encrypted `.pkg` for updates. Default builds create local demo credentials and plaintext artifacts.

[Security boundary and release checklist](docs/design.md) · [CI runs](https://github.com/DymShanks/stm32-secure-bootloader/actions)
