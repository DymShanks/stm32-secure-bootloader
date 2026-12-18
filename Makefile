.DEFAULT_GOAL := all
.DELETE_ON_ERROR:
M := build/Monocypher-4.0.2/src
CRYPTO := $(M)/monocypher.c $(M)/optional/monocypher-ed25519.c
FLAGS := -std=gnu11 -Wall -Wextra -Werror -Isrc -Ibuild -I$(M) -I$(M)/optional
ARM := arm-none-eabi-gcc $(ARM_INC) $(FLAGS) -mcpu=cortex-m4 -mthumb -Os -ffreestanding \
       -ffunction-sections -fdata-sections -nostdlib -Wl,--gc-sections
KEY ?= build/dev.key
DEVICE_KEY ?= build/device.key
A_VERSION ?= 1
B_VERSION ?= 2
.PHONY: all test emulate clean FORCE
all: build/boot.bin build/A.pkg build/B.pkg build/fail.pkg

build:
	mkdir -p $@

$(M)/monocypher.c: | build
	curl -fsSL --retry 3 https://codeload.github.com/LoupVaillant/Monocypher/tar.gz/refs/tags/4.0.2 -o build/crypto.tar.gz
	echo 'bc1ca30b1b2654e4e7daf2492c0d204200e55137f23fda6b7142fd7d523bd6b4  build/crypto.tar.gz' | sha256sum -c -
	tar xzf build/crypto.tar.gz -C build

$(M)/optional/monocypher-ed25519.c: $(M)/monocypher.c
	@test -f $@

build/dev.key build/device.key: | build
	umask 077 && openssl rand 32 > $@

build/public.h: $(or $(PUBLIC_KEY),$(KEY)) tools/image.py FORCE | build
	python3 tools/image.py $(if $(PUBLIC_KEY),--public) $< $@

.PHONY: release
release:
	@test -n "$(PUBLIC_KEY)" || { echo "Set PUBLIC_KEY to an Ed25519 public PEM"; exit 1; }
	$(MAKE) build/boot.bin

build/speed.elf: EXTRA=-O2
build/boot.elf build/speed.elf: src/boot.c src/stm32.c src/boot.h build/public.h $(CRYPTO) src/layout.ld
	$(ARM) $(EXTRA) -DTARGET_STM32 -Wl,--defsym=START=0x08000000,--defsym=LIMIT=0x10000 -Tsrc/layout.ld $(filter %.c,$^) -lgcc -o $@
	arm-none-eabi-size $@

build/A.elf: START=0x08020200
build/B.elf build/fail.elf: START=0x08120200
build/fail.elf: EXTRA=-DFAIL_TRIAL
build/A.elf build/B.elf build/fail.elf: src/demo.c src/stm32.c src/boot.h src/layout.ld | build
	$(ARM) $(EXTRA) -Wl,--defsym=START=$(START),--defsym=LIMIT=0xdfe00 -Tsrc/layout.ld $(filter %.c,$^) -lgcc -o $@

build/%.bin: build/%.elf
	arm-none-eabi-objcopy -O binary $< $@

build/%.img: build/%.bin $(KEY) tools/image.py FORCE
	python3 tools/image.py $(KEY) $@ --slot $(if $(filter A,$*),A,B) --version $(if $(filter A,$*),$(A_VERSION),$(B_VERSION)) --payload $<

.PRECIOUS: build/%.img
build/%.pkg: build/%.img $(DEVICE_KEY) tools/image.py FORCE
	rm -f $@.tmp
	python3 tools/image.py $(DEVICE_KEY) $@.tmp --seal $<
	mv $@.tmp $@

test: $(CRYPTO) | build
	$(CC) $(FLAGS) -fanalyzer -c src/boot.c -o build/analysis.o
	rm -f build/unit-*.gcda
	$(CC) $(FLAGS) --coverage -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie tests/unit.c src/boot.c $(CRYPTO) -o build/unit
	build/unit
	gcov -bn build/unit-boot.gcno

emulate: all
	python3 tests/emulate.py

clean:
	rm -rf build

VERIFY = build/cbmc/usr/bin/cbmc -Isrc -I$(M) -I$(M)/optional src/boot.c tests/proof.c --unwind 3 --unwinding-assertions --bounds-check --pointer-check --trace
.PHONY: proof
proof: $(CRYPTO) build/cbmc/usr/bin/cbmc
	$(VERIFY)
	$(VERIFY) --function parser

.PHONY: bench check
bench: all build/speed.elf
	arm-none-eabi-objcopy -O binary build/speed.elf build/speed.bin
	python3 tests/bench.py

check: test proof emulate bench
	openocd -f tests/stage.tcl

build/cbmc/usr/bin/cbmc: | build
	curl -fsSL --retry 3 https://github.com/diffblue/cbmc/releases/download/cbmc-6.11.0/ubuntu-22.04-cbmc-6.11.0-Linux.deb -o build/cbmc.deb
	echo 'de9fa1cc4cf51c493e708a1c7608b192ad4956717b684d9c4501e22fd22d88a0  build/cbmc.deb' | sha256sum -c -
	dpkg-deb -x build/cbmc.deb build/cbmc
