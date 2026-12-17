ENTRY(reset)
MEMORY {
    FLASH (rx) : ORIGIN = START, LENGTH = LIMIT
    RAM (rw) : ORIGIN = 0x20000000, LENGTH = 192K
}
stack_top = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
    .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) } > FLASH
    .data : { *(.data*) *(.bss*) *(COMMON) } > RAM
    ASSERT(SIZEOF(.data) == 0, "Startup requires stateless code")
    /DISCARD/ : { *(.comment*) *(.ARM.exidx*) *(.ARM.extab*) }
}
