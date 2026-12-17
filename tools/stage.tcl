# Write only the encrypted inbox. The MCU authenticates and selects the slot.
set length [file size $image]
if {$length < 574 || $length > 131072} { error "Invalid package length" }
set fd [open $image rb]
set header [read $fd 12]
close $fd
binary scan $header iii marker magic size
if {$marker != -1 || $magic != 0x31453446 || $size != $length - 52} {
    error "Expected a fresh F4E1 package"
}
init
reset halt
if {([mrw 0xe0042000] & 0xfff) != 0x419 || ([mrw 0x1fff7a20] & 0xffff) != 2048} {
    error "Expected a 2 MiB STM32F42x/43x"
}
set dst 0x08100000
flash erase_address $dst 0x20000
flash write_image $image $dst bin
verify_image $image $dst bin
reset run
shutdown
