# Source after interface/stlink.cfg and target/stm32f4x.cfg.
# Operator selects the inactive slot. Never infer it from an unverified version.
init
reset halt
if {([mrw 0xe0042000] & 0xfff) != 0x419 || ([mrw 0x1fff7a20] & 0xffff) != 2048} {
    error "Expected a 2 MiB STM32F42x/43x"
}
switch -- $slot {
    A { set dst 0x08020000; set keep 0x08120000 }
    B { set dst 0x08120000; set keep 0x08020000 }
    default { error "Select A or B" }
}
if {[mrw $keep] != 0x54524945 || [mrw [expr {$keep + 4}]] != 0x474f4f44} {
    error "Other slot has no confirmed image"
}
set version [mrw [expr {$keep + 80}]]
if {[mrw $dst] == 0x54524945 && [mrw [expr {$dst + 4}]] == 0x474f4f44 &&
    [mrw [expr {$dst + 80}]] >= $version} {
    error "Refusing to erase the newest confirmed image"
}
set fd [open $image rb]
set length [file size $image]
set header [read $fd 88]
close $fd
if {$length < 522 || $length > 0xe0000} { error "Invalid image length" }
binary scan $header ii@72iiii attempt confirm magic base release size
if {$attempt != -1 || $confirm != -1 || $magic != 0x31423446 ||
    $base != $dst || ($release & 0xffffffff) <= $version || $size != $length - 512} {
    error "Check slot, version and header"
}
flash erase_address $dst 0xe0000
flash write_image $image $dst bin
verify_image $image $dst bin
reset run
shutdown
