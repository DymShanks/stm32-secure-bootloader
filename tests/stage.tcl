# Stub OpenOCD commands. Any unexpected erase aborts this test.
if {[llength [info commands shutdown]]} { rename shutdown finish }
proc init {} {}
proc reset {mode} {}
proc shutdown {} {}
proc mrw {addr} {
    global registers
    if {[info exists registers([expr {0 + $addr}])]} { return $registers([expr {0 + $addr}]) }
    return 0xffffffff
}
proc mrh {addr} { return [mrw $addr] }
proc flash {cmd args} {
    global actions
    lappend actions [list $cmd {*}$args]
}
proc verify_image {args} { global actions; lappend actions verify }
proc reg {addr v} { global registers; set registers([expr {0 + $addr}]) $v }
proc reject {} {
    global actions
    set actions {}
    if {![catch {uplevel #0 {source tools/stage.tcl}}] || [llength $actions]} {
        error "unsafe staging"
    }
}
set image build/B.pkg
reject
reg 0xe0042000 0x419
reg 0x1fff7a20 2048
reg 0x1fff7a22 1024
reject
reg 0x1fff7a20 0
reg 0x1fff7a22 2048
set image build/B.img
reject
set image build/B.pkg
source tools/stage.tcl
if {$actions ne "{erase_address 0x08100000 0x20000} {write_image build/B.pkg 0x08100000 bin} verify"} {
    error "wrong target or sequence"
}
puts "PASS: staging guards and write sequence"
if {[llength [info commands finish]]} { finish }
