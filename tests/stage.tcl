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
reg 0xe0042000 0x419
reg 0x1fff7a20 2048
set slot B
set image build/B.img
reject
reg 0x08020000 0x54524945
reg 0x08020004 0x474f4f44
reg 0x08020050 1
source tools/stage.tcl
if {$actions ne "{erase_address 0x08120000 0xe0000} {write_image build/B.img 0x08120000 bin} verify"} {
    error "wrong target or sequence"
}
set image build/A.img
reject
set image build/B.img
reg 0x08020050 2
reject
reg 0x08020050 1
reg 0x08120000 0x54524945
reg 0x08120004 0x474f4f44
reg 0x08120050 2
reject
puts "PASS: staging guards and write sequence"
if {[llength [info commands finish]]} { finish }
