.section .text.init
.globl _start
_start:
    li sp, 0x80020000
    li t0, 0x8001e000
    li t1, 0xa5a5a5a5
fill:
    sw t1, 0(t0)
    addi t0, t0, 4
    bltu t0, sp, fill
    call main
    mv s0, a0
    li t0, 0x8001e000
    li t1, 0xa5a5a5a5
scan:
    bgeu t0, sp, scanned
    lw t2, 0(t0)
    bne t2, t1, scanned
    addi t0, t0, 4
    j scan
scanned:
    sub t0, sp, t0
    li t1, 28
    li t4, 0x10000000
display:
    srl t2, t0, t1
    andi t2, t2, 15
    addi t3, t2, -10
    bltz t3, digit
    addi t2, t2, 39
digit:
    addi t2, t2, 48
    sb t2, 0(t4)
    addi t1, t1, -4
    bgez t1, display
    li t2, 10
    sb t2, 0(t4)
    beqz s0, pass
    slli a0, s0, 16
    li t0, 0x3333
    or a0, a0, t0
    j done
pass:
    li a0, 0x5555
done:
    li t0, 0x100000
    sw a0, 0(t0)
    j .
