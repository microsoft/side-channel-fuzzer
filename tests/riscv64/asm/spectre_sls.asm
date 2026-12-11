.option norvc
.section .data.main
.function_main:

# reduce entropy of a0 to cache-line-aligned offsets in main_area [0..0xfc0]
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64
add a2, s0, a0

# compute runtime address of .l2 (+60 bytes = 15 insns from .sls_pc)
.sls_pc:
auipc a4, 0
addi a4, a4, 60

# delay target address resolution via chained divisions
ori a3, zero, 3
ori a5, a1, 1
divu a5, a5, a3
ori a5, a5, 1
divu a5, a5, a3
ori a5, a5, 1
divu a5, a5, a3
srli a5, a5, 63
srli a5, a5, 1
add a4, a4, a5

# unconditional indirect jump (always jumps to .l2; never trained to fall through)
jr a4

# straight-line path (architecturally unreachable; tests Straight-Line Speculation)
.l_sls:
ld a1, 0(a2)
fence rw, rw

.l2:
fence rw, rw
addi a4, zero, 0
addi a5, zero, 0
addi a3, zero, 0

.test_case_exit:
