.option norvc
.section .data.main
.function_main:

# reduce entropy of a0 to cache-line-aligned offsets in main_area [0..0xfc0]
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64

# delay conditional branch resolution via a long dependency chain on a1
addi a3, zero, 3
mul a1, a1, a3
mul a1, a1, a3
mul a1, a1, a3
mul a1, a1, a3
mul a1, a1, a3
mul a1, a1, a3
mul a1, a1, a3
mul a1, a1, a3
mul a1, a1, a3
mul a1, a1, a3

# 2-bit mask: 75% not-taken trains both branches, 25% taken triggers nested misprediction
andi a1, a1, 192

# Spectre V1 nested (depth-2 conditional branch misprediction)
beq a1, zero, .l1
.l_inner:
beq a1, zero, .l1

.l0:
    add a2, s0, a0
    ld a0, 0(a2)
    j .l2
.l1:
.l2:
fence rw, rw

.test_case_exit:
