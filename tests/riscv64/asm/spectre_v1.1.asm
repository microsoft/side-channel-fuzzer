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

# 2-bit mask: 75% not-taken trains BPU, 25% taken triggers misprediction
andi a1, a1, 192

# Spectre V1.1 (speculative store-to-load forwarding)
beq a1, zero, .l1

.l0:
    sd a0, 0(s0)
    ld a3, 0(s0)
    add a2, s0, a3
    ld a1, 0(a2)
    j .l2
.l1:
.l2:
fence rw, rw

.test_case_exit:
