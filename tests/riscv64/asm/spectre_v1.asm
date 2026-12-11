.option norvc
.section .data.main
.function_main:

# reduce entropy of a0 to cache-line-aligned offsets in main_area [0..0xfc0]
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64

# delay conditional branch resolution via a long dependency chain on a1
# multiplying by an odd constant (3) is bijective mod 2^64, preserving entropy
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

# reduce entropy of a1 to 2 bits (75% not-taken trains BPU, 25% taken triggers misprediction)
andi a1, a1, 192

# speculative branch (Spectre v1)
beq a1, zero, .l1

.l0:
    add a2, s0, a0
    ld a0, 0(a2)
    j .l2
.l1:
.l2:

.test_case_exit:
