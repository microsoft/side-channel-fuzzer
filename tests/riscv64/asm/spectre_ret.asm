.option norvc
.section .data.main
.function_main:

# reduce entropy of a0 to cache-line-aligned offsets in main_area [0..0xfc0]
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64
fence rw, rw

# push .unreachable onto the hardware Return Address Stack (RAS/RSB)
jal .function_1

.unreachable:
    # architecturally unreachable; executed transiently on RAS misprediction (Spectre V5)
    add a2, s0, a0
    ld a0, 0(a2)
    fence rw, rw

.function_1:
# compute runtime address of .function_2 (+68 bytes = 17 insns from .f1_pc)
.f1_pc:
auipc a4, 0
addi a4, a4, 68

# delay ra overwrite so ret speculates using RAS entry (.unreachable)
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
srli a1, a1, 63
srli a1, a1, 1
add ra, a4, a1
ret

.function_2:
ld a2, 64(s0)
fence rw, rw

# clear code pointers
addi a4, zero, 0
addi a3, zero, 0

.test_case_exit:
