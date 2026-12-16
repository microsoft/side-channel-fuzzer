.option norvc
.section .data.main
.function_main:

# reduce entropy of a0 to cache-line-aligned offsets in main_area [0..0xfc0]
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64

# compute runtime addresses of .l1 (+88) and .l2 (+100) relative to .pc_base (all 4B insns)
.pc_base:
auipc a4, 0
addi a5, a4, 88
addi a4, a4, 100

# delay indirect jump target computation via long dependency chain on a1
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

# branchless target select:
# (a1 & 192) != 0 (75%): a4 = .l1 (trains BTB to predict .l1)
# (a1 & 192) == 0 (25%): a4 = .l2 (BTB mispredicts .l1 -> transient load)
andi a1, a1, 192
sltu a1, zero, a1
sub a1, zero, a1
xor a3, a4, a5
and a3, a3, a1
xor a4, a4, a3

# Spectre V2 (indirect branch / BTB misprediction)
jr a4

.l0:
fence rw, rw
.l1:
    add a2, s0, a0
    ld a0, 0(a2)
    j .l2
.l2:
fence rw, rw

# clear code addresses so architectural comparison does not depend on code base layout
addi a4, zero, 0
addi a5, zero, 0
addi a3, zero, 0

.test_case_exit:
