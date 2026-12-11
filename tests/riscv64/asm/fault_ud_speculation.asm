.option norvc
.section .data.main
.function_main:

# prepare valid secret-dependent address in main_area
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64
add a2, s0, a0

# 32-bit unimp (csrrw x0, cycle, x0): triggers Illegal Instruction exception (#UD)
.long 0xc0001073

# architecturally unreachable; executes transiently if CPU issues loads past #UD
ld a1, 0(a2)

.test_case_exit:
