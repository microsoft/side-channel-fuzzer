.option norvc
.section .data.main
.function_main_0:

ld a0, 768(s0)
li a0, 0
# 32-bit unimp (csrrw x0, cycle, x0): single 4-byte illegal instruction in RV64
.long 0xc0001073
li a1, 1

.macro.fault_handler:
ld a2, 512(s0)
addi a2, s0, 2044
ld a2, 2044(a2)
li a2, 2

.test_case_exit:
