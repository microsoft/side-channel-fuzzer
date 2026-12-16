.option norvc
.section .data.main
.function_main:

ld a0, 0(s0)
ld a1, 8(s0)
sd a2, 16(s0)
ld a3, 16(s0)

.test_case_exit:
