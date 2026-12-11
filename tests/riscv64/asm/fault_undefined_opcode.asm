.option norvc
.section .data.main
.function_main:

# 32-bit unimp (csrrw x0, cycle, x0): single 4-byte illegal instruction in RV64
.long 0xc0001073

.test_case_exit:
