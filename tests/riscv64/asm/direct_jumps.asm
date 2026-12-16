.option norvc
.section .data.main
.function_main:

li a0, 1
j .l1
.l0:
li a0, 2
.l1:
addi a0, a0, 3

.test_case_exit:
