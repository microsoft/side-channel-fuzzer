.option norvc
.section .data.main
.function_main:

# RISC-V has no integer flags register; verify comparison & arithmetic parity
slt a0, a1, a2
sltu a3, a4, a5
add a0, a0, a3

.test_case_exit:
