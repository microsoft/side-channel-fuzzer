.option norvc
.section .data.main

.function_0:
    jal .function_1
.bb_0_1:
    addi a0, a0, 1
    j .bb_0_exit
.bb_0_exit:
    .macro.measurement_end: nop; nop; nop
    j .test_case_exit

.function_1:
    addi a0, a0, 2
    ret

.test_case_exit:
