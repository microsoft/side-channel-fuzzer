.option norvc
.section .data.main

.function_0:
.bb_0:

fence.i  # instrumentation

  # line with a comment

add a0, a1, a2  # register operands
slli a3, a3, 51
srli a3, a3, 51
andi a3, a3, -8
add a3, a3, s0  # instrumentation
ld a4, 0(a3)  # memory operand

bne a0, a1, .bb_main.1
  .bb_main.1:
    sub a1, a2, a3  # indentation
    addi a0, a0, 16
    ld a2, 0(s0)  # extra spaces

.test_case_exit:
