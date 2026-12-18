.section .data.main
brk #0x20
and x0, x0, #0b111111000000
ldr x1, [x20, x0]
.test_case_exit:
