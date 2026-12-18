.section .data.main
.function_main_0:
    mov x0, #0x11
    str x0, [x20, #0x100]
    .macro.switch.actor2.function_a2_0:

# entered from actor2: the load must read main's data area
.macro.fault_handler:
    ldr x1, [x20, #0x100]
    nop

.section .data.actor2
.function_a2_0:
    mov x2, #0x22
    str x2, [x20, #0x100]
    udf #0

.section .data.main
.test_case_exit:
