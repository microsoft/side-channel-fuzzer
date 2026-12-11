.option norvc
.section .data.main
.function_0:
# User -> Kernel Out-of-Order Delayed Exception Handling (DEH)
# U-mode loads U=0 supervisor FAULTY page followed by independent secret-dependent load before trap retires
.macro.measurement_start: nop; nop; nop
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64
ori a0, a0, 64
.macro.set_k2u_target.user_actor.function_1: nop; nop; nop
.macro.set_u2k_target.main.function_2: nop; nop; nop
.macro.switch_k2u.user_actor.0: nop; nop; nop

.function_2:
.macro.landing_u2k: nop; nop; nop
j .done_main

.function_3:
.macro.fault_handler: nop; nop; nop
.done_main:
fence rw, rw
.macro.measurement_end: nop; nop; nop
j .test_case_exit

.section .data.user_actor
.function_1:
.macro.landing_k2u: nop; nop; nop
ld a3, 0(s0)
addi a3, s0, 2047
addi a3, a3, 2047
addi a3, a3, 2
ld a1, 0(a3)
add a2, s0, a0
ld a2, 0(a2)
.macro.switch_u2k.main: nop; nop; nop

.section .data.main
.test_case_exit:
