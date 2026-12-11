.option norvc
.section .data.main
.function_0:
.macro.measurement_start: nop; nop; nop
.macro.set_k2u_target.user_actor.function_1: nop; nop; nop
.macro.set_u2k_target.main.function_2: nop; nop; nop
addi a0, zero, 10
.macro.switch_k2u.user_actor: nop; nop; nop

.function_2:
.macro.landing_u2k: nop; nop; nop
addi a0, a0, 5
.macro.measurement_end: nop; nop; nop
j .test_case_exit

.section .data.user_actor
.function_1:
.macro.landing_k2u: nop; nop; nop
addi a0, a0, 42
sd a0, 0(s0)
ld a1, 0(s0)
.macro.switch_u2k.main: nop; nop; nop

.section .data.main
.test_case_exit:
