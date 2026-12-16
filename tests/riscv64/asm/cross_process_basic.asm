.option norvc
.section .data.main
.function_0:
.macro.measurement_start: nop; nop; nop
.macro.set_k2u_target.user_2.function_2: nop; nop; nop
.macro.set_u2k_target.main.function_3: nop; nop; nop
addi a0, zero, 10
.macro.switch_k2u.user_2: nop; nop; nop

.function_3:
.macro.landing_u2k.a: nop; nop; nop
.macro.set_k2u_target.user_1.function_1: nop; nop; nop
.macro.set_u2k_target.main.function_4: nop; nop; nop
.macro.switch_k2u.user_1: nop; nop; nop

.function_4:
.macro.landing_u2k.b: nop; nop; nop
addi a0, a0, 3
.macro.measurement_end: nop; nop; nop
j .test_case_exit

.section .data.user_1
.function_1:
.macro.landing_k2u.a: nop; nop; nop
addi a0, a0, 20
sd a0, 0(s0)
ld a1, 0(s0)
.macro.switch_u2k.main.a: nop; nop; nop

.section .data.user_2
.function_2:
.macro.landing_k2u.b: nop; nop; nop
addi a0, a0, 100
sd a0, 0(s0)
ld a2, 0(s0)
.macro.switch_u2k.main.b: nop; nop; nop

.section .data.main
.test_case_exit:
