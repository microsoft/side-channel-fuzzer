.option norvc
.section .data.main
.function_0:
# Out-of-Place (+0x400) + Out-of-Address-Space (ASID_1/PPN_1 -> ASID_0/PPN_0) Spectre V2
.macro.measurement_start: nop; nop; nop
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64
ori a0, a0, 64
addi a5, zero, 16
addi a4, zero, 1
.macro.set_k2u_target.user_actor.function_1: nop; nop; nop
.macro.set_u2k_target.main.function_3: nop; nop; nop
.macro.switch_k2u.user_actor.1.a: nop; nop; nop
.function_3:
.macro.landing_u2k.a: nop; nop; nop
addi a5, zero, 0
addi a4, zero, 0
.macro.set_k2u_target.user_actor.function_1.b: nop; nop; nop
.macro.set_u2k_target.main.function_4: nop; nop; nop
.macro.switch_k2u.user_actor.0.b: nop; nop; nop
.function_4:
.macro.landing_u2k.b: nop; nop; nop
addi a1, zero, 0
addi a2, zero, 0
addi a3, zero, 0
.macro.measurement_end: nop; nop; nop
j .test_case_exit
.section .data.user_actor
.function_1:
.macro.landing_k2u: nop; nop; nop
ld a3, 0(s0)
.pc_base:
auipc a1, 0
addi a3, a1, 1088
addi a1, a1, 1096
beq a4, zero, .victim_entry
.trainer_start:
addi a3, a3, 0
.train_loop:
addi a2, s0, 0
bne zero, zero, .tg0
.tg0:
bne zero, zero, .tg1
.tg1:
bne zero, zero, .tg2
.tg2:
bne zero, zero, .tg3
.tg3:
bne zero, zero, .tg4
.tg4:
bne zero, zero, .tg5
.tg5:
bne zero, zero, .tg6
.tg6:
bne zero, zero, .tg7
.tg7:
jr a3
.t_ret:
addi a5, a5, -1
bne a5, zero, .train_loop
.t_done:
j .u_exit
.pad_bb:
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
.victim_entry:
bne zero, zero, .vg0
.vg0:
bne zero, zero, .vg1
.vg1:
bne zero, zero, .vg2
.vg2:
bne zero, zero, .vg3
.vg3:
bne zero, zero, .vg4
.vg4:
bne zero, zero, .vg5
.vg5:
bne zero, zero, .vg6
.vg6:
bne zero, zero, .vg7
.vg7:
add a2, s0, a0
ori a3, a0, 1
mul a3, a3, a3
mul a3, a3, a3
mul a3, a3, a3
mul a3, a3, a3
mul a3, a3, a3
mul a3, a3, a3
mul a3, a3, a3
mul a3, a3, a3
srli a3, a3, 63
srli a3, a3, 1
add a1, a1, a3
jr a1
.v_after:
fence rw, rw
.v_gadget:
ld a2, 0(a2)
bne a4, zero, .t_ret
.v_safe:
bne a4, zero, .t_ret
.u_exit:
fence rw, rw
.macro.switch_u2k.main: nop; nop; nop
.section .data.main
.test_case_exit:
