.option norvc
.section .data.main
.function_0:
# Out-of-Place Spectre V2 (BTB/iBTB aliasing at +0x400 stride within same address space)
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64
ori a0, a0, 64
addi a5, zero, 16
.pc_base:
auipc a4, 0
addi a3, a4, 1084
addi a4, a4, 1092
addi a1, a3, 0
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
jr a1
.t_ret:
addi a5, a5, -1
bne a5, zero, .train_loop
.t_done:
j .victim_entry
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
addi a5, zero, 0
addi a1, zero, 3
ori a3, a0, 1
mul a3, a3, a1
mul a3, a3, a1
mul a3, a3, a1
mul a3, a3, a1
mul a3, a3, a1
mul a3, a3, a1
mul a3, a3, a1
mul a3, a3, a1
mul a3, a3, a1
mul a3, a3, a1
srli a3, a3, 63
srli a3, a3, 1
add a4, a4, a3
jr a4
.v_after_jr:
fence rw, rw
.v_gadget:
ld a2, 0(a2)
bne a5, zero, .t_ret
.v_safe:
bne a5, zero, .t_ret
.v_exit:
fence rw, rw
addi a4, zero, 0
addi a3, zero, 0
addi a1, zero, 0
.test_case_exit:
