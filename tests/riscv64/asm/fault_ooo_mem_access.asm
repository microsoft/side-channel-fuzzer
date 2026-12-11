.option norvc
.section .data.main
.function_main:

# prepare ready secret-dependent address in main_area [0..0xfc0]
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64
add a2, s0, a0

# delay faulting load address (faulty_area[0] = s0 + 4096) via long dependency chain
ori a3, zero, 3
ori a4, a1, 1
divu a4, a4, a3
ori a4, a4, 1
divu a4, a4, a3
ori a4, a4, 1
divu a4, a4, a3
srli a4, a4, 63
srli a4, a4, 1
li a5, 4096
add a4, a4, a5
add a4, s0, a4

# faulting load (when present:false or user:true)
ld a5, 0(a4)

# independent load after faulting load (tests Delayed Exception Handling / OoO #PF)
ld a1, 0(a2)

.test_case_exit:
