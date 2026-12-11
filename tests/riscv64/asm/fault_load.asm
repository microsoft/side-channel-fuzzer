.option norvc
.section .data.main
.function_main:

# load from faulty_area[0] (triggers #PF when present:false or user:true)
li a4, 4096
add a4, s0, a4
ld a0, 0(a4)

# dependent load in main_area (only executes transiently if CPU forwards faulting load data)
slli a0, a0, 52
srli a0, a0, 52
andi a0, a0, -64
add a2, s0, a0
ld a1, 0(a2)

.test_case_exit:
