.intel_syntax noprefix
.section .data.main

# rax is either zero or 64, depending on a single bit of the input
and rax, 0b1000000

# skip the chain for one of the two values
cmp rax, 0
je .l1

.l0:
# a chain of dependent additions; it takes at least a cycle per instruction on any CPU
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax
add rbx, rax

.l1:

.test_case_exit:
