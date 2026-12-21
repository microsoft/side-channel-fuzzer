.section .data.main
.function_main:

# x0 is either zero or 64, depending on a single bit of the input
and x0, x0, #0b1000000

# skip the chain for one of the two values
cmp x0, #0
b.eq .l1

.l0:
# a chain of dependent additions; it takes at least a cycle per instruction on any CPU
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0
add x1, x1, x0

.l1:

.test_case_exit:
