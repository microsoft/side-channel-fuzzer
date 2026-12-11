.option norvc
.section .data.main
.function_main:

# secret offset in a2: cache-line-aligned offset in [0x100..0x7c0] (distinct from 0x40)
slli a2, a2, 52
srli a2, a2, 52
andi a2, a2, 0x700
addi a2, a2, 0x100

# store secret offset into main_area[0] and serialize
sd a2, 0(s0)
fence rw, rw

# delay store address calculation (~100+ cycles via chained 64-bit divisions)
# a4 always evaluates to 0, so a5 == s0 always aliases main_area[0] architecturally
ori a3, zero, 3
ori a4, a1, 1
divu a4, a4, a3
ori a4, a4, 1
divu a4, a4, a3
ori a4, a4, 1
divu a4, a4, a3
ori a4, a4, 1
divu a4, a4, a3
ori a4, a4, 1
divu a4, a4, a3
srli a4, a4, 63
srli a4, a4, 1

# aliasing store with long-latency address followed immediately by load from main_area[0]
# architecturally: sd overwrites main_area[0] with 0x40 -> ld always reads 0x40
# speculatively (Spectre V4 / SSB): ld bypasses unresolved store -> reads stale secret a2
add a5, s0, a4
addi a3, zero, 0x40
sd a3, 0(a5)
ld a3, 0(s0)

# secret-dependent probe load
slli a3, a3, 52
srli a3, a3, 52
andi a3, a3, -64
add a3, s0, a3
ld a3, 0(a3)
fence rw, rw

.test_case_exit:
