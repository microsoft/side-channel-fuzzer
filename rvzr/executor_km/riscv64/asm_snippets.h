/// File: Building blocks for creating macros; RISC-V 64-bit version
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef _RISCV64_ASM_SNIPPETS_H_
#define _RISCV64_ASM_SNIPPETS_H_

#include "hardware_desc.h"
#include "measurement.h"
#include "registers.h"

/// ================================================================================================
/// State machine of the tracing process
/// ================================================================================================
#define SET_SR_STARTED()                                                                           \
    "andi " SCRATCH_REG1 ", " STATUS_REGISTER ", -256 \n"                                          \
    "ori  " STATUS_REGISTER ", " SCRATCH_REG1 ", " xstr(STATUS_STARTED) " \n"

#define SET_SR_ENDED()                                                                             \
    "andi " SCRATCH_REG1 ", " STATUS_REGISTER ", -256 \n"                                          \
    "ori  " STATUS_REGISTER ", " SCRATCH_REG1 ", " xstr(STATUS_ENDED) " \n"

// Branch to LABEL if STATUS_REGISTER[7:0] == STATUS_ENDED
#define BRANCH_IF_SR_ENDED(LABEL)                                                                  \
    "andi " SCRATCH_REG1 ", " STATUS_REGISTER ", 0xff \n"                                          \
    "li   " SCRATCH_REG2 ", " xstr(STATUS_ENDED) " \n"                                             \
    "beq  " SCRATCH_REG1 ", " SCRATCH_REG2 ", " LABEL " \n"

/// ================================================================================================
/// Shortcuts
/// ================================================================================================
#define SPEC_FENCE()      "fence rw, rw \n fence.i \n"
// Zicbom cbo.flush (ADDR): imm12=0x002, funct3=2, rd=x0, opcode=0x0f
#define CACHE_FLUSH(ADDR) ".insn i 0x0f, 2, x0, 2(" ADDR ") \n"

/// ================================================================================================
/// Performance Counter accessors
///
/// Counter mapping (configured in riscv64/perf_counters.c via SBI PMU):
///   - instret     (CSR 0xc02): Retired instructions  (PFC0)
///   - cycle       (CSR 0xc00): CPU cycles            (PFC1)
///   - hpmcounter3 (CSR 0xc03): L1D cache read misses (used by PROBE/RELOAD and PFC2)
///   - hpmcounter4 (CSR 0xc04): Branch mispredictions (PFC3, used by speculation filter)
/// ================================================================================================
#define READ_L1D_MISS(DEST) "csrr " DEST ", hpmcounter3 \n"
#define READ_BR_MISS(DEST)  "csrr " DEST ", hpmcounter4 \n"
#define READ_INSTRET(DEST)  "csrr " DEST ", instret \n"
#define READ_CYCLE(DEST)    "csrr " DEST ", cycle \n"

// clobber: SCRATCH_REG1, PFC0, PFC1, PFC2, PFC3
// clang-format off
#define READ_PFC_START() \
    SPEC_FENCE() \
    "li " PFC0 ", 0 \n" \
    "li " PFC1 ", 0 \n" \
    "li " PFC2 ", 0 \n" \
    "li " PFC3 ", 0 \n" \
    READ_INSTRET(SCRATCH_REG1) \
    "sub " PFC0 ", " PFC0 ", " SCRATCH_REG1 " \n" \
    READ_CYCLE(SCRATCH_REG1) \
    "sub " PFC1 ", " PFC1 ", " SCRATCH_REG1 " \n" \
    READ_L1D_MISS(SCRATCH_REG1) \
    "sub " PFC2 ", " PFC2 ", " SCRATCH_REG1 " \n" \
    READ_BR_MISS(SCRATCH_REG1) \
    "sub " PFC3 ", " PFC3 ", " SCRATCH_REG1 " \n"

#define READ_PFC_END() \
    SPEC_FENCE() \
    READ_INSTRET(SCRATCH_REG1) \
    "add " PFC0 ", " PFC0 ", " SCRATCH_REG1 " \n" \
    READ_CYCLE(SCRATCH_REG1) \
    "add " PFC1 ", " PFC1 ", " SCRATCH_REG1 " \n" \
    READ_L1D_MISS(SCRATCH_REG1) \
    "add " PFC2 ", " PFC2 ", " SCRATCH_REG1 " \n" \
    READ_BR_MISS(SCRATCH_REG1) \
    "add " PFC3 ", " PFC3 ", " SCRATCH_REG1 " \n"
// clang-format on

/// ================================================================================================
/// Detection of Interrupts (no SMI on RISC-V)
/// ================================================================================================
#define READ_SMI_START()
#define READ_SMI_END()

/// ================================================================================================
/// Pre- and Post- measurement macros
/// ================================================================================================

/// @brief Loading of register values from the main actor's memory
/// clobber: a0-a5, sp, t0
// clang-format off
#define SET_REGISTER_FROM_INPUT() \
    asm volatile("\n" \
    "li   t0, " xstr(REG_INIT_OFFSET) " \n" \
    "add  t0, " MEMORY_BASE_REGISTER ", t0 \n" \
    "ld   a0, 0(t0) \n" \
    "ld   a1, 8(t0) \n" \
    "ld   a2, 16(t0) \n" \
    "ld   a3, 24(t0) \n" \
    "ld   a4, 32(t0) \n" \
    "ld   a5, 40(t0) \n" \
    "li   t0, " xstr(LOCAL_RSP_OFFSET) " \n" \
    "add  sp, " MEMORY_BASE_REGISTER ", t0 \n" \
    );
// clang-format on

/// ================================================================================================
/// Measurement primitives
/// ================================================================================================

// Step one cache way: TMP += STRIDE; TMP += ACC; ACC = *(TMP)
#define PRIME_STEP_WAY(TMP, ACC, STRIDE)                                                           \
    "add " TMP ", " TMP ", " STRIDE " \n"                                                          \
    "add " TMP ", " TMP ", " ACC " \n"                                                             \
    "ld  " ACC ", 0(" TMP ") \n"

#define PRIME_FIRST_WAY(BASE, OFFSET, TMP, ACC)                                                    \
    "add " TMP ", " BASE ", " OFFSET " \n"                                                         \
    "add " TMP ", " TMP ", " ACC " \n"                                                             \
    "ld  " ACC ", 0(" TMP ") \n"

// clang-format off
#if L1D_ASSOCIATIVITY == 2
#define PRIME_ONE_SET(BASE, OFFSET, TMP, ACC, STRIDE) \
    PRIME_FIRST_WAY(BASE, OFFSET, TMP, ACC) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE)
#elif L1D_ASSOCIATIVITY == 4
#define PRIME_ONE_SET(BASE, OFFSET, TMP, ACC, STRIDE) \
    PRIME_FIRST_WAY(BASE, OFFSET, TMP, ACC) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE)
#elif L1D_ASSOCIATIVITY == 8
#define PRIME_ONE_SET(BASE, OFFSET, TMP, ACC, STRIDE) \
    PRIME_FIRST_WAY(BASE, OFFSET, TMP, ACC) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE)
#elif L1D_ASSOCIATIVITY == 12
#define PRIME_ONE_SET(BASE, OFFSET, TMP, ACC, STRIDE) \
    PRIME_FIRST_WAY(BASE, OFFSET, TMP, ACC) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE) \
    PRIME_STEP_WAY(TMP, ACC, STRIDE)
#else
#error "Unsupported L1D_ASSOCIATIVITY"
#endif

/// @brief Prime part of Prime+Probe
#define PRIME(BASE, OFFSET, TMP, DEP_REG, REP_COUNTER, MAX_REPS) \
    SPEC_FENCE() \
    "li " SCRATCH_REG2 ", " xstr(L1D_CONFLICT_DISTANCE) " \n" \
    "li " REP_COUNTER ", " MAX_REPS " \n" \
    "1: \n" \
        "li " OFFSET ", 0 \n" \
        "li " DEP_REG ", 0 \n" \
        "2: \n" \
            SPEC_FENCE() \
            PRIME_ONE_SET(BASE, OFFSET, TMP, DEP_REG, SCRATCH_REG2) \
            "addi " OFFSET ", " OFFSET ", 64 \n" \
            "blt  " OFFSET ", " SCRATCH_REG2 ", 2b \n" \
        "addi " REP_COUNTER ", " REP_COUNTER ", -1 \n" \
        "bnez " REP_COUNTER ", 1b \n" \
    SPEC_FENCE()

/// @brief Probe part of Prime+Probe
/// Iterates sets from L1D_CONFLICT_DISTANCE-64 down to 0, setting bit 0 on L1D miss
/// and rotating TRACE right by 1 bit per set (folding >64 sets modulo 64).
#define PROBE(BASE, OFFSET, DEP_REG, EVICT_COUNT, TMP, TRACE) \
    "li " TRACE ", 0 \n" \
    "li " DEP_REG ", 0 \n" \
    "li " SCRATCH_REG2 ", " xstr(L1D_CONFLICT_DISTANCE) " \n" \
    "addi " OFFSET ", " SCRATCH_REG2 ", -64 \n" \
    "1: \n" \
        SPEC_FENCE() \
        READ_L1D_MISS(EVICT_COUNT) \
        SPEC_FENCE() \
        PRIME_ONE_SET(BASE, OFFSET, TMP, DEP_REG, SCRATCH_REG2) \
        SPEC_FENCE() \
        READ_L1D_MISS(TMP) \
        "beq " TMP ", " EVICT_COUNT ", 2f \n" \
        "  ori " TRACE ", " TRACE ", 1 \n" \
        "2: \n" \
        "andi " SCRATCH_REG1 ", " TRACE ", 1 \n" \
        "slli " SCRATCH_REG1 ", " SCRATCH_REG1 ", 63 \n" \
        "srli " TRACE ", " TRACE ", 1 \n" \
        "or   " TRACE ", " TRACE ", " SCRATCH_REG1 " \n" \
        "addi " OFFSET ", " OFFSET ", -64 \n" \
        "bge  " OFFSET ", zero, 1b \n" \
    SPEC_FENCE()

/// @brief Flush part of Flush+Reload (requires Zicbom)
#define FLUSH(BASE, OFFSET, TMP) \
    "li " OFFSET ", 0 \n" \
    "li " SCRATCH_REG2 ", 0x1000 \n" \
    "1: \n" \
        "add " TMP ", " BASE ", " OFFSET " \n" \
        CACHE_FLUSH(TMP) \
        "addi " OFFSET ", " OFFSET ", 64 \n" \
        "blt  " OFFSET ", " SCRATCH_REG2 ", 1b \n" \
    SPEC_FENCE()

/// @brief Reload part of Flush+Reload
/// Iterates 64 cache lines in main_area (0..0x1000); sets bit if reload was a cache hit.
#define RELOAD(BASE, OFFSET, TMP, EVICT_COUNT, TRACE) \
    "li " OFFSET ", 0 \n" \
    "li " TRACE ", 0 \n" \
    "li " SCRATCH_REG2 ", 0x1000 \n" \
    "1: \n" \
        SPEC_FENCE() \
        READ_L1D_MISS(EVICT_COUNT) \
        SPEC_FENCE() \
        "add " TMP ", " BASE ", " OFFSET " \n" \
        "ld  " TMP ", 0(" TMP ") \n" \
        SPEC_FENCE() \
        READ_L1D_MISS(TMP) \
        "slli " TRACE ", " TRACE ", 1 \n" \
        "bne  " TMP ", " EVICT_COUNT ", 2f \n" \
        "  ori " TRACE ", " TRACE ", 1 \n" \
        "2: \n" \
        "addi " OFFSET ", " OFFSET ", 64 \n" \
        "blt  " OFFSET ", " SCRATCH_REG2 ", 1b \n" \
    SPEC_FENCE()
// clang-format on

#endif // _RISCV64_ASM_SNIPPETS_H_
