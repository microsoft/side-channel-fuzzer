/// File: Building blocks for creating macros; ARM64 version
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef _ARM64_ASM_SNIPPETS_H_
#define _ARM64_ASM_SNIPPETS_H_

#include "hardware_desc.h"
#include "measurement.h"
#include "registers.h"

/// State machine of the tracing process
#define SET_SR_STARTED()                                                                           \
    "and " STATUS_REGISTER_32 ", " STATUS_REGISTER_32 ", #0xFFFFFF00 \n"                           \
    "orr " STATUS_REGISTER_32 ", " STATUS_REGISTER_32 ", " xstr(STATUS_STARTED) " \n"
#define SET_SR_ENDED()                                                                             \
    "and " STATUS_REGISTER_32 ", " STATUS_REGISTER_32 ", #0xFFFFFF00 \n"                           \
    "orr " STATUS_REGISTER_32 ", " STATUS_REGISTER_32 ", " xstr(STATUS_ENDED) " \n"
#define TEST_SR_ENDED()                                                                            \
    "mov x16, " STATUS_REGISTER " \n"                                                              \
    "and x16, x16, #0xFF \n"                                                                       \
    "cmp x16, " xstr(STATUS_ENDED) " \n"

/// ================================================================================================
/// Shortcuts
/// ================================================================================================
#define SPEC_FENCE()      "dsb SY \n isb \n"
#define CACHE_FLUSH(ADDR) "dc civac, " ADDR "\n"

// clang-format off
#define mov_imm_to_reg(DEST, SRC)                                                                      \
    "movz " DEST ", #(" xstr(SRC) ") & 0xFFFF, lsl #0 \n"                                          \
    "movk " DEST ", #(" xstr(SRC) " >> 16) & 0xFFFF, lsl #16 \n"                                   \
    "movk " DEST ", #(" xstr(SRC) " >> 32) & 0xFFFF, lsl #32 \n"                                   \
    "movk " DEST ", #(" xstr(SRC) " >> 48) & 0xFFFF, lsl #48 \n"
// clang-format on

/// ================================================================================================
/// MSR and Performance Counter accessors
/// ================================================================================================

// clobber: x16
#define READ_MSR_START(ID, DEST)                                                                   \
    SPEC_FENCE()                                                                                   \
    "mov " DEST ", #0 \n"                                                                          \
    "mrs x16, " ID " \n"                                                                           \
    "sub " DEST ", " DEST ", x16 \n"

// clobber: x16
#define READ_MSR_END(ID, DEST)                                                                     \
    SPEC_FENCE()                                                                                   \
    "mrs x16, " ID " \n"                                                                           \
    "add " DEST ", " DEST ", x16 \n"

// clobber: x16 (dest)
#define READ_ONE_PFC(ID, DEST)                                                                     \
    "mov " DEST ", " ID " \n"                                                                      \
    "msr pmselr_el0, " DEST " \n"                                                                  \
    "mrs " DEST ", pmxevcntr_el0 \n"

// clobber: x16, PFC0, PFC1, PFC2
// clang-format off
#define READ_PFC_START() \
        SPEC_FENCE() \
        "mov " PFC0 ", #0 \n" \
        "mov " PFC1 ", #0 \n" \
        "mov " PFC2 ", #0 \n" \
        READ_ONE_PFC("1", "x16") \
        "sub " PFC0 ", " PFC0 ", x16 \n" \
        READ_ONE_PFC("2", "x16") \
        "sub " PFC1 ", " PFC1 ", x16 \n"

// clobber: x16, PFC0, PFC1
#define READ_PFC_END() \
        SPEC_FENCE() \
        READ_ONE_PFC("1", "x16") \
        "add " PFC0 ", " PFC0 ", x16 \n" \
        READ_ONE_PFC("2", "x16") \
        "add " PFC1 ", " PFC1 ", x16 \n"
// clang-format on

/// ================================================================================================
/// Detection of Interrupts
/// ================================================================================================
/// @brief Start monitoring SMIs by reading the current value of the SMI counter (MSR ???)
///        and storing it in the STATUS_REGISTER[63:32]
///  clobber:
#define READ_SMI_START() // FIXME: unimplemented

/// @brief End monitoring SMIs by reading the current value of the SMI counter (MSR ???))
///        and storing the difference between the current and the previous value
///        in the STATUS_REGISTER[31:0]
/// clobber: x1 [dest]
#define READ_SMI_END() // FIXME: unimplemented

/// ================================================================================================
/// Pre- and Post- measurement macros
/// ================================================================================================

/// @brief Loading of register values from the main actor's memory
/// clobber: x0-x7, nzcv, sp
// clang-format off
#define SET_REGISTER_FROM_INPUT() \
    asm volatile("\n"   \
    "mov x0, #"xstr(REG_INIT_OFFSET)" \n" \
    "add sp, "MEMORY_BASE_REGISTER", x0 \n" \
    "ldp x0, x1, [sp], #16\n" \
    "ldp x2, x3, [sp], #16\n" \
    "ldp x4, x5, [sp], #16\n" \
    "ldp x6, x7, [sp], #16\n" \
    "msr nzcv, x6\n" \
    "mov sp, x7\n");
// clang-format on

/// ================================================================================================
/// Measurement primitives
/// ================================================================================================

// clang-format off
/// @brief Load every line of the cache set that contains BASE + OFFSET. The L1D geometry
///        is taken from L1D_WAY_SIZE_REGISTER and L1D_WAYS_REGISTER. Every load depends on
///        the previous one (through ACC), and the loop branch does not, so a mispredicted
///        extra iteration is squashed before it can load a line
// clobber: TMP, ACC, x16, nzcv
#define PRIME_ONE_SET(BASE, OFFSET, TMP, ACC) \
    "add "TMP", "BASE", "OFFSET" \n" \
    "mov x16, "L1D_WAYS_REGISTER" \n" \
    "3: \n" \
        "add "TMP", "TMP", "ACC" \n" \
        "ldr "ACC", ["TMP"]\n" \
        "add "TMP", "TMP", "L1D_WAY_SIZE_REGISTER" \n" \
        "subs x16, x16, #1 \n" \
        "b.ne 3b \n"
// clang-format on

/// @brief Prime part of the Prime+Probe attack
// clobber: OFFSET, TMP, DEPENDENCY_REGISTER, REP_COUNTER, x16, nzcv
// clang-format off
#define PRIME(BASE, OFFSET, TMP, DEPENDENCY_REGISTER, REP_COUNTER, MAX_REPS) \
    SPEC_FENCE() \
    "mov "REP_COUNTER", "MAX_REPS"\n" \
    "1: \n" \
        "mov "OFFSET", 0 \n" \
        "mov "DEPENDENCY_REGISTER", 0 \n" \
        "2: \n" \
            SPEC_FENCE() \
            PRIME_ONE_SET(BASE, OFFSET, TMP, DEPENDENCY_REGISTER) \
            "add "OFFSET", "OFFSET", #64 \n" \
            "cmp "OFFSET", "L1D_WAY_SIZE_REGISTER" \n" \
            "b.lt 2b \n" \
        "sub "REP_COUNTER", "REP_COUNTER", #1 \n" \
        "cmp "REP_COUNTER", xzr \n" \
        "b.ne 1b \n" \
    SPEC_FENCE()
// clang-format on

/// @brief Probe part of the Prime+Probe attack
// clobber: OFFSET, DEPENDENCY_REGISTER, EVICT_COUNT, TMP, x16, nzcv
// clang-format off
#define PROBE(BASE, OFFSET, DEPENDENCY_REGISTER, EVICT_COUNT, TMP, TRACE) \
    "mov "TRACE", 0 \n" \
    "mov "DEPENDENCY_REGISTER", 0 \n" \
    "mov "OFFSET", "L1D_WAY_SIZE_REGISTER" \n" \
    "sub "OFFSET", "OFFSET", #64 \n" \
    "1: \n" \
        SPEC_FENCE() \
        READ_ONE_PFC("0", EVICT_COUNT) \
        SPEC_FENCE() \
        PRIME_ONE_SET(BASE, OFFSET, TMP, DEPENDENCY_REGISTER) \
        SPEC_FENCE() \
        READ_ONE_PFC("0", TMP) \
        "cmp "TMP", "EVICT_COUNT" \n" \
        "b.eq 2f \n" \
        "  orr "TRACE", "TRACE", #1 \n" \
        "2: \n" \
        "mov "TRACE", "TRACE", ror #1 \n" \
        "sub "OFFSET", "OFFSET", #64 \n" \
        "cmp "OFFSET", xzr \n" \
        "b.ge 1b \n" \
    SPEC_FENCE()
// clang-format on

/// ================================================================================================
/// Robust Prime+Probe: prefetch-resistant Prime+Probe
/// ================================================================================================

/// @brief Clean and invalidate every line of the L1D cache. SET iterates over set << 6
// clobber: SET, WAY, TMP, x16, nzcv
// clang-format off
#define FLUSH_L1D(SET, WAY, TMP) \
    /* x16 = position of the way index in the operand of DC CISW */ \
    "sub x16, "L1D_WAYS_REGISTER", #1 \n" \
    "clz w16, w16 \n" \
    "mov "SET", 0 \n" \
    "1: \n" \
        "mov "WAY", 0 \n" \
        "2: \n" \
            "lsl "TMP", "WAY", x16 \n" \
            "orr "TMP", "TMP", "SET" \n" \
            "dc cisw, "TMP" \n" \
            "add "WAY", "WAY", #1 \n" \
            "cmp "WAY", "L1D_WAYS_REGISTER" \n" \
            "b.lt 2b \n" \
        "add "SET", "SET", #64 \n" \
        "cmp "SET", "L1D_WAY_SIZE_REGISTER" \n" \
        "b.lt 1b \n" \
    SPEC_FENCE()
// clang-format on

/// @brief Move OFFSET to the next cache set of a full-period LCG sequence: it starts at 0,
///        visits every set once in a non-constant-stride order, and returns to 0
// clobber: TMP
// clang-format off
#define NEXT_SET(OFFSET, TMP) \
    "add "OFFSET", "OFFSET", "OFFSET", lsl #2 \n" \
    "add "OFFSET", "OFFSET", #64 \n" \
    "sub "TMP", "L1D_WAY_SIZE_REGISTER", #64 \n" \
    "and "OFFSET", "OFFSET", "TMP" \n"
// clang-format on

/// @brief Prime part of the robust Prime+Probe. Loads into an emptied cache stick only
///        from the third pass on, hence MAX_REPS must be at least 3
// clobber: OFFSET, TMP, DEPENDENCY_REGISTER, REP_COUNTER, x16, nzcv
// clang-format off
#define ROBUST_PRIME(BASE, OFFSET, TMP, DEPENDENCY_REGISTER, REP_COUNTER, MAX_REPS) \
    FLUSH_L1D(OFFSET, REP_COUNTER, TMP) \
    "mov "REP_COUNTER", "MAX_REPS"\n" \
    "1: \n" \
        "mov "OFFSET", 0 \n" \
        "mov "DEPENDENCY_REGISTER", 0 \n" \
        "2: \n" \
            SPEC_FENCE() \
            PRIME_ONE_SET(BASE, OFFSET, TMP, DEPENDENCY_REGISTER) \
            NEXT_SET(OFFSET, TMP) \
            "cbnz "OFFSET", 2b \n" \
        "sub "REP_COUNTER", "REP_COUNTER", #1 \n" \
        "cmp "REP_COUNTER", xzr \n" \
        "b.ne 1b \n" \
    SPEC_FENCE()
// clang-format on

/// @brief Probe part of the robust Prime+Probe; produces the same trace layout as PROBE
// clobber: OFFSET, DEPENDENCY_REGISTER, EVICT_COUNT, TMP, x16, nzcv
// clang-format off
#define ROBUST_PROBE(BASE, OFFSET, DEPENDENCY_REGISTER, EVICT_COUNT, TMP, TRACE) \
    "mov "TRACE", 0 \n" \
    "mov "DEPENDENCY_REGISTER", 0 \n" \
    "mov "OFFSET", 0 \n" \
    "1: \n" \
        SPEC_FENCE() \
        READ_ONE_PFC("0", EVICT_COUNT) \
        SPEC_FENCE() \
        PRIME_ONE_SET(BASE, OFFSET, TMP, DEPENDENCY_REGISTER) \
        SPEC_FENCE() \
        READ_ONE_PFC("0", TMP) \
        "cmp "TMP", "EVICT_COUNT" \n" \
        "b.eq 2f \n" \
        /* TRACE |= 1 << (63 - set % 64) */ \
        "  lsr "TMP", "OFFSET", #6 \n" \
        "  mvn "TMP", "TMP" \n" \
        "  mov "EVICT_COUNT", #1 \n" \
        "  lsl "EVICT_COUNT", "EVICT_COUNT", "TMP" \n" \
        "  orr "TRACE", "TRACE", "EVICT_COUNT" \n" \
        "2: \n" \
        NEXT_SET(OFFSET, TMP) \
        "cbnz "OFFSET", 1b \n" \
    SPEC_FENCE()
// clang-format on

/// @brief Flush part of the Flush+Reload
// clobber: OFFSET, TMP, nzcv
// clang-format off
#define FLUSH(BASE, OFFSET, TMP) \
    "mov "OFFSET", #0 \n" \
    "1: \n" \
        "add "TMP", "BASE", "OFFSET" \n" \
        CACHE_FLUSH(TMP) \
        "add "OFFSET", "OFFSET", #64 \n" \
        "cmp "OFFSET", #0x1000\n" \
        "b.lt 1b \n" \
    SPEC_FENCE()
// clang-format on

/// @brief Reload part of the Flush+Reload
// clobber: OFFSET, TMP, EVICT_COUNT, nzcv
// clang-format off
#define RELOAD(BASE, OFFSET, TMP, EVICT_COUNT, TRACE) \
    "mov "OFFSET", 0 \n" \
    "mov "TRACE", 0 \n" \
    "1: \n" \
        SPEC_FENCE() \
        READ_ONE_PFC("0", EVICT_COUNT) \
        SPEC_FENCE() \
        "add "TMP", "BASE", "OFFSET" \n" \
        "ldr "TMP", ["TMP"] \n" \
        SPEC_FENCE() \
        READ_ONE_PFC("0", TMP) \
        "mov "TRACE", "TRACE", lsl #1 \n" \
        "cmp "TMP", "EVICT_COUNT" \n" \
        "b.ne 2f \n" \
        "  orr "TRACE", "TRACE", #1 \n" \
        "2: \n" \
        "add "OFFSET", "OFFSET", #64 \n" \
        "cmp "OFFSET", #0x1000 \n" \
        "b.lt 1b \n" \
    SPEC_FENCE()
// clang-format on

#endif // _ARM64_ASM_SNIPPETS_H_
