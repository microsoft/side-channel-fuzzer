/// File: Test case entry and exit points for RISC-V 64-bit; used by code_loader.c
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef _ENTRY_EXIT_H_
#define _ENTRY_EXIT_H_

#include "asm_snippets.h"

#define TEMPLATE_START                     0x0000111100001111
#define TEMPLATE_INSERT_TC                 0x0000222200002222
#define TEMPLATE_DEFAULT_EXCEPTION_LANDING 0x0000333300003333
#define TEMPLATE_END                       0x0000444400004444
#define TEMPLATE_MARKER_SIZE               8

// clang-format off
static inline void prologue(void)
{
    // Save callee-saved registers (ra, s0..s11, gp, tp) on the kernel stack (16-byte aligned)
    asm volatile(
        "addi sp, sp, -128\n"
        "sd   ra,   0(sp)\n"
        "sd   s0,   8(sp)\n"
        "sd   s1,  16(sp)\n"
        "sd   s2,  24(sp)\n"
        "sd   s3,  32(sp)\n"
        "sd   s4,  40(sp)\n"
        "sd   s5,  48(sp)\n"
        "sd   s6,  56(sp)\n"
        "sd   s7,  64(sp)\n"
        "sd   s8,  72(sp)\n"
        "sd   s9,  80(sp)\n"
        "sd   s10, 88(sp)\n"
        "sd   s11, 96(sp)\n"
        "sd   gp, 104(sp)\n"
        "sd   tp, 112(sp)\n"

        // s0 = main_area of actor 0 (passed in a0)
        "mv   " MEMORY_BASE_REGISTER ", a0\n"

        // s1 = sandbox->util (s0 - UTIL_REL_TO_MAIN)
        "li   t0, " xstr(UTIL_REL_TO_MAIN) "\n"
        "sub  " UTIL_BASE_REGISTER ", " MEMORY_BASE_REGISTER ", t0\n"

        // sandbox->util->vars.stored_rsp = sp
        "li   t0, " xstr(STORED_RSP_OFFSET) "\n"
        "add  t0, " UTIL_BASE_REGISTER ", t0\n"
        "sd   sp, 0(t0)\n"

        // clear volatile/scratch registers
        "li   a0, 0\n"
        "li   a1, 0\n"
        "li   a2, 0\n"
        "li   a3, 0\n"
        "li   a4, 0\n"
        "li   a5, 0\n"
        "li   a6, 0\n"
        "li   a7, 0\n"
        "li   t0, 0\n"
        "li   t1, 0\n"
        "li   t2, 0\n"
        "li   t3, 0\n"
        "li   t4, 0\n"
        "li   t5, 0\n"
        "li   t6, 0\n"

        // initialize executor registers
        "li   " HTRACE_REGISTER ", 0\n"
        "li   " PFC0 ", 0\n"
        "li   " PFC1 ", 0\n"
        "li   " PFC2 ", 0\n"
        "li   " PFC3 ", 0\n"
        "li   " STATUS_REGISTER ", " xstr(STATUS_UNINITIALIZED) "\n"

        READ_SMI_START()
    );
}

static inline void epilogue(void)
{
    asm volatile(
        READ_SMI_END()

        // t0 = &sandbox->util->vars.latest_measurement
        "li   t0, " xstr(MEASUREMENT_OFFSET) "\n"
        "add  t0, " UTIL_BASE_REGISTER ", t0\n"

        // Store the results
        "sd   " HTRACE_REGISTER ", 0(t0)\n"  // HTrace
        "sd   " PFC0 ", 8(t0)\n"             // PFC0 (instret)
        "sd   " PFC1 ", 16(t0)\n"            // PFC1 (cycle)
        "sd   " PFC2 ", 24(t0)\n"            // PFC2 (L1D read misses)
        "sd   " PFC3 ", 32(t0)\n"            // PFC3 (branch misses)
        "sd   zero, 40(t0)\n"                // PFC4 (unused)
        "sd   " STATUS_REGISTER ", 48(t0)\n" // Measurement status

        // sp = sandbox->util->vars.stored_rsp
        "li   t0, " xstr(STORED_RSP_OFFSET) "\n"
        "add  t0, " UTIL_BASE_REGISTER ", t0\n"
        "ld   sp, 0(t0)\n"

        // Restore callee-saved registers
        "ld   ra,   0(sp)\n"
        "ld   s0,   8(sp)\n"
        "ld   s1,  16(sp)\n"
        "ld   s2,  24(sp)\n"
        "ld   s3,  32(sp)\n"
        "ld   s4,  40(sp)\n"
        "ld   s5,  48(sp)\n"
        "ld   s6,  56(sp)\n"
        "ld   s7,  64(sp)\n"
        "ld   s8,  72(sp)\n"
        "ld   s9,  80(sp)\n"
        "ld   s10, 88(sp)\n"
        "ld   s11, 96(sp)\n"
        "ld   gp, 104(sp)\n"
        "ld   tp, 112(sp)\n"
        "addi sp, sp, 128\n"

        // return 0
        "li   a0, 0\n"
        "ret\n"
    );
}

static inline void epilogue_dbg_gpr(void)
{
    asm volatile(
        READ_SMI_END()

        // t0 = &sandbox->util->vars.latest_measurement
        "li   t0, " xstr(MEASUREMENT_OFFSET) "\n"
        "add  t0, " UTIL_BASE_REGISTER ", t0\n"

        // Store the 6 usable GPRs (a0..a5) and status
        "sd   a0,  0(t0)\n"
        "sd   a1,  8(t0)\n"
        "sd   a2, 16(t0)\n"
        "sd   a3, 24(t0)\n"
        "sd   a4, 32(t0)\n"
        "sd   a5, 40(t0)\n"
        "sd   " STATUS_REGISTER ", 48(t0)\n"

        // sp = sandbox->util->vars.stored_rsp
        "li   t0, " xstr(STORED_RSP_OFFSET) "\n"
        "add  t0, " UTIL_BASE_REGISTER ", t0\n"
        "ld   sp, 0(t0)\n"

        // Restore callee-saved registers
        "ld   ra,   0(sp)\n"
        "ld   s0,   8(sp)\n"
        "ld   s1,  16(sp)\n"
        "ld   s2,  24(sp)\n"
        "ld   s3,  32(sp)\n"
        "ld   s4,  40(sp)\n"
        "ld   s5,  48(sp)\n"
        "ld   s6,  56(sp)\n"
        "ld   s7,  64(sp)\n"
        "ld   s8,  72(sp)\n"
        "ld   s9,  80(sp)\n"
        "ld   s10, 88(sp)\n"
        "ld   s11, 96(sp)\n"
        "ld   gp, 104(sp)\n"
        "ld   tp, 112(sp)\n"
        "addi sp, sp, 128\n"

        // return 0
        "li   a0, 0\n"
        "ret\n"
    );
}
// clang-format on

static void main_segment_template(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(TEMPLATE_START));
    prologue();

    SET_REGISTER_FROM_INPUT();

    // test case placeholder
    asm volatile("fence rw, rw\n fence.i\n");
    asm volatile(".quad " xstr(TEMPLATE_INSERT_TC) "\n");
    asm volatile("fence rw, rw\n fence.i\n");

    // default fault handler landing
    // Note: norvc guarantees j 1f (4B) + marker (8B, replaced by 12B macro) + nop (4B) -> 1: at +16
    asm volatile("j 1f\n"
                 ".quad " xstr(TEMPLATE_DEFAULT_EXCEPTION_LANDING) "\n"
                 "nop\n"
                 "1: nop\n");

    epilogue();
    asm volatile(".quad " xstr(TEMPLATE_END) "\n"
                 ".option pop\n");
}

static void main_segment_template_dbg_gpr(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(TEMPLATE_START));
    prologue();

    SET_REGISTER_FROM_INPUT();

    // test case placeholder
    asm volatile("fence rw, rw\n fence.i\n");
    asm volatile(".quad " xstr(TEMPLATE_INSERT_TC) "\n");
    asm volatile("fence rw, rw\n fence.i\n");

    asm volatile("j 1f\n"
                 ".quad " xstr(TEMPLATE_DEFAULT_EXCEPTION_LANDING) "\n"
                 "nop\n"
                 "1: nop\n");

    epilogue_dbg_gpr();
    asm volatile(".quad " xstr(TEMPLATE_END) "\n"
                 ".option pop\n");
}

#endif // _ENTRY_EXIT_H_
