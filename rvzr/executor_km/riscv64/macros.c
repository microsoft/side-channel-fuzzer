/// File: Management of test case macros; RISC-V 64-bit version
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#include "asm_snippets.h"
#include "fault_handler.h"
#include "macro_expansion.h"
#include "main.h"
#include "sandbox_manager.h"
#include "shortcuts.h"

// =================================================================================================
// Convenience shortcuts for writing constants to memory
// =================================================================================================
#define APPEND_U32_TO_DEST(value)                                                                  \
    {                                                                                              \
        *((uint32_t *)(dest + cursor)) = (value);                                                  \
        cursor += 4;                                                                               \
    }

// =================================================================================================
// RV64I instruction encoders
// =================================================================================================
static inline uint32_t rv_lui(uint8_t rd, uint32_t imm20)
{
    return ((imm20 & 0xfffffU) << 12) | ((rd & 0x1fU) << 7) | 0x37U;
}

static inline uint32_t rv_addi(uint8_t rd, uint8_t rs1, int32_t imm12)
{
    return (((uint32_t)imm12 & 0xfffU) << 20) | ((rs1 & 0x1fU) << 15) | ((rd & 0x1fU) << 7) |
           0x13U;
}

static inline uint32_t rv_ori(uint8_t rd, uint8_t rs1, uint32_t imm12)
{
    return ((imm12 & 0xfffU) << 20) | ((rs1 & 0x1fU) << 15) | (6U << 12) | ((rd & 0x1fU) << 7) |
           0x13U;
}

static inline uint32_t rv_slli(uint8_t rd, uint8_t rs1, uint8_t shamt)
{
    return ((shamt & 0x3fU) << 20) | ((rs1 & 0x1fU) << 15) | (1U << 12) | ((rd & 0x1fU) << 7) |
           0x13U;
}

static inline uint32_t rv_jalr(uint8_t rd, uint8_t rs1, int32_t imm12)
{
    return (((uint32_t)imm12 & 0xfffU) << 20) | ((rs1 & 0x1fU) << 15) | ((rd & 0x1fU) << 7) |
           0x67U;
}

static inline uint32_t rv_sd(uint8_t rs2, uint8_t rs1)
{
    // sd rs2, 0(rs1): opcode=0x23, funct3=3, imm=0
    return ((rs2 & 0x1fU) << 20) | ((rs1 & 0x1fU) << 15) | (3U << 12) | 0x23U;
}

static inline uint32_t rv_ld(uint8_t rd, uint8_t rs1)
{
    // ld rd, 0(rs1): opcode=0x03, funct3=3, imm=0
    return ((rs1 & 0x1fU) << 15) | (3U << 12) | ((rd & 0x1fU) << 7) | 0x03U;
}

static inline uint32_t rv_beqz_skip1(uint8_t rs1)
{
    // beq rs1, x0, +8 (skips 1 following 32-bit instruction)
    return ((rs1 & 0x1fU) << 15) | (4U << 8) | 0x63U;
}

static inline uint32_t rv_csrw_satp(uint8_t rs1)
{
    // csrrw x0, satp (0x180), rs1
    return (0x180U << 20) | ((rs1 & 0x1fU) << 15) | (1U << 12) | 0x73U;
}

extern uint64_t u2k_target;
extern uint64_t rvzr_alt_satp;

// =================================================================================================
// Helper functions
// =================================================================================================

/// @brief Emit RV64I instructions that load an arbitrary 64-bit immediate into `rd`
///        without clobbering any other register (8 instructions = 32 bytes).
static inline uint64_t mov_uint64_to_reg(uint8_t rd, uint64_t value, uint8_t *dest, uint64_t cursor)
{
    uint64_t old_cursor = cursor;

    uint32_t hi32 = (uint32_t)(value >> 32);
    uint32_t lo12 = hi32 & 0xfffU;
    uint32_t hi20 = (hi32 >> 12) + ((lo12 >> 11) & 1U);

    APPEND_U32_TO_DEST(rv_lui(rd, hi20));
    APPEND_U32_TO_DEST(rv_addi(rd, rd, (int32_t)lo12));

    APPEND_U32_TO_DEST(rv_slli(rd, rd, 11));
    APPEND_U32_TO_DEST(rv_ori(rd, rd, (uint32_t)((value >> 21) & 0x7ffU)));

    APPEND_U32_TO_DEST(rv_slli(rd, rd, 11));
    APPEND_U32_TO_DEST(rv_ori(rd, rd, (uint32_t)((value >> 10) & 0x7ffU)));

    APPEND_U32_TO_DEST(rv_slli(rd, rd, 10));
    APPEND_U32_TO_DEST(rv_ori(rd, rd, (uint32_t)(value & 0x3ffU)));

    return cursor - old_cursor;
}

static uint64_t get_function_addr(int section_id, int function_id)
{
    uint64_t section_base = (uint64_t)sandbox->code[section_id].section;
    if (section_id == 0)
        section_base += get_main_prologue_size();
    return section_base + test_case->symbol_table[function_id].offset;
}

static uint64_t update_memory_base_reg(int section_id, uint8_t *dest, uint64_t cursor)
{
    uint64_t old_cursor = cursor;
    uint64_t new_val = (uint64_t)sandbox->data[section_id].main_area;
    cursor += mov_uint64_to_reg(MEMORY_BASE_REGISTER_ID, new_val, dest, cursor);
    return cursor - old_cursor;
}

static uint64_t update_mem_base_and_sp(int section_id, uint8_t *dest, uint64_t cursor)
{
    uint64_t old_cursor = cursor;
    cursor += update_memory_base_reg(section_id, dest, cursor);

    uint64_t new_sp = (uint64_t)sandbox->data[section_id].main_area + LOCAL_RSP_OFFSET;
    cursor += mov_uint64_to_reg(TMP_REG1_ID, new_sp, dest, cursor);

    // mv sp, TMP_REG1 (sp = x2)
    APPEND_U32_TO_DEST(rv_addi(2, TMP_REG1_ID, 0));

    return cursor - old_cursor;
}

static uint64_t update_util_base_reg(int section_id, uint8_t *dest, uint64_t cursor)
{
    uint64_t old_cursor = cursor;
    uint64_t new_val = (uint64_t)sandbox->util;
    cursor += mov_uint64_to_reg(UTIL_BASE_REGISTER_ID, new_val, dest, cursor);
    return cursor - old_cursor;
}

// =================================================================================================
// Macro implementations
// =================================================================================================

// Prime+Probe variants
static void __attribute__((noipa)) body_macro_prime(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    asm volatile(""
                 "mv   " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"
                 "li   " TMP_REG6 ", " xstr(L1D_PRIMING_OFFSET) "\n"
                 "add  " TMP_REG1 ", " TMP_REG1 ", " TMP_REG6 "\n"
                 PRIME(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5, "8")
                 READ_PFC_START()
                 SET_SR_STARTED()
                 SPEC_FENCE());
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

static void __attribute__((noipa)) body_macro_fast_prime(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    asm volatile(""
                 "mv   " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"
                 "li   " TMP_REG6 ", " xstr(L1D_PRIMING_OFFSET) "\n"
                 "add  " TMP_REG1 ", " TMP_REG1 ", " TMP_REG6 "\n"
                 PRIME(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5, "1")
                 READ_PFC_START()
                 SET_SR_STARTED()
                 SPEC_FENCE());
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

static void __attribute__((noipa)) body_macro_probe(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    asm volatile(""
                 BRANCH_IF_SR_ENDED("99f")
                 READ_PFC_END()
                 "mv   " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"
                 "li   " TMP_REG6 ", " xstr(L1D_PRIMING_OFFSET) "\n"
                 "add  " TMP_REG1 ", " TMP_REG1 ", " TMP_REG6 "\n"
                 PROBE(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5, HTRACE_REGISTER)
                 SET_SR_ENDED()
                 "99:\n"
                 SPEC_FENCE());
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

// Flush+Reload variants
static void __attribute__((noipa)) body_macro_flush(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    asm volatile(""
                 "mv   " TMP_REG1 ", " MEMORY_BASE_REGISTER "\n"
                 FLUSH(TMP_REG1, TMP_REG2, TMP_REG3)
                 READ_PFC_START()
                 SET_SR_STARTED()
                 SPEC_FENCE());
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

static void __attribute__((noipa)) body_macro_reload(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    asm volatile(""
                 BRANCH_IF_SR_ENDED("99f")
                 READ_PFC_END()
                 "mv   " TMP_REG1 ", " MEMORY_BASE_REGISTER "\n"
                 RELOAD(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, HTRACE_REGISTER)
                 SET_SR_ENDED()
                 "99:\n"
                 SPEC_FENCE());
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

// TSC (cycle counter) timing measurement variants
static void __attribute__((noipa)) body_macro_tsc_start(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    asm volatile(""
                 SPEC_FENCE()
                 READ_PFC_START()
                 SET_SR_STARTED()
                 READ_CYCLE(HTRACE_REGISTER)
                 "sub  " HTRACE_REGISTER ", zero, " HTRACE_REGISTER "\n"
                 SPEC_FENCE());
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

static void __attribute__((noipa)) body_macro_tsc_end(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    asm volatile(""
                 BRANCH_IF_SR_ENDED("99f")
                 SPEC_FENCE()
                 READ_CYCLE(TMP_REG1)
                 "add  " HTRACE_REGISTER ", " HTRACE_REGISTER ", " TMP_REG1 "\n"
                 READ_PFC_END()
                 SET_SR_ENDED()
                 "99:\n"
                 SPEC_FENCE());
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

// FAULT_HANDLER -----------------------------------------------------------------------------------
static inline size_t start_macro_fault_handler(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;

    ASSERT(args.owner == 0, "inject_macro_configurable_part");

    fault_handler = (char *)((uint64_t)dest + cursor);

    cursor += update_mem_base_and_sp(0, dest, cursor);
    cursor += update_util_base_reg(0, dest, cursor);

    return cursor;
}

// MACRO_SWITCH ------------------------------------------------------------------------------------
static inline size_t start_macro_switch(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;
    cursor += update_mem_base_and_sp(args.arg1, dest, cursor);

    uint64_t switch_target = get_function_addr(args.arg1, args.arg2);
    cursor += mov_uint64_to_reg(TMP_REG1_ID, switch_target, dest, cursor);

    // jr TMP_REG1 (jalr x0, 0(TMP_REG1))
    APPEND_U32_TO_DEST(rv_jalr(0, TMP_REG1_ID, 0));

    return cursor;
}

// MACRO_SET_K2U_TARGET ----------------------------------------------------------------------------
static inline size_t start_macro_set_k2u_target(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;
    uint64_t function_addr = get_function_addr(args.arg1, args.arg2);
    cursor += mov_uint64_to_reg(TMP_REG4_ID, function_addr, dest, cursor);
    return cursor;
}

// MACRO_SWITCH_K2U --------------------------------------------------------------------------------
static inline size_t start_macro_switch_k2u(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;
    cursor += update_mem_base_and_sp(args.arg1, dest, cursor);
    // For actor_id >= 2 or explicit alt-ASID flag (arg2 != 0), switch to alt_satp (distinct ASID + PGD)
    if (args.arg1 >= 2 || args.arg2 != 0) {
        cursor += mov_uint64_to_reg(TMP_REG1_ID, (uint64_t)&rvzr_alt_satp, dest, cursor);
        APPEND_U32_TO_DEST(rv_ld(TMP_REG1_ID, TMP_REG1_ID));
        APPEND_U32_TO_DEST(rv_beqz_skip1(TMP_REG1_ID));
        APPEND_U32_TO_DEST(rv_csrw_satp(TMP_REG1_ID));
    }
    return cursor;
}

static void __attribute__((noipa)) body_macro_switch_k2u(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    // Transition S-mode -> U-mode via sret:
    //   sepc = TMP_REG4 (set by set_k2u_target)
    //   sstatus.SPP = 0 (U-mode), sstatus.SPIE = 0 (keep IRQs disabled)
    asm volatile("csrw sepc, " TMP_REG4 "\n"
                 "csrr " TMP_REG1 ", sstatus\n"
                 "li   " TMP_REG2 ", 0x120\n"
                 "not  " TMP_REG2 ", " TMP_REG2 "\n"
                 "and  " TMP_REG1 ", " TMP_REG1 ", " TMP_REG2 "\n"
                 "csrw sstatus, " TMP_REG1 "\n"
                 "sret\n");
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

// MACRO_SET_U2K_TARGET ----------------------------------------------------------------------------
static inline size_t start_macro_set_u2k_target(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;
    uint64_t function_addr = get_function_addr(args.arg1, args.arg2);
    cursor += mov_uint64_to_reg(TMP_REG1_ID, (uint64_t)&u2k_target, dest, cursor);
    cursor += mov_uint64_to_reg(TMP_REG2_ID, function_addr, dest, cursor);
    APPEND_U32_TO_DEST(rv_sd(TMP_REG2_ID, TMP_REG1_ID));
    return cursor;
}

// MACRO_SWITCH_U2K --------------------------------------------------------------------------------
static void __attribute__((noipa)) body_macro_switch_u2k(void)
{
    asm volatile(".option push\n .option norvc\n"
                 ".quad " xstr(MACRO_START));
    // Trap U-mode -> S-mode (scause == 8), handled by inner_trap_handler -> u2k_target
    asm volatile("ecall\n");
    asm volatile(".quad " xstr(MACRO_END) "\n"
                 ".option pop\n");
}

// MACRO_LANDING_K2U / MACRO_LANDING_U2K -----------------------------------------------------------
static inline size_t start_macro_landing_k2u(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;
    cursor += update_mem_base_and_sp(args.owner, dest, cursor);
    return cursor;
}

static inline size_t start_macro_landing_u2k(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;
    cursor += update_mem_base_and_sp(args.owner, dest, cursor);
    return cursor;
}

// =================================================================================================
// Macro descriptors
// =================================================================================================
macro_descr_t macro_descriptors[] = {
    [TYPE_UNDEFINED] = {.start = NULL, .body = NULL},
    [TYPE_PRIME] = {.start = NULL, .body = body_macro_prime},
    [TYPE_FAST_PRIME] = {.start = NULL, .body = body_macro_fast_prime},
    [TYPE_PARTIAL_PRIME] = {.start = NULL, .body = NULL},
    [TYPE_FAST_PARTIAL_PRIME] = {.start = NULL, .body = NULL},
    [TYPE_PROBE] = {.start = NULL, .body = body_macro_probe},
    [TYPE_FLUSH] = {.start = NULL, .body = body_macro_flush},
    [TYPE_EVICT] = {.start = NULL, .body = body_macro_prime},
    [TYPE_RELOAD] = {.start = NULL, .body = body_macro_reload},
    [TYPE_TSC_START] = {.start = NULL, .body = body_macro_tsc_start},
    [TYPE_TSC_END] = {.start = NULL, .body = body_macro_tsc_end},
    [TYPE_FAULT_HANDLER] = {.start = start_macro_fault_handler, .body = NULL},
    [TYPE_FAULT_AND_PROBE] = {.start = start_macro_fault_handler, .body = body_macro_probe},
    [TYPE_FAULT_AND_RELOAD] = {.start = start_macro_fault_handler, .body = body_macro_reload},
    [TYPE_FAULT_AND_TSC_END] = {.start = start_macro_fault_handler, .body = body_macro_tsc_end},
    [TYPE_SWITCH] = {.start = start_macro_switch, .body = NULL},
    [TYPE_SET_K2U_TARGET] = {.start = start_macro_set_k2u_target, .body = NULL},
    [TYPE_SWITCH_K2U] = {.start = start_macro_switch_k2u, .body = body_macro_switch_k2u},
    [TYPE_SET_U2K_TARGET] = {.start = start_macro_set_u2k_target, .body = NULL},
    [TYPE_SWITCH_U2K] = {.start = NULL, .body = body_macro_switch_u2k},
    [TYPE_SET_H2G_TARGET] = {.start = NULL, .body = NULL},
    [TYPE_SWITCH_H2G] = {.start = NULL, .body = NULL},
    [TYPE_SET_G2H_TARGET] = {.start = NULL, .body = NULL},
    [TYPE_SWITCH_G2H] = {.start = NULL, .body = NULL},
    [TYPE_LANDING_K2U] = {.start = start_macro_landing_k2u, .body = NULL},
    [TYPE_LANDING_U2K] = {.start = start_macro_landing_u2k, .body = NULL},
    [TYPE_LANDING_H2G] = {.start = NULL, .body = NULL},
    [TYPE_LANDING_G2H] = {.start = NULL, .body = NULL},
    [TYPE_SET_DATA_PERMISSIONS] = {.start = NULL, .body = NULL},
};
