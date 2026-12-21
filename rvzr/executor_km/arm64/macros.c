/// File: Management of test case macros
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
#define APPEND_U8_TO_DEST(value) dest[cursor++] = value;

#define APPEND_U16_TO_DEST(value)                                                                  \
    {                                                                                              \
        *((uint16_t *)(dest + cursor)) = value;                                                    \
        cursor += 2;                                                                               \
    }

#define APPEND_U32_TO_DEST(value)                                                                  \
    {                                                                                              \
        *((uint32_t *)(dest + cursor)) = value;                                                    \
        cursor += 4;                                                                               \
    }

#define APPEND_U64_TO_DEST(value)                                                                  \
    {                                                                                              \
        *((uint64_t *)(dest + cursor)) = value;                                                    \
        cursor += 8;                                                                               \
    }

#define APPEND_BYTES_TO_DEST(...)                                                                  \
    {                                                                                              \
        static const uint8_t bytes[] = {__VA_ARGS__};                                              \
        for (size_t i = 0; i < sizeof(bytes); i++) {                                               \
            dest[cursor++] = bytes[i];                                                             \
        }                                                                                          \
    }

// =================================================================================================
// Instruction opcodes
// =================================================================================================
static inline uint32_t movz(uint8_t rd, uint16_t imm16, uint8_t shift)
{
    uint32_t opcode = 0xd2800000;
    opcode |= rd;                    // set destination register
    opcode |= (imm16 & 0xffff) << 5; // set immediate
    opcode |= shift << 21;           // set shift
    return opcode;
}

static inline uint32_t movk(uint8_t rd, uint16_t imm16, uint8_t shift)
{
    uint32_t opcode = 0xf2800000;
    opcode |= rd;                    // set destination register
    opcode |= (imm16 & 0xffff) << 5; // set immediate
    opcode |= shift << 21;           // set shift
    return opcode;
}

static inline uint32_t mov_to_sp(uint8_t rd) { return 0x9100001f | (rd << 5); }

static inline uint32_t b_imm(uint32_t offset)
{
    // offsets in ARM are in dwords
    offset = offset / 4;

    // the target for a jump is a 26-bit signed offset from the current PC
    int sign = offset < 0 ? 1 : 0;
    offset = (offset & 0x3FFFFFF) | (sign << 25);

    return 0x14000000 | offset;
}

/// @brief mov rd, rn
static inline uint32_t mov_reg(uint8_t rd, uint8_t rn)
{
    uint32_t opcode = 0xaa0003e0;
    opcode |= rd;               // set destination register
    opcode |= (rn & 0x1f) << 5; // set source register
    return opcode;
}

/// @brief add rd, rn, rm
static inline uint32_t add_reg(uint8_t rd, uint8_t rn, uint8_t rm)
{
    uint32_t opcode = 0x8b000000;
    opcode |= rd;                // set destination register
    opcode |= (rn & 0x1f) << 5;  // set first source register
    opcode |= (rm & 0x1f) << 16; // set second source register
    return opcode;
}

/// @brief str rt, [rn]
static inline uint32_t str_reg(uint8_t rt, uint8_t rn)
{
    uint32_t opcode = 0xf9000000;
    opcode |= rt;               // set source register
    opcode |= (rn & 0x1f) << 5; // set base register
    return opcode;
}

/// @brief ldr rt, [rn]
static inline uint32_t ldr_reg(uint8_t rt, uint8_t rn)
{
    uint32_t opcode = 0xf9400000;
    opcode |= rt;               // set destination register
    opcode |= (rn & 0x1f) << 5; // set base register
    return opcode;
}

// =================================================================================================
// Helper functions
// =================================================================================================
/// @brief Insert a sequence of instructions into dest that moves a 64-bit immediate value
///        into a register
/// @param rd Destination register (0-31)
/// @param value 64-bit immediate value
/// @param dest Pointer to the destination of the code sequence
/// @param cursor Current position in the destination buffer
/// @return Number of bytes written to the destination buffer
static inline uint64_t mov_uint64_to_reg(uint8_t rd, uint64_t value, uint8_t *dest, uint64_t cursor)
{
    int old_cursor = cursor;
    uint32_t opcode = movz(rd, value & 0xffff, 0);
    APPEND_U32_TO_DEST(opcode);

    opcode = movk(rd, value >> 16 & 0xffff, 1);
    APPEND_U32_TO_DEST(opcode);

    opcode = movk(rd, value >> 32 & 0xffff, 2);
    APPEND_U32_TO_DEST(opcode);

    opcode = movk(rd, value >> 48 & 0xffff, 3);
    APPEND_U32_TO_DEST(opcode);

    return cursor - old_cursor;
}

/// @brief Get the address of a function within a section
/// @param section_id ID of the section
/// @param function_id ID of the function
/// @return Virtual address of the function
static uint64_t get_function_addr(int section_id, int function_id)
{
    uint64_t section_base = 0;
    section_base = (uint64_t)sandbox->code[section_id].section;

    // The code section of the main actor begins after a hardcoded prologue,
    // which we need to take into account when calculating the function address
    if (section_id == 0)
        section_base += get_main_prologue_size();

    return section_base + test_case->symbol_table[function_id].offset;
}

/// @brief Insert a sequence of instructions into dest that updates memory base register
///        to point to the base address of the memory owned by actor with `section_id`
/// @param section_id ID of the section
/// @param dest Pointer to the destination of the code sequence
/// @param cursor Current position in the destination buffer
/// @return Number of bytes written to the destination buffer
static uint64_t update_memory_base_reg(int section_id, uint8_t *dest, uint64_t cursor)
{
    int old_cursor = cursor;

    // calculate the new memory base register value
    uint64_t new_val = 0;
    new_val = (uint64_t)sandbox->data[section_id].main_area;
    uint8_t rd = MEMORY_BASE_REGISTER_ID;
    cursor += mov_uint64_to_reg(rd, new_val, dest, cursor);

    return cursor - old_cursor;
}

/// @brief Insert a sequence of instructions into dest that updates memory base register
///        and sp to match the actor owning section_id
/// @param section_id ID of the section
/// @param dest Pointer to the destination of the code sequence
/// @param cursor Current position in the destination buffer
/// @return Number of bytes written to the destination buffer
static uint64_t update_mem_base_and_sp(int section_id, uint8_t *dest, uint64_t cursor)
{
    int old_cursor = cursor;
    cursor += update_memory_base_reg(section_id, dest, cursor);

    // calculate the new sp value
    uint64_t new_sp = 0;
    new_sp = (uint64_t)sandbox->data[section_id].main_area + LOCAL_RSP_OFFSET;
    cursor += mov_uint64_to_reg(TMP_REG1_ID, new_sp, dest, cursor);

    // ASM: mov sp, SCRATCH_REG
    uint32_t opcode = mov_to_sp(TMP_REG1_ID);
    APPEND_U32_TO_DEST(opcode);

    return cursor - old_cursor;
}

/// @brief Insert a sequence of instructions into dest that updates x21 (util base register)
///        to point to the base address of the util region
/// @param section_id ID of the section
/// @param dest Pointer to the destination of the code sequence
/// @param cursor Current position in the destination buffer
/// @return Number of bytes written to the destination buffer
static uint64_t update_util_base_reg(int section_id, uint8_t *dest, uint64_t cursor)
{
    int old_cursor = cursor;

    // calculate the new x21 value
    uint64_t new_val = 0;
    new_val = (uint64_t)sandbox->util;
    uint8_t rd = UTIL_BASE_REGISTER_ID;
    cursor += mov_uint64_to_reg(rd, new_val, dest, cursor);

    return cursor - old_cursor;
}

/// @brief Insert a sequence of instructions into dest that loads the L1D geometry into
///        L1D_WAYS_REGISTER and L1D_WAY_SIZE_REGISTER
/// @param dest Pointer to the destination of the code sequence
/// @param cursor Current position in the destination buffer
/// @return Number of bytes written to the destination buffer
static uint64_t load_l1d_geometry(uint8_t *dest, uint64_t cursor)
{
    int old_cursor = cursor;
    uint64_t way_size = cpuinfo.l1d.sets * cpuinfo.l1d.line_size;
    cursor += mov_uint64_to_reg(L1D_WAYS_REGISTER_ID, cpuinfo.l1d.ways, dest, cursor);
    cursor += mov_uint64_to_reg(L1D_WAY_SIZE_REGISTER_ID, way_size, dest, cursor);
    return cursor - old_cursor;
}

// =================================================================================================
// Macro implementations
//
// Note: A macro consists of two parts: it starts with the dynamically-generated part,
// and the main body is static.
// The dynamic part is generated by the start_macro* functions, and the generated code
// can be configured according to the macro arguments.
// The body_macro* functions are not configurable, and are copied directly into the test case
// macro memory.
// =================================================================================================

// MEASUREMENT_START and MEASUREMENT_END -----------------------------------------------------------
// Prime+Probe variants
static inline size_t start_macro_prime_probe(macro_args_t /*args*/, uint8_t *dest)
{
    size_t cursor = 0;
    cursor += load_l1d_geometry(dest, cursor);
    return cursor;
}

static void __attribute__((noipa)) body_macro_prime(void)
{
    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                                               //
                 "mrs " TMP_REG6 ", nzcv \n"                                      //
                 "mov " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"                     //
                 "add " TMP_REG1 ", " TMP_REG1 ", " xstr(L1D_PRIMING_OFFSET) "\n" //
                 PRIME(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5, "8")     //
                 READ_PFC_START()                                                 //
                 SET_SR_STARTED()                                                 //
                 "msr nzcv, " TMP_REG6 "\n"                                       //
                 SPEC_FENCE()                                                     //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

static void __attribute__((noipa)) body_macro_fast_prime(void)
{
    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                                               //
                 "mrs " TMP_REG6 ", nzcv \n"                                      //
                 "mov " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"                     //
                 "add " TMP_REG1 ", " TMP_REG1 ", " xstr(L1D_PRIMING_OFFSET) "\n" //
                 PRIME(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5, "1")     //
                 READ_PFC_START()                                                 //
                 SET_SR_STARTED()                                                 //
                 "msr nzcv, " TMP_REG6 "\n"                                       //
                 SPEC_FENCE()                                                     //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

static void __attribute__((noipa)) body_macro_probe(void)
{
    // pseudocode:
    // tmp_reg6 = NZCV  // ensure that the macro doesn't corrupt flags
    // if (status == STATUS_STARTED)  // ensure that macro is executed once, after the start
    //    read_pfc_end()
    //    htrace_register = probe(sandbox->util.l1d_priming_area)
    //    status = STATUS_ENDED
    // NZCV = tmp_reg6

    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                                                       //
                 "mrs " TMP_REG6 ", nzcv \n"                                              //
                 TEST_SR_STARTED()                                                        //
                 "b.ne 99f\n"                                                             //
                 READ_PFC_END()                                                           //
                 "mov " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"                             //
                 "add " TMP_REG1 ", " TMP_REG1 ", " xstr(L1D_PRIMING_OFFSET) "\n"         //
                 PROBE(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5, HTRACE_REGISTER) //
                 SET_SR_ENDED()                                                           //
                 "99:\n"                                                                  //
                 "msr nzcv, " TMP_REG6 "\n"                                               //
                 SPEC_FENCE()                                                             //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

// Robust Prime+Probe variants
static void __attribute__((noipa)) body_macro_robust_prime(void)
{
    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                                                  //
                 "mrs " TMP_REG6 ", nzcv \n"                                         //
                 "mov " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"                        //
                 "add " TMP_REG1 ", " TMP_REG1 ", " xstr(L1D_PRIMING_OFFSET) "\n"    //
                 ROBUST_PRIME(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5, "8") //
                 READ_PFC_START()                                                    //
                 SET_SR_STARTED()                                                    //
                 "msr nzcv, " TMP_REG6 "\n"                                          //
                 SPEC_FENCE()                                                        //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

static void __attribute__((noipa)) body_macro_fast_robust_prime(void)
{
    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                                                  //
                 "mrs " TMP_REG6 ", nzcv \n"                                         //
                 "mov " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"                        //
                 "add " TMP_REG1 ", " TMP_REG1 ", " xstr(L1D_PRIMING_OFFSET) "\n"    //
                 ROBUST_PRIME(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5, "3") //
                 READ_PFC_START()                                                    //
                 SET_SR_STARTED()                                                    //
                 "msr nzcv, " TMP_REG6 "\n"                                          //
                 SPEC_FENCE()                                                        //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

static void __attribute__((noipa)) body_macro_robust_probe(void)
{
    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                                               //
                 "mrs " TMP_REG6 ", nzcv \n"                                      //
                 TEST_SR_STARTED()                                                //
                 "b.ne 99f\n"                                                     //
                 READ_PFC_END()                                                   //
                 "mov " TMP_REG1 ", " UTIL_BASE_REGISTER "\n"                     //
                 "add " TMP_REG1 ", " TMP_REG1 ", " xstr(L1D_PRIMING_OFFSET) "\n" //
                 ROBUST_PROBE(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, TMP_REG5,   //
                              HTRACE_REGISTER)                                    //
                 SET_SR_ENDED()                                                   //
                 "99:\n"                                                          //
                 "msr nzcv, " TMP_REG6 "\n"                                       //
                 SPEC_FENCE()                                                     //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

// Flush + Reload and variants
static void __attribute__((noipa)) body_macro_flush(void)
{
    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                             //
                 "mrs " TMP_REG6 ", nzcv \n"                    //
                 "mov " TMP_REG1 ", " MEMORY_BASE_REGISTER "\n" //
                 FLUSH(TMP_REG1, TMP_REG2, TMP_REG3)            //
                 READ_PFC_START()                               //
                 SET_SR_STARTED()                               //
                 "msr nzcv, " TMP_REG6 "\n"                     //
                 SPEC_FENCE()                                   //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

static void __attribute__((noipa)) body_macro_reload(void)
{
    // pseudocode:
    // tmp_reg6 = NZCV  // ensure that the macro doesn't corrupt flags
    // if (status == STATUS_STARTED)  // ensure that macro is executed once, after the start
    //    read_pfc_end()
    //    htrace_register = reload(sandbox->main)
    //    status = STATUS_ENDED
    // NZCV = tmp_reg6

    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                                              //
                 "mrs " TMP_REG6 ", nzcv \n"                                     //
                 TEST_SR_STARTED()                                               //
                 "b.ne 99f\n"                                                    //
                 READ_PFC_END()                                                  //
                 "mov " TMP_REG1 ", " MEMORY_BASE_REGISTER "\n"                  //
                 RELOAD(TMP_REG1, TMP_REG2, TMP_REG3, TMP_REG4, HTRACE_REGISTER) //
                 SET_SR_ENDED()                                                  //
                 "99:\n"                                                         //
                 "msr nzcv, " TMP_REG6 "\n"                                      //
                 SPEC_FENCE()                                                    //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

// Execution time, in core clock cycles as counted by the PMU cycle counter (PMCCNTR_EL0)
static void __attribute__((noipa)) body_macro_tsc_start(void)
{
    // the counter is read last to keep the rest of the macro out of the measurement
    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                             //
                 READ_PFC_START()                               //
                 SET_SR_STARTED()                               //
                 READ_MSR_START("pmccntr_el0", HTRACE_REGISTER) //
                 SPEC_FENCE()                                   //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

static void __attribute__((noipa)) body_macro_tsc_end(void)
{
    // the counter is read first to keep the rest of the macro out of the measurement
    asm volatile(".quad " xstr(MACRO_START));
    asm volatile(""                                           //
                 "mrs " TMP_REG6 ", nzcv \n"                  //
                 TEST_SR_STARTED()                            //
                 "b.ne 99f\n"                                 //
                 READ_MSR_END("pmccntr_el0", HTRACE_REGISTER) //
                 READ_PFC_END()                               //
                 SET_SR_ENDED()                               //
                 "99:\n"                                      //
                 "msr nzcv, " TMP_REG6 "\n"                   //
                 SPEC_FENCE()                                 //
    );
    asm volatile(".quad " xstr(MACRO_END));
}

// FAULT_HANDLER -------------------------------------------------------------------------------
static inline size_t start_macro_fault_handler(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;

    // The fault handler must be owned by the main actor
    ASSERT(args.owner == 0, "inject_macro_configurable_part");

    // Set new global address to the fault handler
    fault_handler = (char *)((uint64_t)dest + cursor);

    // Ensure that SP, memory base, and util base
    // are set to correct values after (potential) actor switch
    cursor += update_mem_base_and_sp(0, dest, cursor);
    cursor += update_util_base_reg(0, dest, cursor);

    return cursor;
}

// FAULT_HANDLER_WITH_MEASUREMENT ------------------------------------------------------------------
static inline size_t start_macro_fault_and_probe(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;
    cursor += start_macro_fault_handler(args, dest);
    cursor += load_l1d_geometry(dest, cursor);
    return cursor;
}

// MACRO_SWITCH ------------------------------------------------------------------------------------
static inline size_t start_macro_switch(macro_args_t args, uint8_t *dest)
{
    size_t cursor = 0;
    // Update sp and x30 to the addresses within the new actor's memory
    cursor += update_mem_base_and_sp(args.arg1, dest, cursor);

    // Determine the target address for the switch
    uint64_t switch_target = get_function_addr(args.arg1, args.arg2);
    uint32_t relative_offset = switch_target - (uint64_t)dest - cursor;

    // Jump to the target address (in a different actor) via a relative offset
    uint32_t opcode = b_imm(relative_offset);
    APPEND_U32_TO_DEST(opcode);

    return cursor;
}

// =================================================================================================
// Macro descriptors
// =================================================================================================
macro_descr_t macro_descriptors[] = {
    [TYPE_UNDEFINED] = {.start = NULL, .body = NULL},
    [TYPE_PRIME] = {.start = start_macro_prime_probe, .body = body_macro_prime},
    [TYPE_FAST_PRIME] = {.start = start_macro_prime_probe, .body = body_macro_fast_prime},
    [TYPE_PARTIAL_PRIME] = {.start = NULL, .body = NULL},
    [TYPE_FAST_PARTIAL_PRIME] = {.start = NULL, .body = NULL},
    [TYPE_ROBUST_PRIME] = {.start = start_macro_prime_probe, .body = body_macro_robust_prime},
    [TYPE_FAST_ROBUST_PRIME] = {.start = start_macro_prime_probe,
                                .body = body_macro_fast_robust_prime},
    [TYPE_PROBE] = {.start = start_macro_prime_probe, .body = body_macro_probe},
    [TYPE_ROBUST_PROBE] = {.start = start_macro_prime_probe, .body = body_macro_robust_probe},
    [TYPE_FLUSH] = {.start = NULL, .body = body_macro_flush},
    [TYPE_EVICT] = {.start = start_macro_prime_probe, .body = body_macro_prime},
    [TYPE_RELOAD] = {.start = NULL, .body = body_macro_reload},
    [TYPE_TSC_START] = {.start = NULL, .body = body_macro_tsc_start},
    [TYPE_TSC_END] = {.start = NULL, .body = body_macro_tsc_end},
    [TYPE_FAULT_HANDLER] = {.start = start_macro_fault_handler, .body = NULL},
    [TYPE_FAULT_AND_PROBE] = {.start = start_macro_fault_and_probe, .body = body_macro_probe},
    [TYPE_FAULT_AND_ROBUST_PROBE] = {.start = start_macro_fault_and_probe,
                                     .body = body_macro_robust_probe},
    [TYPE_FAULT_AND_RELOAD] = {.start = start_macro_fault_handler, .body = body_macro_reload},
    [TYPE_FAULT_AND_TSC_END] = {.start = start_macro_fault_handler, .body = body_macro_tsc_end},
    [TYPE_SWITCH] = {.start = start_macro_switch, .body = NULL},
    [TYPE_SET_K2U_TARGET] = {.start = NULL, .body = NULL},
    [TYPE_SWITCH_K2U] = {.start = NULL, .body = NULL},
    [TYPE_SET_U2K_TARGET] = {.start = NULL, .body = NULL},
    [TYPE_SWITCH_U2K] = {.start = NULL, .body = NULL},
    [TYPE_SET_H2G_TARGET] = {.start = NULL, .body = NULL},
    [TYPE_SWITCH_H2G] = {.start = NULL, .body = NULL},
    [TYPE_SET_G2H_TARGET] = {.start = NULL, .body = NULL},
    [TYPE_SWITCH_G2H] = {.start = NULL, .body = NULL},
    [TYPE_LANDING_K2U] = {.start = NULL, .body = NULL},
    [TYPE_LANDING_U2K] = {.start = NULL, .body = NULL},
    [TYPE_LANDING_H2G] = {.start = NULL, .body = NULL},
    [TYPE_LANDING_G2H] = {.start = NULL, .body = NULL},
    [TYPE_SET_DATA_PERMISSIONS] = {.start = NULL, .body = NULL},
};
