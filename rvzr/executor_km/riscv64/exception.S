// File: Low-level exception handling code for RISC-V 64-bit (S-mode)
//
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#include "sandbox_constants.h"
#include "registers.h"

.extern rvzr_log_unexpected_fault
.extern set_outer_fault_handlers
.extern unset_outer_fault_handlers
.extern run_experiment
.extern loaded_test_case_entry
.extern fault_handler
.extern is_nested_fault
.extern u2k_target
.extern rvzr_orig_satp

// =================================================================================================
// Global variables
// =================================================================================================
.data
.balign 8

recovery_sp:
    .quad 0
recovery_gp:
    .quad 0
recovery_tp:
    .quad 0

.Lunexpected_fault_msg:
    .asciz "\0013 ERROR: [fallback_handler] Unexpected fault in run_experiment:\n 1 [scause]:\t0x%llx\n 2 [stval]:\t0x%llx\n   (run_experiment start:\t0x%llx)\n 3 [SP]:\t0x%llx\n"
.balign 8

.Ldefault_fault_msg:
    .asciz "\0013 ERROR: [test_case_handler] Unhandled fault in the test case:\n 1 [scause]:\t0x%llx\n 2 [stval]:\t0x%llx\n   (test case start:\t0x%llx)\n 3 [SP]:\t0x%llx\n"
.balign 8

// =================================================================================================
// Trap handlers (must be at least 4-byte aligned for stvec Direct mode)
// =================================================================================================
.text

/// @brief Outer trap handler catching bugs inside run_experiment
.global outer_trap_handler
.balign 4
outer_trap_handler:
    csrr a1, scause
    csrr a2, stval
    la   a3, run_experiment
    mv   a4, sp
    la   a5, .Lunexpected_fault_msg

    la   a0, .run_experiment_recovery
    csrw sepc, a0
    sret

/// @brief Inner trap handler for exceptions and U->S ecall during test case execution
.global inner_trap_handler
.balign 4
inner_trap_handler:
    // If trapping from an alternate address space (user_2 / alt_satp), restore orig_satp
    la   TMP_REG1_, rvzr_orig_satp
    ld   TMP_REG2_, 0(TMP_REG1_)
    beqz TMP_REG2_, .satp_restored
    csrr TMP_REG1_, satp
    beq  TMP_REG1_, TMP_REG2_, .satp_restored
    csrw satp, TMP_REG2_
.satp_restored:

    // Fast path: Environment call from U-mode (scause == 8) implements switch_u2k
    csrr TMP_REG1_, scause
    li   TMP_REG2_, 8
    bne  TMP_REG1_, TMP_REG2_, .check_fault_trap
    la   TMP_REG1_, u2k_target
    ld   TMP_REG2_, 0(TMP_REG1_)
    beqz TMP_REG2_, .check_fault_trap

    // Return to S-mode (SPP=1, SPIE=0) at u2k_target without clobbering test registers
    csrr TMP_REG1_, sstatus
    ori  TMP_REG1_, TMP_REG1_, 0x100
    andi TMP_REG1_, TMP_REG1_, -33
    csrw sstatus, TMP_REG1_
    csrw sepc, TMP_REG2_
    sret

.check_fault_trap:
    // Ensure sret always returns to S-mode (SPP=1, SPIE=0), even if the fault occurred in U-mode
    csrr TMP_REG1_, sstatus
    ori  TMP_REG1_, TMP_REG1_, 0x100
    andi TMP_REG1_, TMP_REG1_, -33
    csrw sstatus, TMP_REG1_

    // Check for nested faults using reserved scratch registers (s7, s8)
    la   TMP_REG1_, is_nested_fault
    ld   TMP_REG2_, 0(TMP_REG1_)
    bnez TMP_REG2_, .test_case_handler_default
    li   TMP_REG2_, 1
    sd   TMP_REG2_, 0(TMP_REG1_)

    // Check if a custom fault handler is registered
    la   TMP_REG1_, fault_handler
    ld   TMP_REG2_, 0(TMP_REG1_)
    beqz TMP_REG2_, .test_case_handler_default

    // Redirect execution to registered fault handler
    csrw sepc, TMP_REG2_
    sret

.test_case_handler_default:
    csrr a1, scause
    csrr a2, stval
    la   a3, loaded_test_case_entry
    ld   a3, 0(a3)
    mv   a4, sp
    la   a5, .Ldefault_fault_msg

    la   a0, .run_experiment_recovery
    csrw sepc, a0
    sret

// =================================================================================================
// run_experiment_outer: Fault-tolerant wrapper for run_experiment
// =================================================================================================
.global run_experiment_outer
.balign 4
run_experiment_outer:
    // Save full CPU register state (29 registers = 232 bytes -> 240 bytes for 16B stack alignment)
    addi sp, sp, -240
    sd   ra,    0(sp)
    sd   gp,    8(sp)
    sd   tp,   16(sp)
    sd   s0,   24(sp)
    sd   s1,   32(sp)
    sd   s2,   40(sp)
    sd   s3,   48(sp)
    sd   s4,   56(sp)
    sd   s5,   64(sp)
    sd   s6,   72(sp)
    sd   s7,   80(sp)
    sd   s8,   88(sp)
    sd   s9,   96(sp)
    sd   s10, 104(sp)
    sd   s11, 112(sp)
    sd   a1,  120(sp)
    sd   a2,  128(sp)
    sd   a3,  136(sp)
    sd   a4,  144(sp)
    sd   a5,  152(sp)
    sd   a6,  160(sp)
    sd   a7,  168(sp)
    sd   t0,  176(sp)
    sd   t1,  184(sp)
    sd   t2,  192(sp)
    sd   t3,  200(sp)
    sd   t4,  208(sp)
    sd   t5,  216(sp)
    sd   t6,  224(sp)

    // Save SP, GP, TP to globals so recovery works even if they are corrupted
    la   t0, recovery_sp
    sd   sp, 0(t0)
    la   t0, recovery_gp
    sd   gp, 0(t0)
    la   t0, recovery_tp
    sd   tp, 0(t0)

    call set_outer_fault_handlers
    call run_experiment
    j    .run_experiment_normal_exit

.run_experiment_recovery:
    // Restore SP, GP, TP before calling into C kernel code
    la   TMP_REG1_, recovery_sp
    ld   sp, 0(TMP_REG1_)
    la   TMP_REG1_, recovery_gp
    ld   gp, 0(TMP_REG1_)
    la   TMP_REG1_, recovery_tp
    ld   tp, 0(TMP_REG1_)

    // Log error (a5=fmt, a1=scause, a2=stval, a3=base, a4=sp)
    mv   a0, a5
    call rvzr_log_unexpected_fault
    li   a0, 1

.run_experiment_normal_exit:
    // Preserve return value across unset_outer_fault_handlers
    addi sp, sp, -16
    sd   a0, 0(sp)
    call unset_outer_fault_handlers
    ld   a0, 0(sp)
    addi sp, sp, 16

    // Restore CPU state
    ld   ra,    0(sp)
    ld   gp,    8(sp)
    ld   tp,   16(sp)
    ld   s0,   24(sp)
    ld   s1,   32(sp)
    ld   s2,   40(sp)
    ld   s3,   48(sp)
    ld   s4,   56(sp)
    ld   s5,   64(sp)
    ld   s6,   72(sp)
    ld   s7,   80(sp)
    ld   s8,   88(sp)
    ld   s9,   96(sp)
    ld   s10, 104(sp)
    ld   s11, 112(sp)
    ld   a1,  120(sp)
    ld   a2,  128(sp)
    ld   a3,  136(sp)
    ld   a4,  144(sp)
    ld   a5,  152(sp)
    ld   a6,  160(sp)
    ld   a7,  168(sp)
    ld   t0,  176(sp)
    ld   t1,  184(sp)
    ld   t2,  192(sp)
    ld   t3,  200(sp)
    ld   t4,  208(sp)
    ld   t5,  216(sp)
    ld   t6,  224(sp)
    addi sp, sp, 240
    ret
