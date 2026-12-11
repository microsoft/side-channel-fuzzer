/// File: Symbolic names for pre-allocated registers; RISC-V 64-bit version
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef _RISCV64_REGISTERS_H_
#define _RISCV64_REGISTERS_H_

/// Reserved registers (callee-saved s0..s11 + t3..t6; test cases only use a0..a5)
#define MEMORY_BASE_REGISTER    "s0"
#define MEMORY_BASE_REGISTER_   s0
#define MEMORY_BASE_REGISTER_ID 8

#define UTIL_BASE_REGISTER      "s1"
#define UTIL_BASE_REGISTER_     s1
#define UTIL_BASE_REGISTER_ID   9

#define STATUS_REGISTER         "s2"
#define STATUS_REGISTER_        s2

#define HTRACE_REGISTER         "s3"
#define HTRACE_REGISTER_        s3

/// Performance counter delta registers
#define PFC0                    "s4"
#define PFC1                    "s5"
#define PFC2                    "s6"
#define PFC3                    "a6"

/// Scratch registers for macros and exception handler (never used by test cases)
#define TMP_REG1                "s7"
#define TMP_REG1_               s7
#define TMP_REG1_ID             23

#define TMP_REG2                "s8"
#define TMP_REG2_               s8
#define TMP_REG2_ID             24

#define TMP_REG3                "s9"
#define TMP_REG3_               s9

#define TMP_REG4                "s10"
#define TMP_REG4_               s10
#define TMP_REG4_ID             26

#define TMP_REG5                "s11"
#define TMP_REG5_               s11

#define TMP_REG6                "t3"
#define TMP_REG6_               t3

// Internal scratch registers used by asm_snippets.h; do not use for long-lived state
#define SCRATCH_REG1            "t4"
#define SCRATCH_REG2            "t5"
#define SCRATCH_REG3            "t6"

#endif // _RISCV64_REGISTERS_H_
