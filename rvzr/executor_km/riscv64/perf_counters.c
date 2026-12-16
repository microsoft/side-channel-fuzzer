/// File: Configuration and use of performance counters on RISC-V 64-bit via SBI PMU
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#include <asm/csr.h>
#include <linux/kernel.h>
#include <linux/types.h>

#include "main.h"
#include "perf_counters.h"
#include "shortcuts.h"

// SBI PMU extension constants (RISC-V SBI v0.3 / v1.0 / v2.0 specification)
#define RVZR_SBI_EXT_PMU                  0x504D55UL
#define RVZR_SBI_PMU_COUNTER_CFG_MATCH    2UL
#define RVZR_SBI_PMU_COUNTER_START        3UL
#define RVZR_SBI_PMU_COUNTER_STOP         4UL

#define RVZR_SBI_PMU_CFG_FLAG_CLEAR_VALUE (1UL << 2)
#define RVZR_SBI_PMU_CFG_FLAG_AUTO_START  (1UL << 3)
#define RVZR_SBI_PMU_CFG_FLAG_SET_UINH    (1UL << 5)
#define RVZR_SBI_PMU_CFG_FLAG_SET_MINH    (1UL << 7)

#define RVZR_SBI_PMU_START_SET_INIT_VALUE (1UL << 0)
#define RVZR_SBI_PMU_STOP_FLAG_RESET      (1UL << 0)

// Event encoding:
//   HW events (type = 0): CPU_CYCLES = 1, INSTRUCTIONS = 2, BRANCH_MISSES = 6
//   HW_CACHE  (type = 1): L1D (0), OP_READ (0), RESULT_MISS (1) -> 0x10001
#define RVZR_SBI_PMU_EVENT_CPU_CYCLES     1UL
#define RVZR_SBI_PMU_EVENT_INSTRUCTIONS   2UL
#define RVZR_SBI_PMU_EVENT_BRANCH_MISSES  6UL
#define RVZR_SBI_PMU_EVENT_L1D_READ_MISS  ((1UL << 16) | 1UL)

#define RVZR_CYCLE_COUNTER_IDX            0UL
#define RVZR_INSTRET_COUNTER_IDX          2UL
// We bind L1D read misses to hardware counter 3 (hpmcounter3, CSR 0xc03)
// and branch mispredictions (best-effort) to hardware counter 4 (hpmcounter4, CSR 0xc04)
#define RVZR_L1D_COUNTER_IDX              3UL
#define RVZR_BR_MISS_COUNTER_IDX          4UL

struct rvzr_sbiret {
    long error;
    long value;
};

static inline struct rvzr_sbiret rvzr_sbi_ecall(unsigned long ext, unsigned long fid,
                                                unsigned long arg0, unsigned long arg1,
                                                unsigned long arg2, unsigned long arg3,
                                                unsigned long arg4, unsigned long arg5)
{
    struct rvzr_sbiret ret;
    register unsigned long a0 asm("a0") = arg0;
    register unsigned long a1 asm("a1") = arg1;
    register unsigned long a2 asm("a2") = arg2;
    register unsigned long a3 asm("a3") = arg3;
    register unsigned long a4 asm("a4") = arg4;
    register unsigned long a5 asm("a5") = arg5;
    register unsigned long a6 asm("a6") = fid;
    register unsigned long a7 asm("a7") = ext;

    asm volatile("ecall"
                 : "+r"(a0), "+r"(a1)
                 : "r"(a2), "r"(a3), "r"(a4), "r"(a5), "r"(a6), "r"(a7)
                 : "memory");
    ret.error = a0;
    ret.value = a1;
    return ret;
}

static void rvzr_start_fixed_counter(unsigned long cidx, unsigned long event_idx)
{
    struct rvzr_sbiret ret;
    rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_STOP, cidx, 1UL,
                   RVZR_SBI_PMU_STOP_FLAG_RESET, 0, 0, 0);
    ret = rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_CFG_MATCH, cidx, 1UL,
                         RVZR_SBI_PMU_CFG_FLAG_CLEAR_VALUE, event_idx, 0, 0);
    if (ret.error == 0) {
        rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_START, cidx, 1UL,
                       RVZR_SBI_PMU_START_SET_INIT_VALUE, 0, 0, 0);
    }
}

// =================================================================================================
// Public interface
// =================================================================================================
int pfc_configure(void)
{
#ifndef VMBUILD
    struct rvzr_sbiret ret;

    // Best-effort start of fixed cycle (0) and instret (2) counters for PFC0/PFC1 and TSC mode
    rvzr_start_fixed_counter(RVZR_CYCLE_COUNTER_IDX, RVZR_SBI_PMU_EVENT_CPU_CYCLES);
    rvzr_start_fixed_counter(RVZR_INSTRET_COUNTER_IDX, RVZR_SBI_PMU_EVENT_INSTRUCTIONS);

    // Stop and reset counter 3 in case it was previously configured
    rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_STOP, RVZR_L1D_COUNTER_IDX, 1UL,
                   RVZR_SBI_PMU_STOP_FLAG_RESET, 0, 0, 0);

    // Configure counter 3 (hpmcounter3) to count S-mode L1D read misses
    unsigned long flags = RVZR_SBI_PMU_CFG_FLAG_CLEAR_VALUE | RVZR_SBI_PMU_CFG_FLAG_SET_UINH |
                          RVZR_SBI_PMU_CFG_FLAG_SET_MINH;
    ret = rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_CFG_MATCH, RVZR_L1D_COUNTER_IDX,
                         1UL, flags, RVZR_SBI_PMU_EVENT_L1D_READ_MISS, 0, 0);

    // Fallback without mode-inhibit flags for firmware/CPUs without Sscofpmf filtering
    if (ret.error != 0) {
        ret = rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_CFG_MATCH,
                             RVZR_L1D_COUNTER_IDX, 1UL, RVZR_SBI_PMU_CFG_FLAG_CLEAR_VALUE,
                             RVZR_SBI_PMU_EVENT_L1D_READ_MISS, 0, 0);
    }

    if (ret.error != 0) {
        PRINT_ERR("pfc_configure: SBI PMU cfg_match for L1D read miss failed (err=%ld)\n",
                  ret.error);
        return -EIO;
    }

    // Start counter 3 with initial value 0
    ret = rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_START, RVZR_L1D_COUNTER_IDX, 1UL,
                         RVZR_SBI_PMU_START_SET_INIT_VALUE, 0, 0, 0);
    if (ret.error != 0) {
        PRINT_ERR("pfc_configure: SBI PMU counter_start failed (err=%ld)\n", ret.error);
        return -EIO;
    }

    // Best-effort configuration of counter 4 (hpmcounter4) for S-mode branch mispredictions
    // (used by enable_speculation_filter on OoO / branch-predicting RISC-V CPUs)
    rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_STOP, RVZR_BR_MISS_COUNTER_IDX, 1UL,
                   RVZR_SBI_PMU_STOP_FLAG_RESET, 0, 0, 0);
    ret = rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_CFG_MATCH, RVZR_BR_MISS_COUNTER_IDX,
                         1UL, flags, RVZR_SBI_PMU_EVENT_BRANCH_MISSES, 0, 0);
    if (ret.error != 0) {
        ret = rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_CFG_MATCH,
                             RVZR_BR_MISS_COUNTER_IDX, 1UL, RVZR_SBI_PMU_CFG_FLAG_CLEAR_VALUE,
                             RVZR_SBI_PMU_EVENT_BRANCH_MISSES, 0, 0);
    }
    if (ret.error == 0) {
        rvzr_sbi_ecall(RVZR_SBI_EXT_PMU, RVZR_SBI_PMU_COUNTER_START, RVZR_BR_MISS_COUNTER_IDX, 1UL,
                       RVZR_SBI_PMU_START_SET_INIT_VALUE, 0, 0, 0);
    }

    // Ensure cycle (0), instret (2), hpmcounter3 (3), and hpmcounter4 (4) are enabled
    csr_set(CSR_SCOUNTEREN,
            BIT_(0) | BIT_(2) | BIT_(RVZR_L1D_COUNTER_IDX) | BIT_(RVZR_BR_MISS_COUNTER_IDX));
#endif // VMBUILD

    return 0;
}

// =================================================================================================
int init_perf_counters(void) { return 0; }
void free_perf_counters(void) {}
