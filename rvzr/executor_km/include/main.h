/// File: Main Header
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef _RVZR_EXECUTOR_MAIN_H_
#define _RVZR_EXECUTOR_MAIN_H_

#include <asm/cpu.h>
#include <linux/types.h>

#include "hardware_desc.h"

typedef enum {
    PRIME_PROBE,
    PARTIAL_PRIME_PROBE,
    FAST_PRIME_PROBE,
    FAST_PARTIAL_PRIME_PROBE,
    ROBUST_PRIME_PROBE,
    FAST_ROBUST_PRIME_PROBE,
    FLUSH_RELOAD,
    EVICT_RELOAD,
    TSC,
    N_MEASUREMENT_MODES, // number of modes; not a mode
} measurement_mode_e;

#define EXECUTOR_DEBUG 0

// Executor Configuration Interface
extern bool quick_and_dirty_mode;
extern measurement_mode_e measurement_mode;
#define MEASUREMENT_MODE_DEFAULT PRIME_PROBE
extern long uarch_reset_rounds;
#define UARCH_RESET_ROUNDS_DEFAULT 1
extern bool enable_ssbp_patch;
#define SSBP_PATCH_DEFAULT true
extern bool enable_prefetchers;
#define PREFETCHER_DEFAULT false
extern char pre_run_flush;
#define PRE_RUN_FLUSH_DEFAULT 1
extern bool enable_hpa_gpa_collisions;
#define HPA_GPA_COLLISIONS_DEFAULT false
extern bool dbg_gpr_mode;
#define DBG_GPR_MODE_DEFAULT false

/// Description of the CPU that loaded the current test case (before the first test case is
/// loaded, of the CPU that initialized the module); see update_cpuinfo in main.c
extern cpuinfo_t cpuinfo;

#endif // _RVZR_EXECUTOR_MAIN_H_
