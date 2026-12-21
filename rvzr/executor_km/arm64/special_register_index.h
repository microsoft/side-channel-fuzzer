/// File: Index of the special (system) registers used by the executor: their fields and
///       the values written to them; ARM64 version
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef _ARM64_SPECIAL_REGISTER_INDEX_H_
#define _ARM64_SPECIAL_REGISTER_INDEX_H_

#include "shortcuts.h"

// =================================================================================================
// Performance Monitoring Unit (PMU)
// =================================================================================================

// PMCR_EL0: Performance Monitors Control Register
#define PMCR_ENABLE           BIT_(0) // enable all counters
#define PMCR_EVENT_CNTR_RESET BIT_(1) // reset the event counters
#define PMCR_CYCLE_CNTR_RESET BIT_(2) // reset the cycle counter
#define PMCR_D                BIT_(3) // count every 64th clock cycle in the cycle counter
#define PMCR_DP               BIT_(5) // stop the cycle counter while event counting is prohibited
#define PMCR_N_COUNTER_START  11      // position of the field with the number of event counters
#define PMCR_N_COUNTER_MASK   0b11111 // mask of that field, after shifting

// MDCR_EL2: Monitor Debug Configuration Register (EL2)
#define MDCR_HPME BIT_(7)  // enable the event counters reserved for EL2
#define MDCR_HPMD BIT_(17) // prohibit event counting in EL2

// PMCNTENSET_EL0: Performance Monitors Count Enable Set Register
#define PMCNTENSET_P0 BIT_(0)  // enable event counter 0
#define PMCNTENSET_P1 BIT_(1)  // enable event counter 1
#define PMCNTENSET_P2 BIT_(2)  // enable event counter 2
#define PMCNTENSET_C  BIT_(31) // enable the cycle counter

// PMCCFILTR_EL0, PMEVTYPER<n>_EL0: filters of the cycle counter and of the event counters
#define PMCCFILTR_NSH BIT_(27) // count in EL2

// PMSELR_EL0: Performance Monitors Event Counter Selection Register
#define PMSELR_CYCLE_CNTR 0x1f // select the cycle counter

// PMEVTYPER<n>_EL0: events to count
#define EVENT_L1D_CACHE_REFILL 0x03
#define EVENT_INST_RETIRED     0x08
#define EVENT_INST_SPEC        0x1b

#endif // _ARM64_SPECIAL_REGISTER_INDEX_H_
