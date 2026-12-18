/// File: Header for hardware configuration
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef _HARDWARE_DESC_H_
#define _HARDWARE_DESC_H_

#include <linux/types.h>

#ifndef VENDOR_ID
#error "Undefined VENDOR_ID"
#define VENDOR_ID 0
#endif

#if VENDOR_ID != 1 && VENDOR_ID != 2 && VENDOR_ID != 3
#error "Unsupported/corrupted VENDOR_ID"
#endif

#define VENDOR_INTEL_ 1
#define VENDOR_AMD_   2
#define VENDOR_ARM_   3
#undef VENDOR_INTEL
#undef VENDOR_AMD
#undef VENDOR_ARM

#if VENDOR_ID == VENDOR_INTEL_
#define ARCH_X86_64
#elif VENDOR_ID == VENDOR_AMD_
#define ARCH_X86_64
#elif VENDOR_ID == VENDOR_ARM_
#define ARCH_ARM
#endif

// =================================================================================================
// CPU identification
// =================================================================================================
#ifndef __ASSEMBLER__
/// Geometry of an L1D cache; all fields are zero if the CPU does not enumerate it
typedef struct {
    uint64_t ways;      // number of ways
    uint64_t sets;      // number of sets
    uint64_t line_size; // size of a cache line, in bytes
} l1d_geometry_t;

/// Description of a CPU
typedef struct {
#if defined(ARCH_X86_64)
    struct cpuinfo_x86 *kernel; // description maintained by the kernel
#elif defined(ARCH_ARM)
    int implementer;
    int variant;
    int architecture;
    int part;
    int revision;
#endif
    l1d_geometry_t l1d;
} cpuinfo_t;
#endif // __ASSEMBLER__

// =================================================================================================
// Memory configuration
// =================================================================================================
#ifndef PHYSICAL_WIDTH
#define PHYSICAL_WIDTH 51 // unused in the build; used only for syntax highlighting
#error "PHYSICAL_WIDTH must be defined by the makefile"
#endif

#define MAX_PHYSICAL_ADDRESS ((1ULL << PHYSICAL_WIDTH) - 1)

// =================================================================================================
// Cache configuration
// =================================================================================================
// Size of the largest L1D among the CPUs; determines the size of the priming area.
// The geometry itself is detected when a test case is loaded (see update_cpuinfo in main.c)
#ifndef L1D_SIZE_KB
#error "Undefined L1D_SIZE"
#define L1D_SIZE_KB 32 // unused in the build; used only for syntax highlighting
#else
#endif

// =================================================================================================
// Misc.
// =================================================================================================

// Definitions of MSRs missing in the kernel
#define MSR_SYSCFG 0xc0010010

#endif // _HARDWARE_DESC_H_
