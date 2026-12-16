/// File: Fault handling and trap vector management on RISC-V 64-bit
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#include <asm/csr.h>
#include <asm/pgtable.h>
#include <linux/gfp.h>
#include <linux/interrupt.h>
#include <linux/mm.h>
#include <linux/printk.h>
#include <linux/string.h>

#include "actor.h"
#include "code_loader.h"
#include "main.h"
#include "measurement.h"
#include "sandbox_manager.h"
#include "shortcuts.h"
#include "test_case_parser.h"

#include "fault_handler.h"

extern void outer_trap_handler(void);
extern void inner_trap_handler(void);

uint32_t handled_faults = 0;  // global
char *fault_handler = NULL;   // global
uint64_t is_nested_fault = 0; // shared with exception.S
uint64_t u2k_target = 0;      // shared with exception.S and macros.c (U-mode ecall landing)
uint64_t rvzr_orig_satp = 0;  // shared with exception.S (active host/process-A satp)
uint64_t rvzr_alt_satp = 0;   // shared with macros.c (distinct ASID + cloned root PGD for process-B)

static unsigned long orig_stvec = 0;
static unsigned long orig_sie = 0;
static void *alt_pgd_page = NULL;

void rvzr_log_unexpected_fault(const char *fmt, uint64_t scause, uint64_t stval, uint64_t base,
                               uint64_t sp);

void rvzr_log_unexpected_fault(const char *fmt, uint64_t scause, uint64_t stval, uint64_t base,
                               uint64_t sp)
{
    printk(fmt, scause, stval, base, sp);
}

// =================================================================================================
// Trap vector (stvec) management
// =================================================================================================
void set_outer_fault_handlers(void)
{
    orig_stvec = csr_read(CSR_STVEC);
    // Direct mode (bits [1:0] == 0); outer_trap_handler is 4-byte aligned
    csr_write(CSR_STVEC, (unsigned long)&outer_trap_handler);
}

void unset_outer_fault_handlers(void)
{
    if (orig_sie) {
        csr_write(CSR_SIE, orig_sie);
    }
    if (orig_stvec) {
        csr_write(CSR_STVEC, orig_stvec);
    }
}

void set_inner_fault_handlers(void)
{
    is_nested_fault = 0;
    u2k_target = 0;
    // Mask all S-mode interrupts in CSR_SIE while running U-mode actors: per the RISC-V
    // Privileged Spec, S-mode interrupts are globally enabled in U-mode regardless of sstatus.SIE.
    orig_sie = csr_read(CSR_SIE);
    csr_write(CSR_SIE, 0);
    rvzr_orig_satp = csr_read(CSR_SATP);
    rvzr_alt_satp = 0;

    // When 2+ actors are configured (e.g. main + user_actor), prepare a genuinely
    // distinct hardware address space (different ASID + cloned root PGD PPN) for cross-ASID switches.
    if (n_actors >= 2 && alt_pgd_page != NULL) {
        unsigned long cur_ppn = rvzr_orig_satp & SATP_PPN;
        void *cur_pgd = __va(cur_ppn << PAGE_SHIFT);
        memcpy(alt_pgd_page, cur_pgd, PAGE_SIZE);
        unsigned long alt_asid = (((rvzr_orig_satp >> 44) & 0xffffUL) ^ 1UL);
        unsigned long alt_ppn = (virt_to_phys(alt_pgd_page) >> PAGE_SHIFT) & SATP_PPN;
        rvzr_alt_satp =
            (rvzr_orig_satp & ~((0xffffUL << 44) | SATP_PPN)) | (alt_asid << 44) | alt_ppn;
        asm volatile("sfence.vma" ::: "memory");
    }

    csr_write(CSR_STVEC, (unsigned long)&inner_trap_handler);
}

void unset_inner_fault_handlers(void)
{
    if (rvzr_orig_satp != 0 && csr_read(CSR_SATP) != rvzr_orig_satp) {
        csr_write(CSR_SATP, rvzr_orig_satp);
    }
    if (rvzr_alt_satp != 0) {
        asm volatile("sfence.vma" ::: "memory");
        rvzr_alt_satp = 0;
    }
    csr_write(CSR_STVEC, (unsigned long)&outer_trap_handler);
    csr_write(CSR_SIE, orig_sie);
}

// =================================================================================================
int init_fault_handler(void)
{
    handled_faults = HANDLED_FAULTS_DEFAULT;
    fault_handler = NULL;
    alt_pgd_page = (void *)__get_free_page(GFP_KERNEL);
    if (!alt_pgd_page) {
        PRINT_ERR("init_fault_handler: failed to allocate alt_pgd_page\n");
        return -ENOMEM;
    }
    return 0;
}

void free_fault_handler(void)
{
    if (alt_pgd_page) {
        free_page((unsigned long)alt_pgd_page);
        alt_pgd_page = NULL;
    }
}
