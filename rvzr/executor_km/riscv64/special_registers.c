/// File:
///  - Management of special registers (CSRs) on RISC-V 64-bit
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#include <asm/csr.h>

#include "fault_handler.h"
#include "main.h"
#include "shortcuts.h"
#include "special_registers.h"
#include "test_case_parser.h"

special_registers_t *orig_special_registers_state = NULL; // global

static int store_special_registers(void)
{
    ASSERT(orig_special_registers_state != NULL, "store_special_registers");
    memset(orig_special_registers_state, 0, sizeof(special_registers_t));
    orig_special_registers_state->sstatus = csr_read(CSR_SSTATUS);
    orig_special_registers_state->scounteren = csr_read(CSR_SCOUNTEREN);
    return 0;
}

int set_special_registers(void)
{
    int err = store_special_registers();
    CHECK_ERR("set_special_registers");
    return err;
}

void restore_special_registers(void)
{
    if (orig_special_registers_state) {
        if (orig_special_registers_state->scounteren) {
            csr_write(CSR_SCOUNTEREN, orig_special_registers_state->scounteren);
        }
        memset(orig_special_registers_state, 0, sizeof(special_registers_t));
    }
}

// =================================================================================================
int init_special_register_manager(void)
{
    orig_special_registers_state = CHECKED_ZALLOC(sizeof(special_registers_t));
    return 0;
}

void free_special_register_manager(void) { SAFE_FREE(orig_special_registers_state); }
