/// File:
///  - Guest page table management (RISC-V placeholder)
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#include "actor.h"
#include "main.h"
#include "page_tables_guest.h"
#include "sandbox_manager.h"
#include "shortcuts.h"

int map_sandbox_to_guest_memory(void)
{
    UNIMPLEMENTED("map_sandbox_to_guest_memory");
}

void set_faulty_page_guest_permissions(void) { return; }
void restore_faulty_page_guest_permissions(void) { return; }
void set_faulty_page_ept_permissions(void) { return; }
void restore_faulty_page_ept_permissions(void) { return; }

int dbg_dump_guest_page_tables(int actor_id) { return 0; }
int dbg_dump_ept(int actor_id) { return 0; }

int allocate_guest_page_tables(void) { return 0; }
void free_guest_page_tables(void) {}
