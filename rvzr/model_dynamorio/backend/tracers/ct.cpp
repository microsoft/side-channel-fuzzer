///
/// File: Constant-time (CT) Tracer implementation and its variants
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#include <cstddef>

#include <dr_api.h> // NOLINT
#include <dr_defines.h>
#include <dr_ir_macros.h>
#include <dr_ir_macros_x86.h>
#include <dr_ir_opnd.h>
#include <dr_ir_utils.h>
#include <drutil.h>

#include "tracers/ct.hpp"
#include "util.hpp"

void TracerCT::observe_instruction(instr_obs_t instr, dr_mcontext_t *mc, void *dc,
                                   unsigned int spec_level)
{
    TracerABC::observe_instruction(instr, mc, dc, spec_level);

    // Nothing to do if tracing is off
    if (not tracing_on) {
        return;
    }

    record_pc(instr, spec_level);
}

void TracerCT::observe_mem_access(bool is_write, void *address, uint64_t size)
{
    TracerABC::observe_mem_access(is_write, address, size);

    // Nothing to do if tracing is off
    if (not tracing_on) {
        return;
    }

    record_mem_access(is_write, address, size);
}

void TracerCTVariableLatency::observe_instruction(instr_obs_t instr, dr_mcontext_t *mc, void *dc,
                                                  unsigned int spec_level)
{
    TracerCT::observe_instruction(instr, mc, dc, spec_level);
    in_division = false;
    if (not tracing_on)
        return;

    instr_t *decoded = decoder.get_decoded_instr(dc, reinterpret_cast<byte *>(instr.pc));
    const int opcode = instr_get_opcode(decoded);
    in_division = opcode == OP_div || opcode == OP_idiv;
    if (not in_division)
        return;

    const opnd_t divisor = instr_get_src(decoded, 0);
    if (opnd_is_reg(divisor)) {
        record_value(reg_get_value(opnd_get_reg(divisor), mc));
    }

    // Match Unicorn's operand order; DynamoRIO lists the high dividend half first.
    const opnd_size_t width = opnd_get_size(divisor);
    if (width == OPSZ_1) {
        record_value(reg_get_value(DR_REG_AX, mc));
    } else {
        record_value(reg_get_value(reg_resize_to_opsz(DR_REG_RAX, width), mc));
        record_value(reg_get_value(reg_resize_to_opsz(DR_REG_RDX, width), mc));
    }
    taint_tracker.taint(taint_entry_type_t::TAINT_ENTRY_SRC_REGS);
}

void TracerCTVariableLatency::observe_mem_access(bool is_write, void *address, uint64_t size)
{
    TracerCT::observe_mem_access(is_write, address, size);
    if (not tracing_on || is_write || not in_division)
        return;

    uint64_t value = 0;
    DR_ASSERT(size > 0);
    DR_ASSERT(size <= sizeof(value));
    // An unreadable divisor produces a fault rather than a value observation.
    if (dr_safe_read(address, size, &value, nullptr)) {
        record_value(value);
        taint_tracker.taint(taint_entry_type_t::TAINT_ENTRY_LOAD_VALUE);
    }
}

void TracerCTVariableLatency::record_value(uint64_t value)
{
    trace.push_back({.addr = value,
                     .size = 0,
                     .spec_level = static_cast<uint8_t>(cur_spec_level),
                     .type = trace_entry_type_t::ENTRY_VALUE});
}
