"""
File: Collection of simple instruction-based speculators for the Unicorn model.

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
from __future__ import annotations
from typing import TYPE_CHECKING, Dict, Tuple, Callable, Final, Optional
from unicorn import UC_MEM_WRITE

import unicorn.x86_const as ucc  # type: ignore # no type hints for this library
import unicorn.arm64_const as aucc  # type: ignore # no type hints for this library
try:
    import unicorn.riscv_const as rvu  # type: ignore # Unicorn 2.x only
except ImportError:
    rvu = None  # type: ignore

from .speculator_abc import UnicornSpeculator
from ..config import CONF

if TYPE_CHECKING:
    from .model import UnicornModel
    from .taint_tracker import UnicornTaintTracker
    from ..target_desc import TargetDesc

FLAGS_CF = 0b000000000001
FLAGS_PF = 0b000000000100
FLAGS_AF = 0b000000010000
FLAGS_ZF = 0b000001000000
FLAGS_SF = 0b000010000000
FLAGS_TF = 0b000100000000
FLAGS_IF = 0b001000000000
FLAGS_DF = 0b010000000000
FLAGS_OF = 0b100000000000

FLAGS_N: Final[int] = 1 << 31
FLAGS_Z: Final[int] = 1 << 30
FLAGS_C: Final[int] = 1 << 29
FLAGS_V: Final[int] = 1 << 28


class SeqSpeculator(UnicornSpeculator):
    """
    Trivial speculator that does not implement any speculation; that is, it models
    sequential execution of all instructions
    """

    is_sequential: bool = True


_CondBranchFlipper = Callable[[bytearray, int, int], Tuple[bytearray, bool, bool]]


# ==================================================================================================
# Conditional branch prediction (Spectre v1)
# ==================================================================================================
class X86CondSpeculator(UnicornSpeculator):
    """
    Speculator for conditional branch mispredicitons.
    Forces all cond. branches to speculatively go into a wrong target
    """

    jumps = {
        # c - the byte code of the instruction
        # f - the value of EFLAGS
        0x70:
            lambda c, f, r: (c[1:], f & FLAGS_OF != 0, False),  # JO
        0x71:
            lambda c, f, r: (c[1:], f & FLAGS_OF == 0, False),  # JNO
        0x72:
            lambda c, f, r: (c[1:], f & FLAGS_CF != 0, False),  # JB
        0x73:
            lambda c, f, r: (c[1:], f & FLAGS_CF == 0, False),  # JAE
        0x74:
            lambda c, f, r: (c[1:], f & FLAGS_ZF != 0, False),  # JZ
        0x75:
            lambda c, f, r: (c[1:], f & FLAGS_ZF == 0, False),  # JNZ
        0x76:
            lambda c, f, r: (c[1:], f & FLAGS_CF != 0 or f & FLAGS_ZF != 0, False),  # JNA
        0x77:
            lambda c, f, r: (c[1:], f & FLAGS_CF == 0 and f & FLAGS_ZF == 0, False),  # JNBE
        0x78:
            lambda c, f, r: (c[1:], f & FLAGS_SF != 0, False),  # JS
        0x79:
            lambda c, f, r: (c[1:], f & FLAGS_SF == 0, False),  # JNS
        0x7A:
            lambda c, f, r: (c[1:], f & FLAGS_PF != 0, False),  # JP
        0x7B:
            lambda c, f, r: (c[1:], f & FLAGS_PF == 0, False),  # JPO
        0x7C:
            lambda c, f, r: (c[1:], (f & FLAGS_SF == 0) != (f & FLAGS_OF == 0), False),  # JNGE
        0x7D:
            lambda c, f, r: (c[1:], (f & FLAGS_SF == 0) == (f & FLAGS_OF == 0), False),  # JNL
        0x7E:
            lambda c, f, r: (
                c[1:],
                f & FLAGS_ZF != 0 or (f & FLAGS_SF == 0) != (f & FLAGS_OF == 0),
                False,
            ),
        0x7F:
            lambda c, f, r: (
                c[1:],
                f & FLAGS_ZF == 0 and (f & FLAGS_SF == 0) == (f & FLAGS_OF == 0),
                False,
            ),
        0xE0:
            lambda c, f, r: (c[1:], r != 1 and (f & FLAGS_ZF == 0), True),  # LOOPNE
        0xE1:
            lambda c, f, r: (c[1:], r != 1 and (f & FLAGS_ZF != 0), True),  # LOOPE
        0xE2:
            lambda c, f, r: (c[1:], r != 1, True),  # LOOP
        0xE3:
            lambda c, f, r: (c[1:], r == 0, False),  # J*CXZ
        0x0F:
            lambda c, f, r: X86CondSpeculator.multibyte_jmp.get(c[1], (lambda _, __, ___:
                                                                       ([0], False, False)))
            (c, f, r),
    }

    multibyte_jmp: Final[Dict[int, _CondBranchFlipper]] = {
        0x80:
            lambda c, f, r: (c[2:], f & FLAGS_OF != 0, False),  # JO
        0x81:
            lambda c, f, r: (c[2:], f & FLAGS_OF == 0, False),  # JNO
        0x82:
            lambda c, f, r: (c[2:], f & FLAGS_CF != 0, False),  # JB
        0x83:
            lambda c, f, r: (c[2:], f & FLAGS_CF == 0, False),  # JAE
        0x84:
            lambda c, f, r: (c[2:], f & FLAGS_ZF != 0, False),  # JE
        0x85:
            lambda c, f, r: (c[2:], f & FLAGS_ZF == 0, False),  # JNE
        0x86:
            lambda c, f, r: (c[2:], f & FLAGS_CF != 0 or f & FLAGS_ZF != 0, False),  # JBE
        0x87:
            lambda c, f, r: (c[2:], f & FLAGS_CF == 0 and f & FLAGS_ZF == 0, False),  # JA
        0x88:
            lambda c, f, r: (c[2:], f & FLAGS_SF != 0, False),  # JS
        0x89:
            lambda c, f, r: (c[2:], f & FLAGS_SF == 0, False),  # JNS
        0x8A:
            lambda c, f, r: (c[2:], f & FLAGS_PF != 0, False),  # JP
        0x8B:
            lambda c, f, r: (c[2:], f & FLAGS_PF == 0, False),  # JPO
        0x8C:
            lambda c, f, r: (c[2:], (f & FLAGS_SF == 0) != (f & FLAGS_OF == 0), False),  # JNGE
        0x8D:
            lambda c, f, r: (c[2:], (f & FLAGS_SF == 0) == (f & FLAGS_OF == 0), False),  # JNL
        0x8E:
            lambda c, f, r: (
                c[2:],
                f & FLAGS_ZF != 0 or (f & FLAGS_SF == 0) != (f & FLAGS_OF == 0),
                False,
            ),
        0x8F:
            lambda c, f, r: (
                c[2:],
                f & FLAGS_ZF == 0 and (f & FLAGS_SF == 0) == (f & FLAGS_OF == 0),
                False,
            ),
    }

    def __init__(self, target_desc: TargetDesc, model: UnicornModel,
                 taint_tracker: UnicornTaintTracker) -> None:
        super().__init__(target_desc, model, taint_tracker)
        assert CONF.instruction_set == "x86-64"

    def _speculate_instruction(self, address: int, size: int) -> None:
        if self._max_nesting_reached():  # reached max spec. window? skip
            return

        # if the instruction is undefined, Unicorn will return a huge value as size
        # skip those
        if size > 15:  # 15 bytes is max instr size on Intel
            return

        # decode the instruction
        code: bytearray = self._emulator.mem_read(address, size)
        flags: int = self._emulator.reg_read(self._uc_target_desc.flags_register)  # type: ignore
        rcx: int = self._emulator.reg_read(ucc.UC_X86_REG_RCX)  # type: ignore
        target, will_jump, is_loop = self.decode(code, flags, rcx)

        # not a a cond. jump? ignore
        if not target:
            return

        # LOOP instructions must also decrement RCX
        if is_loop:
            self._emulator.reg_write(ucc.UC_X86_REG_RCX, rcx - 1)

        # Take a checkpoint
        next_instr = address + size + target if will_jump else address + size
        self._checkpoint(next_instr)

        # Simulate misprediction
        if will_jump:
            self._emulator.reg_write(ucc.UC_X86_REG_RIP, address + size)
        else:
            self._emulator.reg_write(ucc.UC_X86_REG_RIP, address + size + target)

    def decode(self, code: bytearray, flags: int, rcx: int) -> Tuple[int, bool, bool]:
        """
        Decodes the instruction encoded in `code` and, if it's a conditional jump,
        returns its expected target, whether it will jump to the target (based
        on the `flags` value), and whether it is a LOOP instruction
        """
        calculate_target = \
            self.jumps.get(code[0], (lambda _, __, ___: ([0], False, False)))
        target, will_jump, is_loop = calculate_target(code, flags, rcx)  # type: ignore
        if len(target) == 1:
            return target[0], will_jump, is_loop
        return int.from_bytes(target, byteorder='little', signed=True), will_jump, is_loop


class ARM64CondSpeculator(UnicornSpeculator):
    """
    Speculator for conditional branch mispredictions on ARM64.
    Forces all cond. branches to speculatively go into a wrong target
    """

    def __init__(self, target_desc: TargetDesc, model: UnicornModel,
                 taint_tracker: UnicornTaintTracker) -> None:
        super().__init__(target_desc, model, taint_tracker)
        assert CONF.instruction_set == "arm64"

    def _speculate_instruction(self, address: int, size: int) -> None:
        if self._max_nesting_reached():  # reached max spec. window? skip
            return

        # decode the instruction
        code: bytearray = self._emulator.mem_read(address, size)
        flags: int = self._emulator.reg_read(self._uc_target_desc.flags_register)  # type: ignore
        target_offset, will_jump = self.decode(code, flags)

        # not a a cond. jump? ignore
        if not target_offset:
            return

        # Take a checkpoint
        next_instr = address + size + target_offset if will_jump else address + size
        self._checkpoint(next_instr)

        # Simulate misprediction
        target_addr = address + size if will_jump else address + size + target_offset
        self._emulator.reg_write(self._uc_target_desc.pc_register, target_addr)

    def decode(self, code: bytearray, flags: int) -> Tuple[int, bool]:
        """
        Decodes the instruction encoded in `code` and, if it's a conditional jump,
        returns its expected target and whether it will jump to the target (based
        on the `flags` value).
        """
        instruction = int.from_bytes(code, byteorder='little')
        first_byte = instruction >> 24
        if first_byte == 0x54 and instruction & 0x10 == 0:
            # B.cond instruction
            return self._decode_b_cond(instruction, flags)

        if 0xb4 <= first_byte <= 0xb7 or 0x34 <= first_byte <= 0x37:
            # CBZ/CBNZ/TBZ/TBNZ
            return self._decode_cb_tb(instruction, first_byte)
        return (0, False)

    def _decode_b_cond(self, instruction: int, flags: int) -> Tuple[int, bool]:
        target = self._twos_complement(instruction >> 5, 19)
        condition = instruction & 0xf
        n = (flags & FLAGS_N) != 0
        z = (flags & FLAGS_Z) != 0
        c = (flags & FLAGS_C) != 0
        v = (flags & FLAGS_V) != 0
        # table here is useful:
        # https://community.arm.com/arm-community-blogs/b/
        # architectures-and-processors-blog/posts/condition-codes-1-condition-flags-and-codes
        will_jump = [
            z,  # 0 = b.eq "equal"
            not z,  # 1 = b.ne "not equal"
            c,  # 2 = b.cs "carry set"
            not c,  # 3 = b.cc "carry clear"
            n,  # 4 = b.mi "minus"
            not n,  # 5 = b.pl "plus"
            v,  # 6 = b.vs "overflow set"
            not v,  # 7 = b.vc "overflow clear"
            c and not z,  # 8 = b.hi "higher than"
            not c or z,  # 9 = b.ls "lower or same"
            n == v,  # a = b.ge "greater than or equal"
            n != v,  # b = b.lt "less than"
            not z and n == v,  # c = b.gt "greater than"
            z or n != v,  # d = b.le "less than or equal"
            True,  # e = b.al "always"
            False,  # f = b.nv "never"
        ][condition]
        return (target, will_jump)

    def _decode_cb_tb(self, instruction: int, first_byte: int) -> Tuple[int, bool]:
        # CBZ/CBNZ/TBZ/TBNZ
        register_index = instruction & 0x1f
        is_32bit = first_byte >> 4 == 0x3

        register_value: int
        if register_index < 31:
            # for some reason UC_ARM64_REG_X29 != UC_ARM64_REG_X0 + 29
            uc_reg_id = \
                (aucc.UC_ARM64_REG_X0 + register_index) if register_index <= 28 else \
                (aucc.UC_ARM64_REG_X29 + (register_index - 29))

            register_value = self._emulator.reg_read(uc_reg_id)  # type: ignore
        elif register_index == 31:
            # xzr "zero register"
            register_value = 0
        else:
            raise ValueError(f"Invalid register index {register_index} in CBZ/CBNZ/TBZ/TBNZ")

        if is_32bit:
            register_value &= 0xffff_ffff
        if first_byte & 0xf <= 0x5:
            # CBZ/CBNZ
            target = self._twos_complement(instruction >> 5, 19)
            if first_byte & 0xf == 4:
                # CBZ
                will_jump = register_value == 0
            else:
                # CBNZ
                will_jump = register_value != 0
        else:
            target = self._twos_complement(instruction >> 5, 14)
            bit_number = (instruction >> 19) & 0x1f
            if not is_32bit:
                bit_number += 32
            bit = register_value & (1 << bit_number)
            if first_byte & 0xf == 6:
                # TBZ
                will_jump = bit == 0
            else:
                # TBNZ
                will_jump = bit != 0
        return (target, will_jump)

    @staticmethod
    def _twos_complement(n: int, n_bits: int) -> int:
        n &= (1 << n_bits) - 1
        sign_bit = 1 << (n_bits - 1)
        if n & sign_bit:
            return n - 2 * sign_bit
        return n


class RISCV64CondSpeculator(UnicornSpeculator):
    """
    Speculator for conditional branch mispredictions on RISC-V 64-bit.
    Forces all conditional branches (B-type and compressed C.BEQZ/C.BNEZ)
    to speculatively take the opposite branch target.
    """

    def __init__(self, target_desc: TargetDesc, model: UnicornModel,
                 taint_tracker: UnicornTaintTracker) -> None:
        super().__init__(target_desc, model, taint_tracker)
        assert CONF.instruction_set == "riscv64"
        if rvu is None:
            raise RuntimeError("RISC-V speculator requires Unicorn >= 2.0")
        self._xregs = [
            rvu.UC_RISCV_REG_X0, rvu.UC_RISCV_REG_X1, rvu.UC_RISCV_REG_X2, rvu.UC_RISCV_REG_X3,
            rvu.UC_RISCV_REG_X4, rvu.UC_RISCV_REG_X5, rvu.UC_RISCV_REG_X6, rvu.UC_RISCV_REG_X7,
            rvu.UC_RISCV_REG_X8, rvu.UC_RISCV_REG_X9, rvu.UC_RISCV_REG_X10, rvu.UC_RISCV_REG_X11,
            rvu.UC_RISCV_REG_X12, rvu.UC_RISCV_REG_X13, rvu.UC_RISCV_REG_X14, rvu.UC_RISCV_REG_X15,
            rvu.UC_RISCV_REG_X16, rvu.UC_RISCV_REG_X17, rvu.UC_RISCV_REG_X18, rvu.UC_RISCV_REG_X19,
            rvu.UC_RISCV_REG_X20, rvu.UC_RISCV_REG_X21, rvu.UC_RISCV_REG_X22, rvu.UC_RISCV_REG_X23,
            rvu.UC_RISCV_REG_X24, rvu.UC_RISCV_REG_X25, rvu.UC_RISCV_REG_X26, rvu.UC_RISCV_REG_X27,
            rvu.UC_RISCV_REG_X28, rvu.UC_RISCV_REG_X29, rvu.UC_RISCV_REG_X30, rvu.UC_RISCV_REG_X31,
        ]

    def _speculate_instruction(self, address: int, size: int) -> None:
        if self._max_nesting_reached():
            return

        code: bytearray = self._emulator.mem_read(address, size)
        is_branch, target_offset, will_jump = self.decode(code)
        if not is_branch:
            return

        # In RISC-V, branch offset is relative to the branch instruction's PC (address)
        taken_addr = address + target_offset
        fallthrough_addr = address + size

        next_instr = taken_addr if will_jump else fallthrough_addr
        self._checkpoint(next_instr)

        # Simulate misprediction (go to the opposite path)
        mispred_addr = fallthrough_addr if will_jump else taken_addr
        self._emulator.reg_write(self._uc_target_desc.pc_register, mispred_addr)

    def _read_xreg(self, idx: int) -> int:
        if idx == 0:
            return 0
        val: int = self._emulator.reg_read(self._xregs[idx])  # type: ignore
        return val & 0xFFFFFFFFFFFFFFFF

    @staticmethod
    def _to_signed64(val: int) -> int:
        return val - (1 << 64) if val & (1 << 63) else val

    def decode(self, code: bytearray) -> Tuple[bool, int, bool]:
        """
        Decode a RISC-V instruction and return (is_cond_branch, pc_relative_offset, will_jump).
        """
        if len(code) == 4:
            insn = int.from_bytes(code, byteorder='little')
            if (insn & 0x7f) != 0x63:  # B-type opcode = 0b1100011
                return (False, 0, False)

            funct3 = (insn >> 12) & 0x7
            rs1 = (insn >> 15) & 0x1f
            rs2 = (insn >> 20) & 0x1f
            v1 = self._read_xreg(rs1)
            v2 = self._read_xreg(rs2)

            if funct3 == 0:    # BEQ
                will_jump = v1 == v2
            elif funct3 == 1:  # BNE
                will_jump = v1 != v2
            elif funct3 == 4:  # BLT
                will_jump = self._to_signed64(v1) < self._to_signed64(v2)
            elif funct3 == 5:  # BGE
                will_jump = self._to_signed64(v1) >= self._to_signed64(v2)
            elif funct3 == 6:  # BLTU
                will_jump = v1 < v2
            elif funct3 == 7:  # BGEU
                will_jump = v1 >= v2
            else:
                return (False, 0, False)

            imm = (((insn >> 31) & 0x1) << 12) \
                | (((insn >> 7) & 0x1) << 11) \
                | (((insn >> 25) & 0x3f) << 5) \
                | (((insn >> 8) & 0xf) << 1)
            if imm & (1 << 12):
                imm -= 1 << 13
            return (True, imm, will_jump)

        if len(code) == 2:
            insn = int.from_bytes(code, byteorder='little')
            op = insn & 0x3
            funct3 = (insn >> 13) & 0x7
            if op == 1 and funct3 in (6, 7):  # C.BEQZ / C.BNEZ
                rs1 = 8 + ((insn >> 7) & 0x7)
                v1 = self._read_xreg(rs1)
                will_jump = (v1 == 0) if funct3 == 6 else (v1 != 0)
                imm = (((insn >> 12) & 0x1) << 8) \
                    | (((insn >> 5) & 0x3) << 6) \
                    | (((insn >> 2) & 0x1) << 5) \
                    | (((insn >> 10) & 0x3) << 3) \
                    | (((insn >> 3) & 0x3) << 1)
                if imm & (1 << 8):
                    imm -= 1 << 9
                return (True, imm, will_jump)

        return (False, 0, False)


# ==================================================================================================
# Speculative Store Bypass (Spectre v4)
# ==================================================================================================
class StoreBpasSpeculator(UnicornSpeculator):
    """
    Speculator for speculative store bypasses.
    Speculatively skips memory store if it is followed by a load from the same address.
    """
    _previous_store: Optional[Tuple[int, int, int, int]] = None

    def rollback(self) -> int:
        # if there are any pending speculative store bypasses, cancel them
        self._previous_store = None
        return super().rollback()

    def reset(self) -> None:
        self._previous_store = None
        super().reset()

    def _speculate_mem_access(self, access: int, address: int, size: int, value: int) -> None:
        # Since Unicorn does not have post-instruction hooks,
        # we have to implement it in a dirty way:
        # Save the information about the store here, but execute all the
        # contract logic in a hook before the next instruction (see trace_instruction)
        if access == UC_MEM_WRITE:
            # check for duplicate calls
            if self._previous_store is not None:
                end_addr = address + size
                prev_addr, prev_size = self._previous_store[0:2]
                if address >= prev_addr and end_addr <= (prev_addr + prev_size):
                    prev_val = self._previous_store[3].\
                        to_bytes(prev_size, byteorder='little', signed=self._previous_store[3] < 0)
                    sliced = prev_val[address - prev_addr:end_addr - prev_addr][0]
                    if sliced == value:
                        return
                    raise NotImplementedError("Self-overwriting instructions are not supported")
                raise NotImplementedError("Instructions with multiple stores are not supported")

            # it's not a duplicate - initiate speculation
            old_val: int = self._emulator.mem_read(address, size)  # type: ignore
            self._previous_store = (address, size, old_val, value)

    def _speculate_instruction(self, address: int, _: int) -> None:
        if self._max_nesting_reached():  # reached max spec. window? skip
            self._previous_store = None  # clear pending speculation requests
            return

        if self._previous_store is not None:
            store_addr = self._previous_store[0]
            old_value = bytes(self._previous_store[2])
            new_is_signed = self._previous_store[3] < 0
            new_value = (self._previous_store[3]). \
                to_bytes(self._previous_store[1], byteorder='little', signed=new_is_signed)

            # store a checkpoint (do not include the effects of the current instruction as the
            # speculation was actually triggered by the previous instruction)
            self._checkpoint(address, include_current_inst=False)

            # cancel the previous store but preserve its value
            self._emulator.mem_write(store_addr, old_value)
            self._store_logs[-1].append((store_addr, new_value))
        self._previous_store = None


class X86CondBpasSpeculator(X86CondSpeculator, StoreBpasSpeculator):
    """
    Speculator that combines conditional branch mispredictions and speculative store bypass.
    """

    def _speculate_mem_access(self, access: int, address: int, size: int, value: int) -> None:
        super(StoreBpasSpeculator, self)._speculate_mem_access(access, address, size, value)

    def _speculate_instruction(self, address: int, size: int) -> None:
        super(X86CondSpeculator, self)._speculate_instruction(address, size)
