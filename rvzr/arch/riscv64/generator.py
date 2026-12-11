"""
File: riscv64 implementation of the test case generator

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
from __future__ import annotations

import math
from typing import List, Dict, TYPE_CHECKING, Tuple, Callable, Literal

from rvzr.code_generator import CodeGenerator, Pass, Printer
from rvzr.sandbox import SandboxLayout, DataArea
from rvzr.instruction_spec import InstructionSpec
from rvzr.tc_components.instruction import Instruction, Operand, RegisterOp, \
    MemoryOp, ImmediateOp, AgenOp
from rvzr.tc_components.test_case_code import TestCaseProgram, BasicBlock, InstructionNode

from .target_desc import RISCV64TargetDesc

if TYPE_CHECKING:
    from rvzr.elf_parser import ELFParser
    from rvzr.asm_parser import AsmParser
    from rvzr.isa_spec import InstructionSet
    from rvzr.target_desc import TargetDesc


# ==================================================================================================
# Private: Assembly Printing
# ==================================================================================================
class _RISCV64Printer(Printer):

    def __init__(self, target_desc: RISCV64TargetDesc) -> None:
        super().__init__(target_desc)
        self.prologue_template = [".option norvc\n"]
        self.epilogue_template = [
            ".section .data.main\n",
            ".test_case_exit: nop\n",
        ]

    def _instruction_to_str(self, inst: Instruction) -> str:
        if inst.name == "macro":
            return self._macro_to_str(inst)

        operands_str = ", ".join([self._operand_to_str(op) for op in inst.operands])
        if inst.is_instrumentation:
            comment = "# instrumentation"
        elif inst.is_noremove:
            comment = "# noremove"
        else:
            comment = ""
        if operands_str:
            return f"{inst.name} {operands_str} {comment}".rstrip()
        return f"{inst.name} {comment}".rstrip()

    def _operand_to_str(self, op: Operand) -> str:
        if isinstance(op, (MemoryOp, AgenOp)):
            if "(" in op.value and ")" in op.value:
                return op.value
            return f"0({op.value})"
        if isinstance(op, ImmediateOp):
            return f"{op.value}"
        return op.value

    def _macro_to_str(self, inst: Instruction) -> str:
        macro_placeholder = "nop; nop; nop"
        if inst.operands[1].value.lower() == ".noarg":
            return f".macro{inst.operands[0].value}: {macro_placeholder}"
        return f".macro{inst.operands[0].value}{inst.operands[1].value}: {macro_placeholder}"


# ==================================================================================================
# Private: Collection of Instrumentation Passes
# ==================================================================================================

_DispatcherKey = Literal["memory"]
_SandboxDispatcher = Dict[_DispatcherKey, Tuple[List[InstructionNode],
                                                Callable[[InstructionNode, BasicBlock], None]]]


class _RISCV64SandboxPass(Pass):
    """
    A pass that instruments the test case to prevent out-of-sandbox memory accesses
    and misaligned accesses.

    NOTE: In contrast to x86, RISC-V does not fault on division by zero or signed overflow,
    so division instructions do not require sandboxing.
    """

    def __init__(self, target_desc: TargetDesc) -> None:
        super().__init__()
        self.target_desc = target_desc

        size_of_directly_accessible_memory = SandboxLayout.data_area_size(DataArea.MAIN) \
            + SandboxLayout.data_area_size(DataArea.FAULTY)
        mask_width = int(math.log(size_of_directly_accessible_memory, 2))
        self.sandbox_shift_amount = str(64 - mask_width)

    def run_on_test_case(self, test_case: TestCaseProgram) -> None:
        dispatcher: _SandboxDispatcher = {
            "memory": ([], self._sandbox_memory_access),
        }

        for bb in test_case.iter_basic_blocks():
            dispatcher["memory"][0].clear()

            # collect all instructions that require sandboxing
            for node in bb.iter_nodes():
                inst = node.instruction
                if inst.is_instrumentation or inst.is_from_template:
                    continue

                if inst.has_mem_operand(True):
                    dispatcher["memory"][0].append(node)

            # sandbox them
            for _, (nodes, sandbox_func) in dispatcher.items():
                for node in nodes:
                    sandbox_func(node, bb)

    def _sandbox_memory_access(self, node: InstructionNode, parent: BasicBlock) -> None:
        """
        Force memory accesses into [s0, s0 + MAIN_AREA_SIZE + FAULTY_AREA_SIZE) aligned to 8B
        """

        instr = node.instruction
        mem_operands = instr.get_mem_operands(True)
        implicit_mem_operands = \
            instr.get_mem_operands(include_explicit=False, include_implicit=True)

        if mem_operands and not implicit_mem_operands:
            assert len(mem_operands) == 1, \
                f"Instructions with multiple memory accesses are not yet supported: {instr.name}"
            mem_operand = mem_operands[0]
            base_reg = mem_operand.get_base_register()
            assert base_reg is not None, f"Failed to extract base register from {mem_operand.value}"
            address_reg = base_reg.value

            # Mask to lower mask_width bits using slli/srli (andi only accepts 12-bit signed imm)
            shift_left = Instruction("slli", is_instrumentation=True) \
                .add_op(RegisterOp(address_reg, 64, False, True)) \
                .add_op(RegisterOp(address_reg, 64, True, False)) \
                .add_op(ImmediateOp(self.sandbox_shift_amount, 6))
            parent.insert_before(node, shift_left)

            shift_right = Instruction("srli", is_instrumentation=True) \
                .add_op(RegisterOp(address_reg, 64, False, True)) \
                .add_op(RegisterOp(address_reg, 64, True, False)) \
                .add_op(ImmediateOp(self.sandbox_shift_amount, 6))
            parent.insert_before(node, shift_right)

            # Align down to 8 bytes so ld/sd/lw/sw/lh/sh never trap on misalignment
            # or straddle the boundary between main_area and faulty_area
            align_addr = Instruction("andi", is_instrumentation=True) \
                .add_op(RegisterOp(address_reg, 64, False, True)) \
                .add_op(RegisterOp(address_reg, 64, True, False)) \
                .add_op(ImmediateOp("-8", 12))
            parent.insert_before(node, align_addr)

            # Add actor memory base register (s0)
            add_base = Instruction("add", is_instrumentation=True) \
                .add_op(RegisterOp(address_reg, 64, False, True)) \
                .add_op(RegisterOp(address_reg, 64, True, False)) \
                .add_op(RegisterOp("s0", 64, True, False))
            parent.insert_before(node, add_base)
            return

        raise NotImplementedError("Implicit memory accesses are not yet supported")

    @staticmethod
    def requires_sandbox(inst: InstructionSpec) -> bool:
        """ Check if the instruction requires instrumentation to prevent faults """
        if inst.has_mem_operand:
            return True
        return False


class _RISCV64BranchPass(Pass):
    """
    Improve branch diversity in randomly generated RISC-V test cases so that
    branch-predicting CPUs observe both taken and not-taken outcomes across inputs:
    1. Replace degenerate `rs1 == rs2` comparisons with distinct registers.
    2. Mask `beq`/`bne` operands to 2-bit values (`andi rs, rs, 3`) for a 25%/75% split
       that trains the branch predictor and reliably induces mispredictions.
    """

    _COND_BRANCHES = {"beq", "bne", "blt", "bge", "bltu", "bgeu"}
    _EQ_BRANCHES = {"beq", "bne"}

    def __init__(self, target_desc: TargetDesc) -> None:
        super().__init__()
        self._usable_regs: List[str] = list(target_desc.registers_by_size.get(64, []))

    def run_on_test_case(self, test_case: TestCaseProgram) -> None:
        for bb in test_case.iter_basic_blocks():
            for term in bb.terminators:
                if term.is_instrumentation or term.is_from_template:
                    continue
                name = term.name.lower()
                if name not in self._COND_BRANCHES:
                    continue
                reg_ops = [op for op in term.operands if isinstance(op, RegisterOp)]
                if len(reg_ops) != 2:
                    continue
                rs1, rs2 = reg_ops[0], reg_ops[1]
                if rs1.value == rs2.value and len(self._usable_regs) > 1:
                    alt_regs = [r for r in self._usable_regs if r != rs1.value]
                    idx = self._usable_regs.index(rs1.value) \
                        if rs1.value in self._usable_regs else 0
                    rs2.value = alt_regs[idx % len(alt_regs)]
                if name in self._EQ_BRANCHES:
                    for reg in (rs1.value, rs2.value):
                        mask = Instruction("andi", is_instrumentation=True) \
                            .add_op(RegisterOp(reg, 64, False, True)) \
                            .add_op(RegisterOp(reg, 64, True, False)) \
                            .add_op(ImmediateOp("3", 12))
                        bb.insert_after(bb.get_last(), mask)


# ==================================================================================================
# Public Interface
# ==================================================================================================
class RISCV64Generator(CodeGenerator):
    """ riscv64-specific implementation of the test case program generator """

    def __init__(self, seed: int, instruction_set: InstructionSet, target_desc: TargetDesc,
                 asm_parser: AsmParser, elf_parser: ELFParser) -> None:
        super().__init__(seed, instruction_set, target_desc, asm_parser, elf_parser)
        assert isinstance(self._target_desc, RISCV64TargetDesc)

        self._passes = [
            _RISCV64SandboxPass(self._target_desc),
            _RISCV64BranchPass(self._target_desc),
        ]
        self._printer = _RISCV64Printer(self._target_desc)
