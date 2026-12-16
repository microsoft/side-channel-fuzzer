"""
File: Parsing of assembly files into our internal representation (TestCaseCode).
      This file contains riscv64-specific code.

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
from __future__ import annotations
from typing import TYPE_CHECKING, List

from rvzr.asm_parser import AsmParser, AsmLineParser, AsmParserError
from rvzr.instruction_spec import OT, InstructionSpec

from .target_desc import RISCV64TargetDesc

if TYPE_CHECKING:
    from rvzr.isa_spec import InstructionSet
    from rvzr.target_desc import TargetDesc


# ==================================================================================================
# Private: Parser of assembly lines in RISC-V syntax
# ==================================================================================================
class _RISCV64LineParser(AsmLineParser):
    """ Parser of assembly lines in RISC-V 64-bit syntax """
    _target_desc: RISCV64TargetDesc
    _curr_ln: int

    def __init__(self, isa_spec: InstructionSet, target_desc: RISCV64TargetDesc) -> None:
        super().__init__(isa_spec, target_desc)
        self._comment_char = "#"

    # ----------------------------------------------------------------------------------------------
    # Implementation of ISA-specific hooks
    def _tokenize(self, line: str) -> List[str]:
        # Also strip C++ style comments if present
        if "//" in line:
            line = line.split("//")[0].strip()
        line = line.strip()
        if not line:
            raise AsmParserError(self._curr_ln, "Empty instruction line")

        parts = line.split(None, 1)
        name = parts[0]
        if len(parts) == 1:
            return [name]

        operands = [op.strip() for op in parts[1].split(",") if op.strip()]
        return [name] + operands

    def _get_instruction_name(self, line: str, tokens: List[str]) -> str:
        return tokens[0]

    def _get_instruction_operands(self, _: str, __: str, tokens: List[str]) -> List[str]:
        """ Get the list of operand strings from the tokens """
        return tokens[1:]

    def _get_initial_candidate_specs(self, _: str, name: str) -> List[InstructionSpec]:
        """ Get the list of candidate specs for an instruction with the given name """
        return self._instruction_map.get(name, [])

    def _check_if_spec_matches(self, spec: InstructionSpec, operands_raw: List[str]) -> bool:
        """ Check if the given spec matches the given list of operand strings """
        # pylint: disable=too-many-return-statements  # justified for selectors
        # pylint: disable=too-many-branches  # justified for selectors
        if len(spec.operands) != len(operands_raw):
            return False

        for op_id, op_raw in enumerate(operands_raw):
            op_spec = spec.operands[op_id]

            # match label
            if op_raw.startswith("."):
                if op_spec.type != OT.LABEL:
                    return False
                continue

            # match memory address: offset(reg) or (reg)
            if "(" in op_raw and ")" in op_raw:
                if op_spec.type not in [OT.AGEN, OT.MEM]:
                    return False
                continue

            # match register
            if op_spec.type == OT.REG:
                if op_raw not in op_spec.values:
                    return False
                continue

            # match immediate value (numeric or keyword like rw/iorw for fence)
            if op_spec.type == OT.IMM:
                if self._is_int(op_raw) or op_raw in op_spec.values:
                    continue
                return False

            # no match
            return False
        return True

    @staticmethod
    def _is_int(s: str) -> bool:
        try:
            int(s, 0)
            return True
        except ValueError:
            return False


# ==================================================================================================
# Public Interface: Parser of RISC-V 64-bit assembly files
# ==================================================================================================
class RISCV64AsmParser(AsmParser):
    """ Implementation of the AsmParser interface for RISC-V 64-bit assembly files """

    def __init__(self, isa_spec: InstructionSet, target_desc: TargetDesc) -> None:
        super().__init__(isa_spec, target_desc)
        assert isinstance(target_desc, RISCV64TargetDesc)
        self._line_parser = _RISCV64LineParser(isa_spec, target_desc)
        self._asm_patcher.set_macro_placeholder("nop; nop; nop")
