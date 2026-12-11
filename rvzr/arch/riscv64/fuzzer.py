"""
File: riscv64 implementation of the fuzzer

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
from __future__ import annotations

from typing import TYPE_CHECKING, List, Generator
from contextlib import contextmanager
import tempfile
import os

from rvzr.fuzzer import Fuzzer, ArchitecturalFuzzer, ArchDiffFuzzer
from rvzr.traces import HTrace
from rvzr.tc_components.test_case_data import InputData
from rvzr.tc_components.test_case_code import TestCaseProgram
from rvzr.stats import FuzzingStats
from rvzr.config import CONF
from .executor import RISCV64Executor

if TYPE_CHECKING:
    from rvzr.asm_parser import AsmParser
    from rvzr.elf_parser import ELFParser
    from rvzr.code_generator import CodeGenerator
    from rvzr.executor import Executor

STAT = FuzzingStats()


# ==================================================================================================
# RISCV64-specific Implementation of the Fuzzer
# ==================================================================================================
class RISCV64Fuzzer(Fuzzer):
    """
    Implementation of the standard fuzzing mode for the riscv64 architecture.
    """

    executor: RISCV64Executor

    def _filter(self, test_case: TestCaseProgram, inputs: List[InputData]) -> bool:
        if not CONF.enable_speculation_filter and not CONF.enable_observation_filter:
            return False

        reps = CONF.executor_filtering_repetitions

        with _quick_and_dirty_mode(self.executor):
            try:
                self.executor.load_test_case(test_case)
                org_htraces = self.executor.trace_test_case(inputs, reps)
            except IOError:
                return True

            if self._speculation_filter(org_htraces):
                return True

            if self._observation_filter(test_case, inputs, reps, org_htraces):
                return True

            return False

    def _speculation_filter(self, htraces: List[HTrace]) -> bool:
        """
        Filter out test cases that do not trigger branch mispredictions.
        On RISC-V, PFC3 (index 3) reads hpmcounter4 configured for SBI_PMU_HW_BRANCH_MISSES.
        """
        if not CONF.enable_speculation_filter:
            return False

        for htrace in htraces:
            pfc_values = htrace.get_max_pfc()
            if pfc_values[0] == 0:  # zero instret indicates an error; do not filter
                return False
            if pfc_values[3] > 0:  # at least one branch misprediction observed
                return False
        STAT.spec_filter += 1
        return True

    def _observation_filter(self, test_case: TestCaseProgram, inputs: List[InputData], reps: int,
                            org_htraces: List[HTrace]) -> bool:
        if not CONF.enable_observation_filter:
            return False

        with tempfile.NamedTemporaryFile(delete=False) as fenced:
            fenced_name = fenced.name
        fenced_test_case = _create_fenced_test_case(test_case.asm_path(), fenced_name,
                                                    self.asm_parser, self.code_gen, self.elf_parser)
        try:
            self.executor.load_test_case(fenced_test_case)
            fenced_htraces = self.executor.trace_test_case(inputs, reps)
        except IOError:
            return True
        os.remove(fenced.name)

        traces_match = True
        for i, _ in enumerate(inputs):
            if not self.analyser.htraces_are_equivalent(fenced_htraces[i], org_htraces[i]):
                traces_match = False
                break
        if traces_match:
            STAT.observ_filter += 1
            return True

        return False


# ==================================================================================================
# Non-standard Fuzzers
# ==================================================================================================
class RISCV64ArchitecturalFuzzer(ArchitecturalFuzzer):
    """
    RISCV64-specific implementation of the ArchitecturalFuzzer.
    """


class RISCV64ArchDiffFuzzer(ArchDiffFuzzer):
    """
    RISCV64-specific implementation of the ArchDiffFuzzer.
    """

    @staticmethod
    def _create_fenced_test_case(original_asm: str, fenced_asm: str, asm_parser: AsmParser,
                                 generator: CodeGenerator,
                                 elf_parser: ELFParser) -> TestCaseProgram:
        return _create_fenced_test_case(original_asm, fenced_asm, asm_parser, generator, elf_parser)


# ==================================================================================================
# Helper functions
# ==================================================================================================
@contextmanager
def _quick_and_dirty_mode(executor: Executor) -> Generator[None, None, None]:
    try:
        executor.set_quick_and_dirty(True)
        yield
    finally:
        executor.set_quick_and_dirty(False)


def _create_fenced_test_case(original_asm: str, fenced_asm: str, asm_parser: AsmParser,
                             generator: CodeGenerator, elf_parser: ELFParser) -> TestCaseProgram:
    """ Add speculation fences after instructions in the test case """
    branch_prefixes = ("b", "j", "call", "ret")
    with open(original_asm, 'r') as f:
        with open(fenced_asm, 'w') as fenced_file:
            for line in f:
                fenced_file.write(line)
                stripped = line.strip().lower()
                if not stripped:
                    continue
                first_tok = stripped.split()[0]
                if stripped[0] not in ["#", "/", "."] \
                        and "macro" not in stripped \
                        and not first_tok.startswith(branch_prefixes):
                    fenced_file.write('fence rw, rw\n')
    fenced_test_case = asm_parser.parse_file(fenced_asm, generator, elf_parser)
    return fenced_test_case
