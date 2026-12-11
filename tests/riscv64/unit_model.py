"""
Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
# pylint: disable=missing-function-docstring
# pylint: disable=missing-class-docstring

import unittest
from pathlib import Path
from typing import List, Tuple

from rvzr.arch.riscv64.target_desc import RISCV64TargetDesc
from rvzr.config import CONF
from rvzr.data_generator import DataGenerator
from rvzr.elf_parser import ELFParser
from rvzr.factory import get_asm_parser, get_model, get_program_generator
from rvzr.isa_spec import InstructionSet
from rvzr.logs import update_logging_after_config_change
from rvzr.tc_components.test_case_data import InputData
from rvzr.traces import CTrace

test_path = Path(__file__).resolve()
test_dir = test_path.parent


class RISCV64ModelTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        CONF.instruction_set = "riscv64"
        CONF.set_to_arch_defaults()
        CONF.logging_modes = []
        update_logging_after_config_change()

    def _trace_asm(self,
                   asm_relpath: str,
                   obs: str,
                   exec_clause: str,
                   n_inputs: int = 4,
                   mismatch_mode: bool = False) -> Tuple[List[CTrace], List[InputData]]:
        CONF.contract_observation_clause = obs
        CONF.contract_execution_clause = [exec_clause]
        CONF.model_backend = "unicorn"

        isa = InstructionSet((test_dir / "min_riscv64.json").absolute().as_posix())
        gen = get_program_generator(CONF.program_generator_seed, isa)
        parser = get_asm_parser(isa)
        elf_parser = ELFParser(RISCV64TargetDesc())
        tc = parser.parse_file((test_dir / asm_relpath).absolute().as_posix(), gen, elf_parser)

        data_gen = DataGenerator(1234)
        inputs = data_gen.generate(n_inputs, tc.n_actors())
        model = get_model((0x2000000, 0x1000000), enable_mismatch_check_mode=mismatch_mode)
        model.load_test_case(tc)
        traces = model.trace_test_case(inputs, 30)
        return traces, inputs

    def test_seq_model_basic(self) -> None:
        traces, _ = self._trace_asm("asm/direct_jumps.asm", "ct", "seq", mismatch_mode=True)
        # direct_jumps.asm sets a0 = 1, jumps over li a0, 2, adds 3 -> a0 == 4
        for trace in traces:
            entries = trace.get_typed()
            self.assertEqual(entries[0].value, 4)

    def test_seq_vs_cond_spectre_v1(self) -> None:
        seq_traces, _ = self._trace_asm("asm/spectre_v1.asm", "ct", "seq", n_inputs=10)
        cond_traces, _ = self._trace_asm("asm/spectre_v1.asm", "ct", "cond", n_inputs=10)

        # Under cond speculation, mispredicting `beq a1, zero, .l1` speculatively executes
        # the secret-dependent load even when a1 == 0, producing strictly longer traces
        # on at least one input compared to sequential execution.
        has_extra_spec_trace = any(
            len(c.get_typed()) > len(s.get_typed())
            for s, c in zip(seq_traces, cond_traces)
        )
        self.assertTrue(has_extra_spec_trace,
                        "RISCV64CondSpeculator did not speculate across conditional branch")
