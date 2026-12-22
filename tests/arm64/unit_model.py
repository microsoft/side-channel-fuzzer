"""
File: Collection of unit tests for the arm64 Unicorn model backend.

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
import unittest
from typing import Any, Dict, List, Optional

from rvzr.model_unicorn.model import ARM64UnicornModel
from rvzr.tc_components.test_case_data import InputData
from rvzr.factory import get_model
from rvzr.config import CONF
from rvzr.data_generator import DataGenerator
from rvzr.logs import update_logging_after_config_change

from .model_common import Inst, InstList, get_default_input, \
    MEM_BASE, CODE_BASE, MAIN_OFFSET, REG_DEFAULT_VALUE


class ARM64UnicornModelTest(unittest.TestCase):
    """Unit tests for the arm64 Unicorn backend adaptor."""

    _prev_conf: Optional[Dict[str, Any]] = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._prev_conf = CONF.snapshot()
        CONF.instruction_set = "arm64"
        CONF.model_backend = "unicorn"
        CONF.disable_generation()
        CONF.logging_modes = []
        update_logging_after_config_change()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._prev_conf is not None:
            CONF.restore(cls._prev_conf)
        update_logging_after_config_change()

    def _get_trace(self, test_case: InstList, input_data: List[InputData],
                   obs_clause: str) -> List[int]:
        CONF.contract_observation_clause = obs_clause
        CONF.contract_execution_clause = ["seq"]
        model = get_model((MEM_BASE, CODE_BASE))
        assert isinstance(model, ARM64UnicornModel)
        model.load_test_case(test_case.to_test_case())
        ctraces = model.trace_test_case(input_data, 1)
        self.assertEqual(len(ctraces), 1)
        return ctraces[0].get_untyped()

    def test_ct_variable_latency_udiv(self) -> None:
        test_case = InstList([
            Inst("udiv x0, x1, x2", 4, 0, 0),
        ])
        input_ = get_default_input()
        ct_trace = self._get_trace(test_case, [input_], "ct")
        variable_latency_trace = self._get_trace(test_case, [input_], "ct-variable-latency")

        # The operand values follow the udiv's PC entry.
        operands = [REG_DEFAULT_VALUE, REG_DEFAULT_VALUE]  # x1, x2
        self.assertEqual(variable_latency_trace, ct_trace[:1] + operands + ct_trace[1:])

    def test_ct_variable_latency_sdiv_32_bit(self) -> None:
        # 32-bit operands (w-registers) are read via the parent x-registers and masked
        test_case = InstList([
            Inst("sdiv w3, w4, w5", 4, 0, 0),
        ])
        input_ = get_default_input()
        input_[0]['gpr'][4] = (1 << 33) | 6  # x4; only the low 32 bits must be exposed
        ct_trace = self._get_trace(test_case, [input_], "ct")
        variable_latency_trace = self._get_trace(test_case, [input_], "ct-variable-latency")

        operands = [6, REG_DEFAULT_VALUE]  # w4, w5
        self.assertEqual(variable_latency_trace, ct_trace[:1] + operands + ct_trace[1:])

    def test_ct_variable_latency_non_div(self) -> None:
        test_case = InstList([
            Inst("add x0, x1, x2", 4, 0, 0),
        ])
        input_ = get_default_input()
        ct_trace = self._get_trace(test_case, [input_], "ct")
        variable_latency_trace = self._get_trace(test_case, [input_], "ct-variable-latency")
        self.assertEqual(variable_latency_trace, ct_trace)

    def test_boosting_preserves_carry_dependencies(self) -> None:
        observations = {
            "ct-variable-latency": [Inst("sdiv x0, x5, x2", 4, 0, 0)],
            "ct": [
                Inst("and x5, x5, #7", 4, 0, 0),
                Inst("add x5, x5, x20", 4, 0, 0),
                Inst("ldr x0, [x5]", 4, 0, 0),
            ],
        }
        for clause, suffix in observations.items():
            with self.subTest(clause=clause):
                CONF.contract_observation_clause = clause
                CONF.contract_execution_clause = ["seq"]
                test_case = InstList([
                    Inst("sbcs x1, x1, x3", 4, 0, 0),
                    Inst("sbcs x5, x2, x4", 4, 0, 0),
                    *suffix,
                ])
                model = get_model((MEM_BASE, CODE_BASE))
                model.load_test_case(test_case.to_test_case())
                input_ = get_default_input()
                input_[0]["gpr"][1] = 1
                ctraces, taints = model.trace_test_case_with_taints([input_], 1)
                boosted = DataGenerator(10).generate_boosted([input_], taints, 8)
                self.assertEqual(model.trace_test_case(boosted, 1), ctraces * 8)

    def test_ct_cacheline_clauses(self) -> None:
        test_case = InstList([
            Inst("add x1, x20, #60", 4, 0, 0),
            Inst("ldr x0, [x1]", 4, MAIN_OFFSET + 60, 0),
        ])
        input_ = get_default_input()

        for clause, addresses in (
            ("ct-cacheline", [MAIN_OFFSET]),
            ("ct-cacheline-crossings", [MAIN_OFFSET, MAIN_OFFSET + 64]),
        ):
            with self.subTest(clause=clause):
                trace = self._get_trace(test_case, [input_], clause)
                # PCs of add and ldr, the load address(es), and the PC of measurement_end
                self.assertEqual(trace, [0, 0, *addresses, 0])


if __name__ == '__main__':
    unittest.main()
