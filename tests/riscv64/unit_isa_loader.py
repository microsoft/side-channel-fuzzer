"""
Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
import unittest
from pathlib import Path

from rvzr.isa_spec import InstructionSet
from rvzr.config import CONF

test_path = Path(__file__).resolve()
test_dir = test_path.parent
CONF.instruction_set = "riscv64"


class RISCV64ISALoaderTest(unittest.TestCase):

    def test_loading(self) -> None:
        instruction_set = InstructionSet((test_dir / "min_riscv64.json").absolute().as_posix(),
                                         ["general-dataxfer"])
        inst_names = [i.name for i in instruction_set.instructions]
        self.assertIn("ld", inst_names)
        self.assertIn("sd", inst_names)
        self.assertIn("mv", inst_names)
