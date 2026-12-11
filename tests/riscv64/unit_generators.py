"""
Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
# pylint: disable=missing-function-docstring
# pylint: disable=missing-class-docstring

import unittest
import tempfile
import subprocess
import os
from pathlib import Path
from copy import deepcopy

from rvzr.arch.riscv64.generator import RISCV64Generator, _RISCV64Printer
from rvzr.arch.riscv64.target_desc import RISCV64TargetDesc
from rvzr.elf_parser import ELFParser
from rvzr.factory import get_program_generator, get_asm_parser
from rvzr.isa_spec import InstructionSet
from rvzr.tc_components.actor import ActorMode
from rvzr.tc_components.test_case_code import TestCaseProgram
from rvzr.tc_components.test_case_binary import SymbolTableEntry
from rvzr.code_generator import assemble
from rvzr.config import CONF
from rvzr.logs import update_logging_after_config_change

CONF.instruction_set = "riscv64"
test_path = Path(__file__).resolve()
test_dir = test_path.parent

ASM_OPCODE = """
.option norvc
.section .data.main
.long 0x00000013
.test_case_exit:
"""


class RISCV64GeneratorTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        CONF.instruction_set = "riscv64"
        CONF.set_to_arch_defaults()
        CONF.logging_modes = []
        update_logging_after_config_change()

    @staticmethod
    def load_tc(asm_str: str) -> TestCaseProgram:
        instruction_set = InstructionSet((test_dir / "min_riscv64.json").absolute().as_posix())
        generator = get_program_generator(CONF.program_generator_seed, instruction_set)
        asm_parser = get_asm_parser(instruction_set)
        elf_parser = ELFParser(RISCV64TargetDesc())

        asm_file = tempfile.NamedTemporaryFile(delete=False)
        with open(asm_file.name, "w") as f:
            f.write(asm_str)
        tc: TestCaseProgram = asm_parser.parse_file(asm_file.name, generator, elf_parser)
        asm_file.close()
        os.unlink(asm_file.name)
        return tc

    def test_riscv64_configuration(self) -> None:
        CONF.generator = "random"
        instruction_set = InstructionSet((test_dir / "min_riscv64.json").absolute().as_posix(),
                                         CONF.instruction_categories)
        gen = get_program_generator(CONF.program_generator_seed, instruction_set)
        self.assertEqual(gen.__class__, RISCV64Generator)

    def test_riscv64_all_instructions(self) -> None:
        # pylint: disable=protected-access
        asm_file = tempfile.NamedTemporaryFile("w", delete=False)
        obj_file = tempfile.NamedTemporaryFile("w", delete=False)

        instruction_set = InstructionSet((test_dir / "min_riscv64.json").absolute().as_posix())
        generator = get_program_generator(CONF.program_generator_seed, instruction_set)
        function_generator = generator._function_generator
        tc = TestCaseProgram(asm_file.name)
        tc.assign_obj(obj_file.name)

        func = function_generator.generate_empty(".function_0", tc.find_section(name="main"))
        tc.find_section(name="main").append(func)
        printer = _RISCV64Printer(RISCV64TargetDesc())

        for bb in func:
            for instruction_spec in instruction_set.non_control_flow_specs:
                inst = generator.generate_instruction(instruction_spec)
                bb.insert_after(bb.get_last(), inst)

            for instr in bb:
                instr_str = printer._instruction_to_str(instr)
                self.assertTrue(instr_str, f'Instruction {instr} was not generated.')

        for p in generator._passes:
            p.run_on_test_case(tc)

        generator._printer.print(tc)

        assembly_failed = False
        try:
            assemble(tc)
        except subprocess.CalledProcessError:
            assembly_failed = True
        else:
            obj_file.close()
            os.unlink(obj_file.name)
        os.unlink(asm_file.name)

        if assembly_failed:
            self.fail("Generated invalid RISC-V instruction(s)")

    def test_riscv64_asm_parsing_basic(self) -> None:
        instruction_set = InstructionSet((test_dir / "min_riscv64.json").absolute().as_posix())
        generator = get_program_generator(CONF.program_generator_seed, instruction_set)
        asm_parser = get_asm_parser(instruction_set)
        elf_parser = ELFParser(RISCV64TargetDesc())

        asm_name = (test_dir / "asm/asm_basic.asm").absolute().as_posix()
        tc: TestCaseProgram = asm_parser.parse_file(asm_name, generator, elf_parser)
        section = tc[0]
        functions = list(section)

        self.assertEqual(len(functions), 2)
        main = functions[0]
        self.assertEqual(main.name, ".function_0")
        self.assertEqual(len(main), 3)

        bb0 = main[1]
        bb1 = main[2]
        exit_ = main.get_exit_bb()

        self.assertEqual(bb0.successors[0], bb1)
        self.assertEqual(bb1.successors[0], exit_)
        self.assertEqual(functions[1].name, ".function_end")

    def test_riscv64_asm_parsing_opcode(self) -> None:
        tc = self.load_tc(ASM_OPCODE)
        functions = list(tc[0])

        main_iter = iter(functions[0])
        bb0 = next(main_iter)
        insts = list(bb0)
        self.assertEqual(insts[0].name, "macro")
        self.assertEqual(insts[1].name, "opcode")

    def test_riscv64_asm_parsing_section(self) -> None:
        prev_actors = deepcopy(CONF.get_actors_conf())
        CONF.get_actors_conf()["guest_1"] = deepcopy(CONF._actor_default)
        CONF.get_actors_conf()["guest_1"]["name"] = "guest_1"
        CONF.get_actors_conf()["guest_1"]["mode"] = "guest"
        CONF.get_actors_conf()["guest_1"]["privilege_level"] = "kernel"

        instruction_set = InstructionSet((test_dir / "min_riscv64.json").absolute().as_posix())
        generator = get_program_generator(CONF.program_generator_seed, instruction_set)
        asm_parser = get_asm_parser(instruction_set)
        elf_parser = ELFParser(RISCV64TargetDesc())
        name = (test_dir / "asm/asm_multiactor.asm").absolute().as_posix()
        tc: TestCaseProgram = asm_parser.parse_file(name, generator, elf_parser)

        self.assertEqual(tc.n_actors(), 2)
        self.assertEqual(tc.find_actor(name="main").mode, ActorMode.HOST)
        self.assertEqual(tc.find_actor(name="main").get_id(), 0)
        self.assertEqual(tc.find_actor(name="guest_1").mode, ActorMode.GUEST)
        self.assertEqual(tc.find_actor(name="guest_1").get_id(), 1)
        self.assertEqual(len(tc), 2)

        CONF._actors = prev_actors

    def test_riscv64_asm_parsing_symbols(self) -> None:
        prev_actors = deepcopy(CONF.get_actors_conf())
        CONF.get_actors_conf()["guest_1"] = deepcopy(CONF._actor_default)
        CONF.get_actors_conf()["guest_1"]["name"] = "guest_1"
        CONF.get_actors_conf()["guest_1"]["mode"] = "guest"
        CONF.get_actors_conf()["guest_1"]["privilege_level"] = "kernel"

        instruction_set = InstructionSet((test_dir / "min_riscv64.json").absolute().as_posix())
        generator = get_program_generator(CONF.program_generator_seed, instruction_set)
        asm_parser = get_asm_parser(instruction_set)
        elf_parser = ELFParser(RISCV64TargetDesc())
        name = (test_dir / "asm/asm_symbol.asm").absolute().as_posix()
        tc: TestCaseProgram = asm_parser.parse_file(name, generator, elf_parser)
        obj = tc.get_obj()
        symbol_table = obj.symbol_table()

        self.assertEqual(symbol_table[0], SymbolTableEntry(0, 0, 0, 0))  # function_0
        self.assertEqual(symbol_table[1], SymbolTableEntry(0, 0, 1, 0))  # measurement_start
        self.assertEqual(symbol_table[2], SymbolTableEntry(0, 0x10, 2, 0))  # measurement_end
        self.assertEqual(symbol_table[3], SymbolTableEntry(0, 0x20, 0, 1))  # function_1
        self.assertEqual(symbol_table[4], SymbolTableEntry(1, 0, 0, 2))  # function_2

        CONF._actors = prev_actors
