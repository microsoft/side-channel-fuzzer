"""
File: riscv64-specific constants and lists

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
from typing import List
import re
try:
    import unicorn.riscv_const as ucc  # type: ignore
except ImportError:
    ucc = None  # type: ignore

from rvzr.tc_components.instruction import Instruction
from rvzr.target_desc import TargetDesc, CPUDesc, UnicornTargetDesc


class RISCV64TargetDesc(TargetDesc):
    """ Target description for riscv64 architecture. """

    register_sizes = {
        "zero": 64, "ra": 64, "sp": 64, "gp": 64, "tp": 64,
        "t0": 64, "t1": 64, "t2": 64, "t3": 64, "t4": 64, "t5": 64, "t6": 64,
        "s0": 64, "fp": 64, "s1": 64, "s2": 64, "s3": 64, "s4": 64, "s5": 64,
        "s6": 64, "s7": 64, "s8": 64, "s9": 64, "s10": 64, "s11": 64,
        "a0": 64, "a1": 64, "a2": 64, "a3": 64, "a4": 64, "a5": 64, "a6": 64, "a7": 64,
        "x0": 64, "x1": 64, "x2": 64, "x3": 64, "x4": 64, "x5": 64, "x6": 64, "x7": 64,
        "x8": 64, "x9": 64, "x10": 64, "x11": 64, "x12": 64, "x13": 64, "x14": 64, "x15": 64,
        "x16": 64, "x17": 64, "x18": 64, "x19": 64, "x20": 64, "x21": 64, "x22": 64, "x23": 64,
        "x24": 64, "x25": 64, "x26": 64, "x27": 64, "x28": 64, "x29": 64, "x30": 64, "x31": 64,
    }  # yapf: disable

    registers_by_size = {
        64: [
            "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
            "t0", "t1", "t2", "t3", "t4", "t5", "t6",
            "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
        ],
    }  # yapf: disable

    reg_normalized = {
        "a0": "R0", "x10": "R0",
        "a1": "R1", "x11": "R1",
        "a2": "R2", "x12": "R2",
        "a3": "R3", "x13": "R3",
        "a4": "R4", "x14": "R4",
        "a5": "R5", "x15": "R5",
        "a6": "R6", "x16": "R6",
        "a7": "R7", "x17": "R7",
        "zero": "ZERO", "x0": "ZERO",
        "ra": "RA", "x1": "RA",
        "sp": "RSP", "x2": "RSP",
        "gp": "GP", "x3": "GP",
        "tp": "TP", "x4": "TP",
        "t0": "T0", "x5": "T0",
        "t1": "T1", "x6": "T1",
        "t2": "T2", "x7": "T2",
        "s0": "S0", "fp": "S0", "x8": "S0",
        "s1": "S1", "x9": "S1",
        "s2": "S2", "x18": "S2",
        "s3": "S3", "x19": "S3",
        "s4": "S4", "x20": "S4",
        "s5": "S5", "x21": "S5",
        "s6": "S6", "x22": "S6",
        "s7": "S7", "x23": "S7",
        "s8": "S8", "x24": "S8",
        "s9": "S9", "x25": "S9",
        "s10": "S10", "x26": "S10",
        "s11": "S11", "x27": "S11",
        "t3": "T3", "x28": "T3",
        "t4": "T4", "x29": "T4",
        "t5": "T5", "x30": "T5",
        "t6": "T6", "x31": "T6",
        "pc": "RIP",
    }  # yapf: disable

    reg_denormalized = {
        "R0": {64: "a0"},
        "R1": {64: "a1"},
        "R2": {64: "a2"},
        "R3": {64: "a3"},
        "R4": {64: "a4"},
        "R5": {64: "a5"},
        "R6": {64: "a6"},
        "R7": {64: "a7"},
        "ZERO": {64: "zero"},
        "RA": {64: "ra"},
        "RSP": {64: "sp"},
        "GP": {64: "gp"},
        "TP": {64: "tp"},
        "T0": {64: "t0"},
        "T1": {64: "t1"},
        "T2": {64: "t2"},
        "T3": {64: "t3"},
        "T4": {64: "t4"},
        "T5": {64: "t5"},
        "T6": {64: "t6"},
        "S0": {64: "s0"},
        "S1": {64: "s1"},
        "S2": {64: "s2"},
        "S3": {64: "s3"},
        "S4": {64: "s4"},
        "S5": {64: "s5"},
        "S6": {64: "s6"},
        "S7": {64: "s7"},
        "S8": {64: "s8"},
        "S9": {64: "s9"},
        "S10": {64: "s10"},
        "S11": {64: "s11"},
        "RIP": {64: "pc"},
    }  # yapf: disable

    mem_index_registers = ["a0", "a1", "a2", "a3", "a4", "a5"]

    # RISC-V Sv39/Sv48/Sv57 leaf PTE format:
    # Bit 0: V (valid/present)
    # Bit 1: R (read) - kept from original kernel PTE
    # Bit 2: W (write)
    # Bit 3: X (execute)
    # Bit 4: U (user)
    # Bit 5: G (global)
    # Bit 6: A (accessed)
    # Bit 7: D (dirty)
    # Bit 54: Reserved (must be 0; setting triggers page fault)
    page_property_to_pte_bit_name = {
        "present": ("present", False),
        "writable": ("writable", False),
        "executable": ("executable", False),
        "user": ("user", False),
        "accessed": ("accessed", False),
        "dirty": ("dirty", False),
        "reserved_bit": ("reserved_bit", False),
    }

    pte_bits = {
        "present": (0, True),
        "writable": (2, True),
        "executable": (3, False),
        "user": (4, False),
        "accessed": (6, True),
        "dirty": (7, True),
        "reserved_bit": (54, False),
    }

    # Placeholder for H-extension G-stage PTEs (not yet supported)
    page_property_to_vm_pte_bit_name = {
        "present": ("present", False),
        "writable": ("writable", False),
        "executable": ("executable", False),
        "user": ("user", False),
        "accessed": ("accessed", False),
        "dirty": ("dirty", False),
        "reserved_bit": ("reserved_bit", False),
    }

    vm_pte_bits = {
        "present": (0, True),
        "writable": (2, True),
        "executable": (3, False),
        "user": (4, False),
        "accessed": (6, True),
        "dirty": (7, True),
        "reserved_bit": (54, False),
    }

    branch_conditions = {}

    def __init__(self) -> None:
        super().__init__()

        self.registers_by_size = self._filter_blocked_registers()
        self.cpu_desc = self._build_cpu_desc()
        self.uc_target_desc = RISCV64UnicornTargetDesc()

    @staticmethod
    def is_unconditional_branch(inst: Instruction) -> bool:
        return inst.name in ("j", "jr")

    @staticmethod
    def is_call(inst: Instruction) -> bool:
        return inst.name in ("jal", "jalr", "call")

    def _build_cpu_desc(self) -> CPUDesc:
        vendor = self.get_vendor()
        family = 0
        model = 0
        stepping = 0

        try:
            with open("/proc/cpuinfo") as f:
                cpuinfo = f.read()
                mvendor_match = re.search(r"mvendorid\s*:\s*(0x[0-9a-fA-F]+|\d+)", cpuinfo)
                if mvendor_match:
                    family = int(mvendor_match.group(1), 0)
                march_match = re.search(r"marchid\s*:\s*(0x[0-9a-fA-F]+|\d+)", cpuinfo)
                if march_match:
                    model = int(march_match.group(1), 0)
                mimp_match = re.search(r"mimpid\s*:\s*(0x[0-9a-fA-F]+|\d+)", cpuinfo)
                if mimp_match:
                    stepping = int(mimp_match.group(1), 0)
        except OSError:
            pass

        return CPUDesc(vendor, model, family, stepping)


class RISCV64UnicornTargetDesc(UnicornTargetDesc):  # pylint: disable=too-few-public-methods
    """ riscv64 target description in the context of a Unicorn-based model. """

    usable_registers: List[int] = []
    usable_simd128_registers: List[int] = []
    reg_str_to_constant = {}
    reg_norm_to_constant = {}
    xreg_by_index: List[int] = []
    barriers: List[str] = ['fence', 'fence.i']
    flags_register: int = -1
    pc_register: int = -1
    sp_register: int = -1
    actor_base_register: int = -1

    if ucc is not None:
        # Slot 0..5: a0..a5 (6 usable GPRs)
        # Slot 6: zero (placeholder for flags slot; RISC-V has no integer flags register)
        # Slot 7: sp (stack pointer)
        usable_registers = [
            ucc.UC_RISCV_REG_A0, ucc.UC_RISCV_REG_A1, ucc.UC_RISCV_REG_A2, ucc.UC_RISCV_REG_A3,
            ucc.UC_RISCV_REG_A4, ucc.UC_RISCV_REG_A5, ucc.UC_RISCV_REG_ZERO, ucc.UC_RISCV_REG_SP
        ]

        reg_str_to_constant = {
            "zero": ucc.UC_RISCV_REG_ZERO, "x0": ucc.UC_RISCV_REG_X0,
            "ra": ucc.UC_RISCV_REG_RA, "x1": ucc.UC_RISCV_REG_X1,
            "sp": ucc.UC_RISCV_REG_SP, "x2": ucc.UC_RISCV_REG_X2,
            "gp": ucc.UC_RISCV_REG_GP, "x3": ucc.UC_RISCV_REG_X3,
            "tp": ucc.UC_RISCV_REG_TP, "x4": ucc.UC_RISCV_REG_X4,
            "t0": ucc.UC_RISCV_REG_T0, "x5": ucc.UC_RISCV_REG_X5,
            "t1": ucc.UC_RISCV_REG_T1, "x6": ucc.UC_RISCV_REG_X6,
            "t2": ucc.UC_RISCV_REG_T2, "x7": ucc.UC_RISCV_REG_X7,
            "s0": ucc.UC_RISCV_REG_S0, "fp": ucc.UC_RISCV_REG_S0, "x8": ucc.UC_RISCV_REG_X8,
            "s1": ucc.UC_RISCV_REG_S1, "x9": ucc.UC_RISCV_REG_X9,
            "a0": ucc.UC_RISCV_REG_A0, "x10": ucc.UC_RISCV_REG_X10,
            "a1": ucc.UC_RISCV_REG_A1, "x11": ucc.UC_RISCV_REG_X11,
            "a2": ucc.UC_RISCV_REG_A2, "x12": ucc.UC_RISCV_REG_X12,
            "a3": ucc.UC_RISCV_REG_A3, "x13": ucc.UC_RISCV_REG_X13,
            "a4": ucc.UC_RISCV_REG_A4, "x14": ucc.UC_RISCV_REG_X14,
            "a5": ucc.UC_RISCV_REG_A5, "x15": ucc.UC_RISCV_REG_X15,
            "a6": ucc.UC_RISCV_REG_A6, "x16": ucc.UC_RISCV_REG_X16,
            "a7": ucc.UC_RISCV_REG_A7, "x17": ucc.UC_RISCV_REG_X17,
            "s2": ucc.UC_RISCV_REG_S2, "x18": ucc.UC_RISCV_REG_X18,
            "s3": ucc.UC_RISCV_REG_S3, "x19": ucc.UC_RISCV_REG_X19,
            "s4": ucc.UC_RISCV_REG_S4, "x20": ucc.UC_RISCV_REG_X20,
            "s5": ucc.UC_RISCV_REG_S5, "x21": ucc.UC_RISCV_REG_X21,
            "s6": ucc.UC_RISCV_REG_S6, "x22": ucc.UC_RISCV_REG_X22,
            "s7": ucc.UC_RISCV_REG_S7, "x23": ucc.UC_RISCV_REG_X23,
            "s8": ucc.UC_RISCV_REG_S8, "x24": ucc.UC_RISCV_REG_X24,
            "s9": ucc.UC_RISCV_REG_S9, "x25": ucc.UC_RISCV_REG_X25,
            "s10": ucc.UC_RISCV_REG_S10, "x26": ucc.UC_RISCV_REG_X26,
            "s11": ucc.UC_RISCV_REG_S11, "x27": ucc.UC_RISCV_REG_X27,
            "t3": ucc.UC_RISCV_REG_T3, "x28": ucc.UC_RISCV_REG_X28,
            "t4": ucc.UC_RISCV_REG_T4, "x29": ucc.UC_RISCV_REG_X29,
            "t5": ucc.UC_RISCV_REG_T5, "x30": ucc.UC_RISCV_REG_X30,
            "t6": ucc.UC_RISCV_REG_T6, "x31": ucc.UC_RISCV_REG_X31,
        }  # yapf: disable

        reg_norm_to_constant = {
            "R0": ucc.UC_RISCV_REG_A0,
            "R1": ucc.UC_RISCV_REG_A1,
            "R2": ucc.UC_RISCV_REG_A2,
            "R3": ucc.UC_RISCV_REG_A3,
            "R4": ucc.UC_RISCV_REG_A4,
            "R5": ucc.UC_RISCV_REG_A5,
            "R6": ucc.UC_RISCV_REG_A6,
            "R7": ucc.UC_RISCV_REG_A7,
            "ZERO": ucc.UC_RISCV_REG_ZERO,
            "RA": ucc.UC_RISCV_REG_RA,
            "GP": ucc.UC_RISCV_REG_GP,
            "TP": ucc.UC_RISCV_REG_TP,
            "T0": ucc.UC_RISCV_REG_T0,
            "T1": ucc.UC_RISCV_REG_T1,
            "T2": ucc.UC_RISCV_REG_T2,
            "T3": ucc.UC_RISCV_REG_T3,
            "T4": ucc.UC_RISCV_REG_T4,
            "T5": ucc.UC_RISCV_REG_T5,
            "T6": ucc.UC_RISCV_REG_T6,
            "S0": ucc.UC_RISCV_REG_S0,
            "S1": ucc.UC_RISCV_REG_S1,
            "S2": ucc.UC_RISCV_REG_S2,
            "S3": ucc.UC_RISCV_REG_S3,
            "S4": ucc.UC_RISCV_REG_S4,
            "S5": ucc.UC_RISCV_REG_S5,
            "S6": ucc.UC_RISCV_REG_S6,
            "S7": ucc.UC_RISCV_REG_S7,
            "S8": ucc.UC_RISCV_REG_S8,
            "S9": ucc.UC_RISCV_REG_S9,
            "S10": ucc.UC_RISCV_REG_S10,
            "S11": ucc.UC_RISCV_REG_S11,
            "FLAGS": -1,
            "RIP": -1,
            "RSP": -1,
        }

        xreg_by_index = [
            ucc.UC_RISCV_REG_X0, ucc.UC_RISCV_REG_X1, ucc.UC_RISCV_REG_X2, ucc.UC_RISCV_REG_X3,
            ucc.UC_RISCV_REG_X4, ucc.UC_RISCV_REG_X5, ucc.UC_RISCV_REG_X6, ucc.UC_RISCV_REG_X7,
            ucc.UC_RISCV_REG_X8, ucc.UC_RISCV_REG_X9, ucc.UC_RISCV_REG_X10, ucc.UC_RISCV_REG_X11,
            ucc.UC_RISCV_REG_X12, ucc.UC_RISCV_REG_X13, ucc.UC_RISCV_REG_X14, ucc.UC_RISCV_REG_X15,
            ucc.UC_RISCV_REG_X16, ucc.UC_RISCV_REG_X17, ucc.UC_RISCV_REG_X18, ucc.UC_RISCV_REG_X19,
            ucc.UC_RISCV_REG_X20, ucc.UC_RISCV_REG_X21, ucc.UC_RISCV_REG_X22, ucc.UC_RISCV_REG_X23,
            ucc.UC_RISCV_REG_X24, ucc.UC_RISCV_REG_X25, ucc.UC_RISCV_REG_X26, ucc.UC_RISCV_REG_X27,
            ucc.UC_RISCV_REG_X28, ucc.UC_RISCV_REG_X29, ucc.UC_RISCV_REG_X30, ucc.UC_RISCV_REG_X31,
        ]

        pc_register = ucc.UC_RISCV_REG_PC
        sp_register = ucc.UC_RISCV_REG_SP
        actor_base_register = ucc.UC_RISCV_REG_S0
