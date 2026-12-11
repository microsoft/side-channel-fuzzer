"""
File: riscv64-specific Configuration Options

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
from typing import List, Dict

_option_values = {
    'actor': [
        'name',
        'mode',
        'privilege_level',
        'data_properties',
        'data_ept_properties',
        'observer',
        'instruction_blocklist',
        'fault_blocklist',
    ],
    "actor_mode": ['host',],
    "actor_privilege_level": ['kernel', 'user'],
    "actor_data_properties": [
        'present',
        'writable',
        'user',
        'accessed',
        'dirty',
        'executable',
        'reserved_bit',
        'randomized',
    ],
    "actor_data_ept_properties": [
        "present",
        "writable",
        "executable",
        "accessed",
        "dirty",
        'reserved_bit',
        'randomized',
    ],
    'unicorn_instruction_categories': [
        "general-arithmetic",
        "general-barrier",
        "general-bitwise",
        "general-uncond_branch",
        "general-cond_branch",
        "general-comparison",
        "general-dataxfer",
        "general-misc",
    ],
    "dr_instruction_categories": [
        # DynamoRIO backend is not supported on RISC-V
    ],
}

# Handle all fault types by default on RISC-V (matching ARM64)
_handled_faults: List[str] = ["PF", "DE", "DB", "BP", "BR", "UD", "GP"]

instruction_categories: List[str] = [
    "general-arithmetic",
    "general-bitwise",
    "general-comparison",
    "general-cond_branch",
    "general-dataxfer",
]
""" instruction_categories: a default list of tested instruction categories """

_buggy_instructions: List[str] = []

instruction_blocklist: List[str] = [
]  # yapf: disable
instruction_blocklist.extend(_buggy_instructions)

# Free registers for generated test cases: a0..a5 (x10..x15).
# All other registers are reserved for executor/sandbox/kernel state.
register_blocklist: List[str] = [
    'zero', 'ra', 'sp', 'gp', 'tp',
    't0', 't1', 't2', 't3', 't4', 't5', 't6',
    's0', 'fp', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 's8', 's9', 's10', 's11',
    'a6', 'a7',
    'x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7', 'x8', 'x9',
    'x10', 'x11', 'x12', 'x13', 'x14', 'x15',
    'x16', 'x17', 'x18', 'x19', 'x20', 'x21', 'x22', 'x23',
    'x24', 'x25', 'x26', 'x27', 'x28', 'x29', 'x30', 'x31',
]  # yapf: disable

_generator_fault_to_fault_name: Dict[str, str] = {
    'div-by-zero': "DE",
    'div-overflow': "DE",
    'opcode-undefined': "UD",
    'breakpoint': "BP",
    'debug-register': "DB",
    'non-canonical-access': "GP",
    'user-to-kernel-access': "PF",
}

_actor_default = {
    'name': "main",
    'mode': "host",
    'privilege_level': "kernel",
    'observer': False,
    'data_properties': {
        'present': True,
        'writable': True,
        'user': False,
        'accessed': True,
        'dirty': True,
        'executable': False,
        'reserved_bit': False,
        'randomized': False,
    },
    'data_ept_properties': {
        'present': True,
        'writable': True,
        'executable': False,
        'accessed': True,
        'dirty': True,
        'user': False,
        'reserved_bit': False,
        'randomized': False,
    },
    'instruction_blocklist': set(),
    'fault_blocklist': set(),
}
