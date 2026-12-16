"""
File: Implementation of executor for riscv64 architecture

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""

from rvzr.executor import Executor
from rvzr.config import ConfigException
from rvzr.target_desc import TargetDesc


class RISCV64Executor(Executor):
    """ RISC-V 64-bit specific implementation of the executor """

    def __init__(self, enable_mismatch_check_mode: bool = False):
        super().__init__(enable_mismatch_check_mode)
        self._vendor = TargetDesc.get_vendor()
        if self._vendor != "RISC-V":
            raise ConfigException(
                "Attempting to run RISCV64Executor on a non-RISC-V CPU!\n"
                "Change the `executor` configuration option to the appropriate vendor value.")

    def _set_vendor_specific_features(self) -> None:
        pass
