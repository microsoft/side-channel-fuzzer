"""
File: A script that provides the RISC-V 64-bit instruction set specification
      in JSON format for the generator.

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
from typing import List
import shutil

from rvzr.logs import warning, inform


class Downloader:
    """ A class that provides the RISC-V 64-bit instruction set specification as JSON """

    def __init__(self, extensions: List[str], out_file: str) -> None:
        self._extensions = extensions
        self._out_file = out_file
        warning(
            "downloader", "Online RISC-V spec retrieval is not implemented yet;\n"
            "copying the built-in RV64IM spec from tests/riscv64/min_riscv64.json")

    def run(self) -> None:
        """ Run the downloader """
        shutil.copy("tests/riscv64/min_riscv64.json", self._out_file)
        inform("downloader", f"RISC-V spec is copied to {self._out_file}")
