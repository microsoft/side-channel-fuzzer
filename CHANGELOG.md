# Changelog

All notable changes to Revizor will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- New observation clause `ct-variable-latency`: same as `ct`, plus the source operands of
  instructions with operand-dependent latency. Currently covers only integer division
  (`div`/`idiv` on x86-64, `udiv`/`sdiv` on arm64). Motivated by operand-dependent latency
  of integer dividers (e.g., on Cortex-A76), which can be converted into cache-visible
  effects by hardware prefetchers.
  Supported by Unicorn on both architectures and by DynamoRIO on x86-64.
- A warning is printed when a requested instruction category contributes no instructions
  (previously silent).
- A warning is printed when `instruction_allowlist` or `register_allowlist` re-enables an
  entry blocked by a built-in constraint.
- Executor mode `RP+P` (robust Prime+Probe; arm64 only), which does not trigger the hardware
  prefetchers. Intended for CPUs where the prefetchers cannot be disabled; it is the
  default mode on arm64.
- Executor mode `TSC` on arm64, where the execution time is read from the PMU cycle counter
  (`PMCCNTR_EL0`). Previously, the mode was available only on x86-64.

### Changed

- The cache-line observation clauses have been renamed. Replace `tct` with `ct-cacheline`
  and `tcto` with `ct-cacheline-crossings` in existing configs. The old names are no longer
  accepted.
- The executor modes that prime the L1D cache (`P+P`, `PP+P`, `E+R`, `RP+P`) detect the L1D geometry
  of the CPU selected by `executor_taskset`, instead of using the build-time geometry of
  CPU 0. On systems with heterogeneous cores (arm64 big.LITTLE, hybrid x86-64), the measurement
  now matches the L1D of the core that runs the test case. An unsupported geometry is reported
  as an error when the test case is loaded.
- On x86-64, the executor supports any L1D associativity. Previously, it supported only 2, 4,
  8, and 12 ways, and silently fell back to 8 ways otherwise.
- Config option `x86_disable_div64` has been replaced by `suppress_known_leaks`, which controls
  suppression of known leaks (`fpvi` and `div64` on x86-64). The `div64` group replaces the old
  option. All groups are suppressed by default; set the option to an empty list to test these
  leaks.
- Setting `instruction_blocklist` or `register_blocklist` no longer discards built-in
  restrictions. Both options now default to an empty list.
- The DynamoRIO and dummy model backends now allow instructions previously restricted by
  Unicorn limitations (e.g., `cmpxchg8b/16b`).
- Suppressing 64-bit division no longer silently shortens generated programs.
- An empty `instruction_categories` list now selects no categories (the pool consists of
  `instruction_allowlist` only). Previously, it selected every category in the ISA spec file,
  bypassing the model backend's list of supported categories.
- On arm64, the `measurement_end` macro has an effect only after `measurement_start`, as on
  x86-64. Previously, it also ran without a started measurement, and the resulting hardware
  trace was reported as valid.
- On x86-64, the execution time measured in the `TSC` mode no longer includes the reading of
  the performance counters.

### Deprecated

- `instruction_blocklist_append` is scheduled for deprecation; it is now a plain alias of
  `instruction_blocklist`.

## [2.0.0] - 2026-01-10

### TL;DR

This release contains a major refactoring of the codebase, including many of the core modules. This breaks compatibility with previous versions, hence the major version bump.

In addition, several significant enhancements have been made:

- ARM64 is now fully supported.
- New DynamoRIO-based model backend has been added, which vastly improves ISA coverage on x86.
- The documentation has been fully restructured and expanded.

### Added

#### ARM64 Support
- Full hardware tracing support for ARM64 CPUs (#137)
- ARM64 executor, fuzzer, and code generator implementations
- ARM64 test suite with acceptance and unit tests
- ARM64 ISA specification and target description

#### DynamoRIO Model Backend
- New DynamoRIO-based model backend added, which completely re-implements the leakage modeling functionality
- New tracers: indirect memory access (IND) tracer and poisoning of faulty loads (#133)
- Contract-based input generation for DynamoRIO backend (#138)

#### Documentation
- Complete documentation restructure with tutorials, reference guides, and topic guides
- Five comprehensive tutorials covering first fuzzing campaign, vulnerability detection, fault handling, isolation, and extending Revizor
- Detailed primer on contracts and leakage models
- In-depth guides on choosing contracts, designing campaigns, interpreting results, and root-causing violations
- Architecture overview with detailed diagrams
- DynamoRIO backend instrumentation diagrams
- Sandbox and binary format documentation
- Actor and test case generation topics
- Glossary of key terms

#### Demos and Examples
- TSA-L1D demo configuration and template
- TSA-SQ demo files
- Improved detection demos for various Spectre variants

#### Testing and Development
- Unified tests for Unicorn and DynamoRIO backends
- Unit tests for traces, stats, and test case components
- Utility scripts for generating RCBF/RDBF test files
- Interface to run individual testing stages
- Improved test coverage and CI integration

#### Misc. Features
- Special value generation option for input data (not just random values)
- More verbose configuration error messages
- Better visibility for warnings in logger output
- Support for FS/GS segment register instructions in ISA specification
- Input differential minimization for observer actors

### Changed

**WARNING**: This release contains breaking changes! The release introduces a complete refactoring of the code structure, including many of the core modules. See docs/internals/architecture/overview.md for details.

#### Code Structure
- Renamed source directory from src/ to rvzr/ for better compliance with Python packaging standards
- Encapsulated all core components into dedicated modules (sandbox.py, actor.py, etc)
- Moved all test case components into a dedicated directory rvzr/tc_components
- Refactored fuzzer.py to isolate the multi-stage filtering logic into a dedicated class
- Isolated utility classes into dedicated modules stats.py and logs.py
- Unicorn-based backend split into logical classes: Tracer, Speculator, TaintTracker, etc. (rvzr/model_unicorn)
- Reorganized into architecture-specific subdirectories (rvzr/arch/x86, rvzr/arch/arm64)
- Minimizer refactored to encapsulate each pass into a separate class (rvzr/postprocessing)
- Executor KM is now shared between x86 and ARM to avoid code duplication
- Consistent naming conventions for generators across architectures
- Improved code style and formatting

#### Configuration Options
- Many config options have been renamed during the refactoring process
- Refer to the updated documentation (`docs/ref/config.md`)for the new option names and their usage.

#### ISA Spec Format
- Renamed several fields in the json produced by the download_spec command

#### Testing Infrastructure
- Cleaner interface for test scripts
- GitHub Actions aligned with internal test scripts

#### Documentation Structure
- Reorganized into intro/, howto/, ref/, topics/, and internals/ sections
- Split architecture documentation into per-module pages
- Updated navigation structure in MkDocs



### Deprecated

- MPX support

---

## [1.3.2] - 2024-09-12

See git history for changes in version 1.3.2 and earlier.

[1.3.3]: https://github.com/microsoft/side-channel-fuzzer/compare/v1.3.2...v1.3.3
[1.3.2]: https://github.com/microsoft/side-channel-fuzzer/releases/tag/v1.3.2
