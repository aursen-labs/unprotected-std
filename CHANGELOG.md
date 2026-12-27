# Changelog

Notable changes to `unprotected-std`, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.1] - 2026-12-27

### Changed

- `STD_MUL_DIV` and `STD_MUL_DIV_CEIL` use normalized long division when the
  divisor is 2^32 or larger and the product exceeds 64 bits. That path now costs
  about 68–143 CU instead of about 860. The registers they take and clobber are
  unchanged. ([#15])
- `STD_WIDENING_MUL` takes fewer instructions and preserves `r3`. ([#15])
- `STD_RENT_MIN_BALANCE` costs less and uses 8 bytes of stack scratch instead of
  24. ([#15])
- The safety pass rejects macros that write to `r10`, the read-only frame
  pointer. Source that does this no longer builds. ([#15])

## [0.1.0] - 2026-12-27

First usable release.

### Added

- The `unprotected-std` CLI, which expands `.use` and forwards every subcommand
  and flag to the installed `sbpf`.
- The `std.*` modules: accounts, assertions, CPI, dispatch, hashing, logging,
  checked and 128-bit math, memory, PDAs, SPL tokens and sysvars, among others.
- The naming layer: dotted names, `.struct`, `.accounts`, `.frame`, `.proc`,
  `.let`, named macro arguments and `pda.seeds`. Each source line lowers to
  exactly one output line.
- Static checks for register clobbers, aliased macro arguments and load/store
  widths.
- `unprotected-std.toml`, where every key becomes a define.

## [0.0.0] - 2026-12-27

Placeholder that reserved the crate name.

[Unreleased]: https://github.com/aursen-labs/unprotected-std/compare/ed7769e...main
[0.1.1]: https://crates.io/crates/unprotected-std/0.1.1
[0.1.0]: https://crates.io/crates/unprotected-std/0.1.0
[0.0.0]: https://crates.io/crates/unprotected-std/0.0.0
[#15]: https://github.com/aursen-labs/unprotected-std/pull/15
