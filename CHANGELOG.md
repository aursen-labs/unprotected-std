# Changelog

Notable changes to `unprotected-std`, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed

- `DISPATCH8_CASE` entered handlers with the discriminator in `r0`, not the
  documented `ix_data_len`, so a handler length check written against `r0`
  always passed. It now uses `r9` as scratch instead, at no extra CU: do not
  keep a value in `r9` across the dispatch.
- `STD_FAIL` is no longer narrowed to `STD_FAIL32` for a symbol that is
  redefined, defined under `.if`, or assigned inside a macro: the narrowing used
  a static value and could emit `mov32 r0, 0`, a successful exit. Single-definition
  small positive constants (including config defines) still narrow to
  `STD_FAIL32`.
- A post-lowering source-order check evaluates `.equ` definitions sequentially
  (including config defines, lowered `.equ` values, and in-macro `.equ`),
  follows active `.if`/`.else` arms, expands macros and `.irp`, and rejects
  out-of-range immediates (outside signed `i32` for 64-bit ops, or outside
  `i32::MIN..=u32::MAX` for `*32`, `stw`, and `hor64`; `lddw` is unrestricted;
  64-bit literals `>= 2^63` are reinterpreted as signed `i64`) and out-of-range
  16-bit signed memory displacements on every emitted instruction, including
  code in imported `.use` modules, struct offsets, `STD_FAIL32`, `pda.seeds` pointer arithmetic, and multi-load
  macros such as `require.mem_eq32` and `std.memcpy32`.
- `pda.seeds` passes parenthesized, doubly-signed (`+ -8`, `- -8`), and
  mixed-sign memory offsets directly to the assembler (`add64 tmp, 0 <tail>`)
  instead of splitting on `+`/`-`, preserving signs at no extra CU.
- Each `.proc` may contain at most one active `.frame`, and no active `.frame`
  may follow an earlier active `STD_STACK_ALLOC` in the same `.proc` (ordinary
  instructions before `.frame` and `.if`/`.else` `.frame` arms are allowed).
- `//` and `;` comments are recognized like `#`, so a trailing one no longer
  hides a macro argument from the aliasing lint.
- Escrow example: `Take` rejects `taker_ata_b == maker_ata_b` (an SPL
  self-transfer moves nothing) and treats `expected_deposit` as a minimum,
  sweeping the live vault balance so a donation cannot block it.

## [0.1.2] - 2026-12-28

### Added

- `DISPATCH_FROM` (`std.dispatch_from`) for non-zero base discriminators without
  wasting a compare on unused leading tags. ([#19])
- `STD_FAIL32` (`std.fail32`) for compact 16-byte `mov32` custom error exits. ([#19])
- `STD_REQUIRE_PTR_NEQ` (`require.ptr_neq`) for 1-CU canonical account-pointer
  distinctness checks under ABI v1 / SIMD-0449. ([#19])
- `STD_CPI_META_FLAGS` (packed `u16` flags) and `STD_CPI_IX_IMM` (`stdw`
  immediates) in `std.cpi`. ([#19])
- `STD_RENT_MIN_BALANCE_FAST` (`sysvar.rent_min_balance_fast`) for compact
  overflow-checked rent calculations on standard `1.0` (SIMD-0194) and `2.0`
  (legacy) thresholds. ([#19])

### Changed

- `DISPATCH` and `DISPATCH8_BEGIN` preserve `ix_data_len` in `r0` into every
  handler. ([#19])
- `STD_ACCT_CLOSE` uses `STD_REQUIRE_PTR_NEQ`, saving 88 bytes and 2–11 CU per
  close. ([#19])
- `STD_SYS_TRANSFER`, `STD_SYS_TRANSFER_SIGNED`, `STD_SYS_CREATE_ACCOUNT`,
  `STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND`, `STD_SYS_ALLOCATE`, and
  `STD_SYS_ASSIGN` use packed meta flags, `stdw` immediates, and chained stack
  frame pointers (-8..13 CU and -64..104 B per System CPI). ([#19])
- `STD_PDA_REQUIRE_DERIVED` compares directly against `[r10 - STD_PDA_ADDR]`
  without reconstructing a pointer register (-2 CU, -16 B). ([#19])
- `pda.seeds` lowering folds multi-term constant offsets and elides zero-only
  offsets. ([#19])
- Replaced Mollusk with LiteSVM in integration tests. ([#18])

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

[Unreleased]: https://github.com/aursen-labs/unprotected-std/compare/v0.1.2...main
[0.1.2]: https://crates.io/crates/unprotected-std/0.1.2
[0.1.1]: https://crates.io/crates/unprotected-std/0.1.1
[0.1.0]: https://crates.io/crates/unprotected-std/0.1.0
[0.0.0]: https://crates.io/crates/unprotected-std/0.0.0
[#19]: https://github.com/aursen-labs/unprotected-std/pull/19
[#18]: https://github.com/aursen-labs/unprotected-std/pull/18
[#15]: https://github.com/aursen-labs/unprotected-std/pull/15
