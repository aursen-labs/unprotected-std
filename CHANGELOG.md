# Changelog

Notable changes to `unprotected-std`, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.3] - 2026-12-28

### Added

- `STD_ACCT_CLOSE_ZERO` (`acct.close_zero`), which closes an account and wipes
  its data in place with `sol_memset_`. ([#21])
- `STD_CPI_META_INFO` in `std.cpi`, which writes an account's `AccountMeta` and
  `AccountInfo` together. ([#21])

### Changed

- `STD_ACCT_CLOSE` no longer wipes the account data: it zeroes the owner,
  lamports and `data_len`, and leaves the rest to the runtime. Use
  `STD_ACCT_CLOSE_ZERO` if later code in the same instruction reads the old
  bytes. It now clobbers only `r0`, `r3` and `r4` (-17 CU, -56 B). ([#21])
- `STD_RENT_MIN_BALANCE_FAST` no longer divides. It now exits with `\err` when
  `space` is above 10 MiB or the rent rate is high enough to overflow at that
  size (-1..5 CU, -72 B). ([#21])
- `STD_CPI_PUSH` and the `STD_SYS_*` macros build each account's meta and info
  together, and the `STD_SYS_*` macros that take seeds test `nseeds` at assembly
  time instead of at runtime. ([#21])
- `STD_PDA_CHECK` and `pda.seeds` stage bytes with immediate stores where they
  fit, which is smaller at the same CU cost. ([#21])
- `STD_FAIL` with a small positive constant is narrowed to the 16-byte
  `STD_FAIL32` when that macro is in scope. Symbols that are redefined, defined
  under `.if`, or assigned inside a macro are left alone. ([#21], [#22])

### Fixed

- `DISPATCH8_CASE` entered handlers with the discriminator in `r0`, not the
  documented `ix_data_len`, so a handler length check written against `r0`
  always passed. It now uses `r9` as scratch instead, at no extra CU: do not
  keep a value in `r9` across the dispatch. ([#22])
- Immediates and memory displacements that do not fit their instruction are now
  build errors instead of being silently truncated by the assembler: outside
  signed `i32` for 64-bit ops, outside 32 bits for `*32`, `stw` and `hor64`,
  outside signed `i16` for displacements. The check runs after macros, `.irp`,
  `.rept` and `.if` are expanded, on the value each constant has at that point,
  and covers imported `.use` modules but not plain `.include`d files. ([#22])
- `pda.seeds` keeps the signs of parenthesized and doubly-signed offsets
  (`[r10 - (40 - 8)]`, `[r10 - -8]`). ([#22])
- Each `.proc` may contain at most one active `.frame`, and no active `.frame`
  may follow an earlier active `STD_STACK_ALLOC` in the same `.proc` (ordinary
  instructions before `.frame` and `.if`/`.else` `.frame` arms are allowed). ([#22])
- `//` and `;` comments are recognized like `#`, so a trailing one no longer
  hides a macro argument from the aliasing lint. ([#22])
- Escrow example: `Take` rejects `taker_ata_b == maker_ata_b` (an SPL
  self-transfer moves nothing) and treats `expected_deposit` as a minimum,
  sweeping the live vault balance so a donation cannot block it. ([#22])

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

[Unreleased]: https://github.com/aursen-labs/unprotected-std/compare/v0.1.3...main
[0.1.3]: https://crates.io/crates/unprotected-std/0.1.3
[0.1.2]: https://crates.io/crates/unprotected-std/0.1.2
[0.1.1]: https://crates.io/crates/unprotected-std/0.1.1
[0.1.0]: https://crates.io/crates/unprotected-std/0.1.0
[0.0.0]: https://crates.io/crates/unprotected-std/0.0.0
[#22]: https://github.com/aursen-labs/unprotected-std/pull/22
[#21]: https://github.com/aursen-labs/unprotected-std/pull/21
[#19]: https://github.com/aursen-labs/unprotected-std/pull/19
[#18]: https://github.com/aursen-labs/unprotected-std/pull/18
[#15]: https://github.com/aursen-labs/unprotected-std/pull/15
