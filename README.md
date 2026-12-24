<h1 align="center">
    <code>charybdis</code>
</h1>
<p align="center">
    <img src="./assets/logo.jpg" alt="Charybdis Logo" width="400">
</p>
<p align="center">
    The standard library for sBPF assembly
</p>

`charybdis` is the `sbpf` CLI — same subcommands, same flags, forwarded
verbatim to [sBPF](https://github.com/blueshift-gg/sbpf) you have installed:

```
charybdis init my-program
charybdis build -a v3
charybdis deploy
```

`build`, `test` and `e2e` expand `.use` into a per-program
`_charybdis_prelude.inc` inside `.charybdis/<project>/src/<name>/` and replace
the first `.use` with `.include "_charybdis_prelude.inc"` — keeping program
line numbers 1-to-1 so assembler errors point at your original lines.
`charybdis clean` removes `.charybdis/`.

## `.use`

```asm
.use std.cpi                        # whole module
.use std.cpi : STD_SYS_TRANSFER     # selective — checked against what the module defines
```

Source-to-source, before the assembler. `.use std.cpi` resolves `std/cpi.s` —
next to the program, then in the project root, then from the copy compiled into
the binary, so nothing is vendored and a local file still wins. Expanded
**once** — library modules `.use` each other, and a doubled `.include`
hard-errors upstream with `DuplicateMacroDef` — and recursively. The output is a
flat `.s`.

Everything else is sbpf's own syntax, untouched — `.use` is the only addition.

## Config

`charybdis.toml` in the project root, all of it optional:

```toml
sbpf_version = "v3"   # or 3, or v0 — spelled the way `--arch` is
abi = 1
```

Every key becomes a define — `.equ SBPF_VERSION, 3`, `.equ ABI, 1` — substituted
into `.if` conditions, since the upstream `.if` evaluator reads number literals
only (`.if`/`.else`/`.endif` ships in sbpf 0.3.0 and later). `sbpf_version` is
also what `build` passes as `--arch`, unless the command line already said.
Defaults: `SBPF_VERSION = 3`, `ABI = 1`.

## `std/`

| Module | What |
|---|---|
| `std.input` | Input-buffer layout, `STD_ALIGN8`, `STD_PROGRAM_ID`, `STD_IX_DATA_LEN`, and O(1) SIMD-0321 + SIMD-0449 direct account-pointer access (`STD_ACCT_TABLE`, `STD_INPUT_WITH_R2`, `STD_ACCT_AT`, `STD_ACCT_AT_REG`, `STD_ACCTS_LOAD`). |
| `std.error` | The 26 builtin `ProgramError` codes as the runtime decodes r0 at exit — `n << 32`, mirroring [solana-program-error](https://docs.rs/solana-program-error). Custom errors are their own u32, except custom 0 (`STD_ERR_CUSTOM_ZERO`). |
| `std.assert` | Account, value, and input guards: `STD_REQUIRE_EQ` / `_NE` / `_SIGNER` / `_WRITABLE` / `_EXECUTABLE` / `_DATA_LEN` / `_DATA_LEN_MIN` / `_IX_DATA_LEN` / `_IX_DATA_LEN_MIN` / `_NUM_ACCOUNTS` / `_KEY` / `_KEY_NEQ` / `_OWNER` / `_OWNER_ACCT` / `_MEM_EQ32` (two-sided offsets) / `_ZERO32` / `_SYSTEM_OWNER` / `_SYSTEM_PROGRAM` / `_DISC1` / `_DISC8`, plus non-failing `STD_IS_OWNED_BY`. |
| `std.ids` | Well-known program and sysvar pubkeys (System, SPL Token, Token-2022, ATA, Clock, Rent, Instructions, EpochSchedule, BPF Upgradeable Loader, Compute Budget, Native Loader) as 4×u64 LE quads, plus `STD_WRITE_ID` and `STD_REQUIRE_TOKEN_PROGRAM` / `_TOKEN_2022_PROGRAM` / `_ATA_PROGRAM`. |
| `std.struct` | Assembly-time field offset builder (`STD_STRUCT_BEGIN` / `_BEGIN_AT`, `STD_FIELD`, `STD_FIELD_ALIGNED`, `STD_STRUCT_END`). Zero bytes, zero CU. |
| `std.mem` | Unrolled inline 32-byte pubkey/hash ops (`STD_MEMCPY32`, `STD_MEMZERO32`, `STD_IS_ZERO32`) and wrappers for `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_memcmp_`. |
| `std.math` | Checked u64 arithmetic (`STD_CHECKED_ADD` / `_SUB` / `_MUL` / `_DIV` / `_REM`), `STD_MIN`, `STD_MAX`, overflow-safe `STD_CEIL_DIV`, `STD_WIDENING_MUL`, and exact 128-bit `STD_MUL_DIV` / `STD_MUL_DIV_CEIL`. |
| `std.sysvar` | Struct offsets and stack-allocated syscall loaders for `Clock`, `Rent`, `EpochSchedule`, `LastRestartSlot`, generic `STD_SYSVAR_GET`, exact integer `STD_RENT_MIN_BALANCE`, and Instructions sysvar helpers (`STD_IX_SYSVAR_COUNT` / `_CURRENT_INDEX` / `_AT`). |
| `std.account` | Direct program-owned account mutations: aliasing-safe zero-CPI `STD_LAMPORTS_TRANSFER`, atomic safe `STD_ACCT_CLOSE`, and `ACCT_ORIG_DATA_LEN`-tracked realloc (`STD_ACCT_SNAPSHOT_LEN` / `_ALL`, `STD_ACCT_REALLOC` / `_ZERO`). |
| `std.cpi` | `AccountMeta` / `Instruction` / `AccountInfo` builders, System CPIs (`STD_SYS_TRANSFER`, `_TRANSFER_SIGNED`, `_CREATE_ACCOUNT`, `_CREATE_ACCOUNT_ALLOW_PREFUND`, `_ALLOCATE`, `_ASSIGN`), incremental `STD_CPI_BEGIN` / `_PUSH` / `_INVOKE` (with build-time push-count guard and automatic stack reuse), and `STD_CPI_SIGNERS_BEGIN` / `_PUSH` / `_PTR`. |
| `std.spl` | SPL Token / Token-2022 account and mint layouts plus ready-made CPIs (`STD_SPL_TRANSFER`, `_TRANSFER_CHECKED`, `_APPROVE`, `_REVOKE`, `_SET_AUTHORITY`, `_CLEAR_AUTHORITY`, `_MINT_TO`, `_MINT_TO_CHECKED`, `_BURN`, `_CLOSE_ACCOUNT`, `_SYNC_NATIVE`, `_INITIALIZE_ACCOUNT3`, `STD_ATA_CREATE`, `_IDEMPOTENT`). |
| `std.pda` | PDA seed array on the stack; `STD_PDA_CHECK` verifies against a stored bump via `sol_sha256` (~150 CU), `STD_PDA_FIND` finds the canonical bump at init (1500 CU syscall). |
| `std.dispatch` | `STD_SWITCH`, variadic 1-byte `DISPATCH`, and 8-byte Anchor-style `DISPATCH8_BEGIN` / `_CASE` / `_END` — both pre-populating `r3` (SIMD-0449 account table) and `r5` (`program_id`) in O(1) CU. |
| `std.stack` | `STD_STACK_ALLOC name, size` names an 8-aligned stack slot below std's reserved region (`[r10 - name]`); `STD_STACK_RESET` frees them all so the next handler reuses the bytes. |
| `std.str` | `DEF_STR name, "text"` puts the bytes in `.rodata` as `name` and defines `name_end`, so `name_end - name` is the length at assembly time. |
| `std.log` | Logging syscall wrappers: `STD_LOG_STR`, `STD_LOG_SLICE`, `STD_LOG_64`, `STD_LOG_PUBKEY`, `STD_LOG_ACCT_KEY`, `STD_LOG_DATA`, `STD_LOG_DATA_1`, `STD_LOG_CU`. |
| `std.return_data` | `STD_SET_RETURN_DATA` and `STD_GET_RETURN_DATA` (`sol_set_return_data` / `sol_get_return_data`). |
| `std.hash` | Multi- and single-slice wrappers for `sol_sha256`, `sol_keccak256`, `sol_blake3`, plus sorted-pair `STD_MERKLE_VERIFY_SHA256`. |

Macros only — nothing is emitted until it is invoked, so an unused `.use` costs
zero bytes by construction. That guarantee breaks the moment a module gains a
`call` target or `.rodata`: upstream ships both unconditionally (dead-function
elimination exists but is disabled by default, rodata has no liveness pass at
all). Keep std macro-only until that lands.

Dispatch is a single variadic macro invocation. It reads the SIMD-0321 `r2`
instruction-data pointer and leaves `r2` at the discriminator byte, `r3` at
the SIMD-0449 direct account-pointer table, and `r5` at `program_id`:

```asm
.use std.dispatch : DISPATCH

.globl entrypoint
entrypoint:
  DISPATCH ix_init, ix_update, ix_close
```

## Examples

- `examples/vault` — SOL vault deposit (`DISPATCH`, `STD_ACCTS_LOAD`, `STD_SYS_TRANSFER`).
- `examples/escrow` — full SPL Token Escrow (`Make`, `Take`, `Refund`) using `std.struct`, `std.sysvar`, `std.pda`, `std.cpi`, `std.spl`, `std.account`, and `std.assert`.

## Upstream sbpf version note

On `sbpf <= 0.3.0`, macro arguments keep trailing comments (`STD_ACCT_AT r7, r3, 1  # vault` passes `1  # vault` as `\idx`). Put comments on their own line above the invocation, or upgrade to `sbpf >= 0.3.4` (which CI pins).

## Not built yet

- Unused-`.use` warning, `__USE_STD_CPI__` probe symbols, `.use x as y`.
- `crates/idl` — reserved for Anchor / Quasar / Codama IDL → `.s`.
