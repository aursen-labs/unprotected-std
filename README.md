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

`build`, `test` and `e2e` expand `.use` first, into
`.charybdis/<project>/src/<name>/<name>.s`, and assemble from there — so
assembler errors point at the expanded file. `charybdis clean` removes it.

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
| `std.input` | Input-buffer layout + a **runtime account cursor**. A table of `.equ` offsets is only correct while every preceding account has `data_len == 0`; `STD_ACCT_NEXT` is correct always, duplicates included. |
| `std.error` | The 26 builtin `ProgramError` codes as the runtime decodes r0 at exit — `n << 32`, mirroring [solana-program-error](https://docs.rs/solana-program-error). Custom errors are their own u32, except custom 0, which is `STD_ERR_CUSTOM_ZERO`. |
| `std.assert` | `STD_REQUIRE_SIGNER` / `_writable` / `_executable` / `_data_len` / `_owner`, exiting with your error code. |
| `std.cpi` | `AccountMeta` / `Instruction` / `AccountInfo` builders, `STD_SYS_TRANSFER` and `STD_SYS_CREATE_ACCOUNT` (PDA-signed via the `std.pda` seed array), built from account pointers rather than hand-computed offsets. Any other CPI: `STD_CPI_BEGIN n, dlen`, one `STD_CPI_PUSH acct, writable, signer` per account (flags as immediates, no pointer held in a register), `STD_CPI_INVOKE prog, signers, nsigners`. |
| `std.pda` | PDA seed array on the stack; `STD_PDA_CHECK` verifies against a stored bump by recomputing the hash (~150 CU), `STD_PDA_FIND` finds the canonical bump at init (the 1500 CU syscall). See the module header. |
| `std.dispatch` | `STD_SWITCH reg, default, t0, t1, ...` jumps to the target at position `reg`, else `default`. Variadic `DISPATCH instruction1, instruction2, ...` does the same on the first data byte; list position is the one-byte discriminator (`0`, `1`, ...), with empty and unknown data rejected. |
| `std.stack` | `STD_STACK_ALLOC name, size` names an 8-aligned stack slot below std's reserved region (`[r10 - name]`); `STD_STACK_RESET` frees them all so the next handler reuses the bytes. Assembly-time only. |
| `std.str` | `DEF_STR name, "text"` puts the bytes in `.rodata` as `name` and defines `name_end`, so `name_end - name` is the length at assembly time. |

Macros only — nothing is emitted until it is invoked, so an unused `.use` costs
zero bytes by construction. That guarantee breaks the moment a module gains a
`call` target or `.rodata`: upstream ships both unconditionally (dead-function
elimination exists but is disabled by default, rodata has no liveness pass at
all). Keep std macro-only until that lands.

Dispatch is a single variadic macro invocation. It finds instruction data from
the ABIv0/v1 `r1` input buffer and leaves `r2` pointing at the discriminator
byte:

```asm
.use std.dispatch : DISPATCH

.globl entrypoint
entrypoint:
  DISPATCH ix_init, ix_update, ix_close
```

## One upstream sbpf bug this hit

**Macro arguments keep trailing comments.** `STD_ACCT_NEXT r7, r0  # vault`
passes `r0  # vault` as `\tmp`. Put comments on their own line above the
invocation. A one-liner in `crates/assembler/src/preprocessor/`, present on
every version including master.

(An earlier revision also described a macro-param prefix-substitution bug;
it does not exist in any assembler version — params substitute by exact name.)

## Not built yet

- `std.log` — the report's third module (`std.pda` and `std.dispatch` shipped).
- Unused-`.use` warning, `__USE_STD_CPI__` probe symbols, `.use x as y`.
- `crates/idl` — reserved for Anchor / Quasar / Codama IDL → `.s`.
