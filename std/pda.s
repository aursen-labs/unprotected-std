# std.pda — verify PDAs on the stack: build a seed array, derive, compare
# the derived address against an account's key.
#
# Verification recomputes the derivation with sol_sha256 instead of calling
# sol_create_program_address: a PDA is sha256(seeds.., bump, program_id,
# "ProgramDerivedAddress"), and the syscall's only addition is the
# off-curve check — which buys nothing at verification time. A stored bump
# was proven off-curve when it was found; an attacker-supplied bump derives
# a non-canonical address under either approach, and the account checks are
# the fence there. Signing keeps its own curve check inside invoke_signed.
# Cost: 85 + max(mem_op_base, len/2) per slice — ~150 CU for a typical shape
# — versus a flat 1500 CU for the syscall.
#
# Finding the canonical bump still needs sol_try_find_program_address:
# canonicity is defined by off-curve-ness, which a hash cannot decide.
#
# Syscall ABIs (agave and the sbpf runtime agree):
#   sol_sha256                    r1 slices {ptr,len} x16 bytes, r2 count,
#                                 r3 out 32 bytes
#   sol_try_find_program_address  r1 seeds, r2 count, r3 program_id,
#                                 r4 out address, r5 out bump;
#                                 r0 = 0 found, 1 none. 1500 CU per bump
#                                 tried, searching 255 down to 1.
#
# Limits: at most 16 seeds of at most 32 bytes each. sol_try_find_program_address
# and invoke_signed abort the VM if exceeded; STD_PDA_CHECK hashes directly with
# sol_sha256 without checking seed lengths, so callers passing dynamic seeds must
# enforce <= 32 bytes themselves.
#
# Frame: the .equ block below is the source of truth; std/lib.s shows the
# whole map. The seed array holds 18 entries — 16 seeds plus the program-id
# and marker entries STD_PDA_CHECK appends — and the region is disjoint from
# std.cpi's, so a built seed array and found bump survive a CPI (the init
# sequence find bump -> create account -> store bump needs exactly that).

.use std.input
.use std.assert

.equ STD_PDA_SEEDS,  544
.equ STD_PDA_STAGE,  1056
.equ STD_PDA_MARKER, 1080
.equ STD_PDA_ADDR,   1112
.equ STD_PDA_BUMP,   1120

# seeds <- seed-array base, stage <- constant-staging base.
.macro STD_PDA_BEGIN seeds, stage
  mov64 \seeds, r10
  sub64 \seeds, STD_PDA_SEEDS
  mov64 \stage, r10
  sub64 \stage, STD_PDA_STAGE
.endm

# Write 8 constant bytes (little-endian imm64) into staging at \soff.
# Chain with \soff + 8, ... for constants longer than 8 bytes. Clobbers \t0.
.macro STD_PDA_STAGE8 stage, soff, val, t0
  lddw \t0, \val
  stxdw [\stage + \soff + 0], \t0
.endm

# seeds[\off] <- \len bytes at register \ptr. \off is a byte offset into the
# seed array: 0, 16, 32, ... \len may be a register or an immediate.
# Clobbers \t0.
.macro STD_PDA_SEED seeds, off, ptr, len, t0
  stxdw [\seeds + \off + 0], \ptr
  mov64 \t0, \len
  stxdw [\seeds + \off + 8], \t0
.endm

# seeds[\off] <- \len staged bytes at staging offset \soff. Clobbers \t0.
.macro STD_PDA_SEED_STAGED seeds, off, stage, soff, len, t0
  mov64 \t0, \stage
  add64 \t0, \soff
  stxdw [\seeds + \off + 0], \t0
  mov64 \t0, \len
  stxdw [\seeds + \off + 8], \t0
.endm

# seeds[\off] <- the 32-byte key of account pointer \acct. Clobbers \t0.
.macro STD_PDA_SEED_KEY seeds, off, acct, t0
  mov64 \t0, \acct
  add64 \t0, ACCT_KEY
  stxdw [\seeds + \off + 0], \t0
  stdw [\seeds + \off + 8], 32
.endm

# seeds[\off] <- 1 bump byte, staged at \soff. \bump is a register (it is
# runtime data). Safe even when \t0 aliases \bump. Clobbers \t0.
.macro STD_PDA_SEED_BUMP seeds, off, stage, soff, bump, t0
  stxb [\stage + \soff], \bump
  mov64 \t0, \stage
  add64 \t0, \soff
  stxdw [\seeds + \off + 0], \t0
  stdw [\seeds + \off + 8], 1
.endm

# Exit \err unless the derived address at [r10 - STD_PDA_ADDR] equals
# \acct's key. Compares directly against the stack displacement without
# reconstructing a pointer register. \acct must live outside r0-r1.
# Clobbers r0, r1.
.macro STD_PDA_REQUIRE_DERIVED acct, err
  ldxdw r0, [\acct + ACCT_KEY + 0]
  ldxdw r1, [r10 - STD_PDA_ADDR + 0]
  jne r0, r1, std_pda_req_no_\@
  ldxdw r0, [\acct + ACCT_KEY + 8]
  ldxdw r1, [r10 - STD_PDA_ADDR + 8]
  jne r0, r1, std_pda_req_no_\@
  ldxdw r0, [\acct + ACCT_KEY + 16]
  ldxdw r1, [r10 - STD_PDA_ADDR + 16]
  jne r0, r1, std_pda_req_no_\@
  ldxdw r0, [\acct + ACCT_KEY + 24]
  ldxdw r1, [r10 - STD_PDA_ADDR + 24]
  jeq r0, r1, std_pda_req_ok_\@
std_pda_req_no_\@:
  STD_FAIL \err
std_pda_req_ok_\@:
.endm

# \acct.key == PDA(seeds[0..\n], 32 bytes at \prog)? The bump is the last
# seed. Exit \err on mismatch. Appends {program id, 32} and {marker, 21}
# after the caller's \n entries and hashes all \n + 2.
#
# Registers: \seeds in r1 and \prog in r3 (or anywhere outside r0-r5);
# \acct outside r0-r5; \n an immediate. Treat r0-r5 as clobbered.
.macro STD_PDA_CHECK seeds, n, prog, acct, err
  .equ STD_PDA_END, \n * 16
  mov64 r1, \seeds
  stxdw [r1 + STD_PDA_END + 0], \prog
  stdw [r1 + STD_PDA_END + 8], 32
  mov64 r2, r10
  sub64 r2, STD_PDA_MARKER
  stxdw [r1 + STD_PDA_END + 16], r2
  stdw [r1 + STD_PDA_END + 24], 21
  stw [r2 + 0], 0x676f7250
  stw [r2 + 4], 0x446d6172
  stw [r2 + 8], 0x76697265
  stw [r2 + 12], 0x64416465
  stw [r2 + 16], 0x73657264
  stb [r2 + 20], 0x73
  mov64 r2, \n + 2
  mov64 r3, r10
  sub64 r3, STD_PDA_ADDR
  call sol_sha256
  STD_PDA_REQUIRE_DERIVED \acct, \err
.endm

# \acct.key == the canonical PDA for seeds[0..\n] (no bump in the array)?
# Exit \eseed when no bump derives a PDA, \ekey on key mismatch. Up to
# 255 x 1500 CU — init only; afterwards store the bump and use
# STD_PDA_CHECK. On success the bump is readable via STD_PDA_BUMP.
# Registers as for STD_PDA_CHECK: \seeds in r1 and \prog in r3, or outside
# r0-r5; \acct outside r0-r5. Treat r0-r5 as clobbered.
.macro STD_PDA_FIND seeds, n, prog, acct, eseed, ekey
  mov64 r1, \seeds
  mov64 r2, \n
  mov64 r3, \prog
  mov64 r4, r10
  sub64 r4, STD_PDA_ADDR
  mov64 r5, r10
  sub64 r5, STD_PDA_BUMP
  call sol_try_find_program_address
  jeq r0, 0, std_pda_find_derived_\@
  STD_FAIL \eseed
std_pda_find_derived_\@:
  STD_PDA_REQUIRE_DERIVED \acct, \ekey
.endm

# dst <- the bump byte STD_PDA_FIND left behind.
.macro STD_PDA_BUMP dst
  ldxb \dst, [r10 - STD_PDA_BUMP]
.endm
