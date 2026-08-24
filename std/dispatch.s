# std.dispatch — discriminator dispatch over instruction data.
#
# Every macro takes \data = pointer to the FIRST BYTE of instruction data,
# with the u64 length 8 bytes before it — the shape of the r2 entry register
# (SIMD-0321) and of std_ix_data's result after add64 ptr, 8.
#
# Shape: check the length, load the discriminator once with std_disp_load*,
# then one std_disp_case* per instruction. Cases fall through: after the
# last one the caller decides what an unknown discriminator means.
#
# Discriminator immediates are the IDL's bytes read little-endian. jeq
# immediates encode as an i32 and sign-extend, so std_disp_case is only
# correct for values below 0x80000000; use std_disp_case_wide beyond that
# (every 8-byte sighash discriminator lands there).

.use std.assert

# \len <- instruction data length. Clobbers only \len.
.macro std_disp_len len, data
  ldxdw \len, [\data - 8]
.endm

# Exit \err unless at least \min bytes of data. Clobbers r0.
.macro std_disp_require_len data, min, err
  ldxdw r0, [\data - 8]
  jge r0, \min, std_disp_require_len_ok_\@
  std_fail \err
std_disp_require_len_ok_\@:
.endm

# \t0 <- the first 1 / 2 / 4 / 8 bytes of instruction data.
.macro std_disp_load1 t0, data
  ldxb \t0, [\data + 0]
.endm
.macro std_disp_load2 t0, data
  ldxh \t0, [\data + 0]
.endm
.macro std_disp_load4 t0, data
  ldxw \t0, [\data + 0]
.endm
.macro std_disp_load8 t0, data
  ldxdw \t0, [\data + 0]
.endm

# Jump to \target when the loaded discriminator \t0 is \disc (below
# 0x80000000).
.macro std_disp_case t0, disc, target
  jeq \t0, \disc, \target
.endm

# Same, for \disc with the high bit set or wider than 32 bits. Clobbers \t1.
.macro std_disp_case_wide t0, disc, target, t1
  lddw \t1, \disc
  jeq \t0, \t1, \target
.endm
