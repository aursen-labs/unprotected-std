# std.return_data — sol_set_return_data and sol_get_return_data wrappers for
# composable CPI return values (up to 1024 bytes).

.equ STD_RETURN_DATA_MAX, 1024

# Set this program's return data to \len bytes at \ptr (max 1024 bytes).
# Pass \ptr and \len outside r1-r2 (or already in r1, r2, or \len immediate).
# Clobbers r0-r5.
.macro STD_SET_RETURN_DATA ptr, len
  mov64 r1, \ptr
  mov64 r2, \len
  call sol_set_return_data
.endm

# Read return data from the last CPI (or this invocation) into \dst_buf (up to
# \max_len bytes) and write the 32-byte returning program id into \prog_id_out.
#
# Leaves the FULL return-data length in r0 (0 if none was set) — note that r0
# may exceed \max_len when the data was truncated, so clamp r0 to \max_len
# before copying or indexing, and always verify \prog_id_out against the
# expected callee program ID.
# Pass arguments outside r1-r3 (or already in r1, r2, r3). Clobbers r0-r5.
.macro STD_GET_RETURN_DATA dst_buf, max_len, prog_id_out
  mov64 r1, \dst_buf
  mov64 r2, \max_len
  mov64 r3, \prog_id_out
  call sol_get_return_data
.endm
