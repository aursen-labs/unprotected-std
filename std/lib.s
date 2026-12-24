# std — the whole library. `.use std.lib` pulls everything; prefer naming the
# modules you actually want, so the unused-import warning can do its job.
#
# Stack-frame map, bytes below r10 (ABIv0/v1; frames are 4 KiB):
#   [r10-256,  r10)       std.cpi   CPI structs + ix data + signer entry
#   [r10-544,  r10-256)   std.pda   seed array, 18 x {ptr, len}
#   [r10-1056, r10-544)   std.pda   constant-seed staging
#   [r10-1080, r10-1056)  std.pda   "ProgramDerivedAddress" marker
#   [r10-1112, r10-1080)  std.pda   derived address
#   [r10-1120, r10-1112)  std.pda   canonical bump
#   [r10-4096, r10-1120)  program   free for handlers; std.stack allocates
#                                   named slots here

.use std.input
.use std.error
.use std.assert
.use std.ids
.use std.struct
.use std.mem
.use std.math
.use std.sysvar
.use std.account
.use std.pda
.use std.cpi
.use std.spl
.use std.dispatch
.use std.str
.use std.stack
.use std.log
.use std.return_data
.use std.hash
