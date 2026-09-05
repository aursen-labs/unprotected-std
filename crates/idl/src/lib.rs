//! Reserved crate: IDL -> sBPF assembly.
//!
//! Planned inputs: Anchor IDL (`idl.json`), Quasar IDL (`../quasar/idl`),
//! Codama IDL. Planned output: a `.s` file built on the `std` asm library —
//! one-byte discriminator dispatch (`std.dispatch`'s `DISPATCH`), account
//! validation (`std.assert`), and typed field accessors over the account
//! cursor (`std.input`).
//!
//! Deliberately empty. ponytail: no `trait Idl` until the second format
//! actually lands — one implementation does not need an interface.
