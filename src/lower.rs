//! Phase 1 (1-to-1 `.s` naming layer) + Phase 2 (static register safety).
//!
//! Every source line lowers to exactly one output line so `sbpf` diagnostics
//! continue pointing at original source lines. Zero hidden runtime
//! instructions or CU overhead are ever emitted.

use {
    crate::safety::{
        InsnEffect, MacroTable, analyze_macro_call, classify_insn, parse_reg, split_mnemonic,
        split_operands,
    },
    std::collections::{BTreeMap, BTreeSet},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldWidth {
    /// Fixed scalar field (u8/u16/u32/u64/pointer): load/store width must match.
    Scalar(u64),
    /// Multi-byte buffer or struct (`pubkey`, `[u8; N]`, nested struct):
    /// loads/stores must not exceed the size; `pda.seeds` uses exact byte length.
    Bytes(u64),
}

impl FieldWidth {
    fn byte_len(self) -> u64 {
        match self {
            FieldWidth::Scalar(n) | FieldWidth::Bytes(n) => n,
        }
    }
}

#[derive(Debug, Clone)]
struct StructField {
    sym: String,
    width: FieldWidth,
}

#[derive(Debug, Clone)]
struct StructDef {
    size: u64,
    size_sym: String,
    fields: BTreeMap<String, StructField>,
}

#[derive(Debug, Clone)]
struct AccountSlot {
    sym: String,
    data_struct: Option<String>,
}

#[derive(Debug, Clone)]
struct AccountsDef {
    len_sym: String,
    slots: Vec<AccountSlot>,
    by_name: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RegType {
    Raw,
    Account(Option<String>),
    Accounts(String),
    Struct(String),
}

impl RegType {
    fn display(&self) -> String {
        match self {
            RegType::Raw => "Raw".to_string(),
            RegType::Account(None) => "Account".to_string(),
            RegType::Account(Some(s)) => format!("Account<{s}>"),
            RegType::Accounts(s) => s.clone(),
            RegType::Struct(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct FrameSlot {
    sym: String,
    width: FieldWidth,
    declared_type: RegType,
    reg_type: RegType,
}

#[derive(Debug, Clone)]
struct AliasBinding {
    reg: u8,
    ty: RegType,
}

#[derive(Debug, Clone)]
struct DeadAlias {
    reg: u8,
    ty: RegType,
    line: usize,
    reason: String,
}

#[derive(Debug, Default)]
struct ProcState {
    in_proc: bool,
    proc_name: String,
    frame: BTreeMap<String, FrameSlot>,
    live_by_name: BTreeMap<String, AliasBinding>,
    live_by_reg: [Option<String>; 10],
    dead: BTreeMap<String, DeadAlias>,
}

impl ProcState {
    fn reset_proc(&mut self, name: String) {
        self.in_proc = true;
        self.proc_name = name;
        self.frame.clear();
        self.live_by_name.clear();
        self.live_by_reg = std::array::from_fn(|_| None);
        self.dead.clear();
    }

    fn clear_proc(&mut self) {
        self.in_proc = false;
        self.proc_name.clear();
        self.frame.clear();
        self.live_by_name.clear();
        self.live_by_reg = std::array::from_fn(|_| None);
        self.dead.clear();
    }

    fn bind(&mut self, name: String, reg: u8, ty: RegType, line: usize, reason: &str) {
        // If `name` was previously live on a different register, detach it from the old reg.
        if let Some(prev) = self.live_by_name.remove(&name)
            && self.live_by_reg[prev.reg as usize].as_deref() == Some(name.as_str())
        {
            self.live_by_reg[prev.reg as usize] = None;
        }
        // Kill any prior alias sitting on `reg`.
        if let Some(old_name) = self.live_by_reg[reg as usize].take()
            && old_name != name
            && let Some(old_binding) = self.live_by_name.remove(&old_name)
        {
            self.dead.insert(
                old_name,
                DeadAlias {
                    reg: old_binding.reg,
                    ty: old_binding.ty,
                    line,
                    reason: reason.to_string(),
                },
            );
        }
        self.dead.remove(&name);
        self.live_by_reg[reg as usize] = Some(name.clone());
        self.live_by_name.insert(name, AliasBinding { reg, ty });
    }

    fn kill_reg(&mut self, reg: u8, line: usize, reason: &str) {
        if reg >= 10 {
            return;
        }
        if let Some(old_name) = self.live_by_reg[reg as usize].take()
            && let Some(old_binding) = self.live_by_name.remove(&old_name)
        {
            self.dead.insert(
                old_name,
                DeadAlias {
                    reg: old_binding.reg,
                    ty: old_binding.ty,
                    line,
                    reason: reason.to_string(),
                },
            );
        }
    }

    fn kill_name(&mut self, name: &str, line: usize, reason: &str) -> bool {
        if let Some(binding) = self.live_by_name.remove(name) {
            if self.live_by_reg[binding.reg as usize].as_deref() == Some(name) {
                self.live_by_reg[binding.reg as usize] = None;
            }
            self.dead.insert(
                name.to_string(),
                DeadAlias {
                    reg: binding.reg,
                    ty: binding.ty,
                    line,
                    reason: reason.to_string(),
                },
            );
            true
        } else {
            false
        }
    }

    fn revive(&mut self, name: &str, line: usize) -> Result<(), String> {
        if self.live_by_name.contains_key(name) {
            return Ok(());
        }
        let Some(dead) = self.dead.remove(name) else {
            return Err(format!(
                "<input>:{line}: `.live {name}`: `{name}` was never bound in this scope"
            ));
        };
        let reason = format!("rebound to `{name}` by `.live`");
        self.bind(name.to_string(), dead.reg, dead.ty, line, &reason);
        Ok(())
    }

    fn dead_error(&self, name: &str, at: &str) -> String {
        let d = &self.dead[name];
        format!(
            "{at}: use of clobbered register alias `{name}` (r{}) — {} at line {} (if still live on this control-flow path, restore with `.live {name}` or rebind with `{name}=r{}`)",
            d.reg, d.reason, d.line, d.reg
        )
    }
}

enum BlockState {
    Top,
    InMacro,
    InStruct {
        name: String,
        start_line: usize,
        offset: u64,
        fields: BTreeMap<String, StructField>,
    },
    InAccounts {
        name: String,
        start_line: usize,
        slots: Vec<AccountSlot>,
        by_name: BTreeMap<String, usize>,
    },
    InFrame {
        start_line: usize,
    },
}

#[derive(Debug, Clone)]
struct PendingRebind {
    arg_idx: usize,
    name: String,
    reg: u8,
    explicit_ty: Option<RegType>,
}

#[derive(Debug, Clone)]
enum ArgKind {
    LiveAlias { name: String },
    RawReg(u8),
    Rebind,
    Other,
}

/// Lookup helper for suggesting which `std.*` module provides an unimported
/// dotted symbol.
pub type StdHintFn<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Output of [`lower_and_check`]: the 1-to-1 lowered program source plus any
/// synthesized helper macros (such as `pda.seeds` expansions) to place in the
/// `.include` prelude so original line numbers stay exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lowered {
    pub source: String,
    pub generated_prelude: String,
}

/// Lower Phase 1 + Phase 2 + Phase 3 syntax in `src` (preserving 1 source line
/// -> 1 lowered line) and run static register safety + macro aliasing checks.
///
/// `macros` contains all macros and symbols imported via `.use` (plus local
/// definitions from `src`).
pub fn lower_and_check(
    src: &str,
    macros: &MacroTable,
    std_hint: StdHintFn<'_>,
) -> Result<Lowered, String> {
    let mut lowerer = Lowerer {
        macros,
        std_hint,
        structs: builtin_structs(),
        accounts: BTreeMap::new(),
        local_symbols: BTreeSet::new(),
        proc_state: ProcState::default(),
        block: BlockState::Top,
        generated_prelude: String::new(),
        pda_seeds_counter: 0,
    };

    let mut out = String::with_capacity(src.len() + 256);
    for (idx, line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let lowered = lowerer.process_line(line, line_no)?;
        out.push_str(&lowered);
        out.push('\n');
    }

    match &lowerer.block {
        BlockState::InStruct {
            name, start_line, ..
        } => {
            return Err(format!(
                "<input>:{start_line}: unclosed `.struct {name}` (missing `.end`)"
            ));
        }
        BlockState::InAccounts {
            name, start_line, ..
        } => {
            return Err(format!(
                "<input>:{start_line}: unclosed `.accounts {name}` (missing `.end`)"
            ));
        }
        BlockState::InFrame { start_line } => {
            return Err(format!(
                "<input>:{start_line}: unclosed `.frame` (missing `.end`)"
            ));
        }
        BlockState::Top | BlockState::InMacro => {}
    }

    Ok(Lowered {
        source: out,
        generated_prelude: lowerer.generated_prelude,
    })
}

struct Lowerer<'a> {
    macros: &'a MacroTable,
    std_hint: StdHintFn<'a>,
    structs: BTreeMap<String, StructDef>,
    accounts: BTreeMap<String, AccountsDef>,
    local_symbols: BTreeSet<String>,
    proc_state: ProcState,
    block: BlockState,
    generated_prelude: String,
    pda_seeds_counter: usize,
}

impl<'a> Lowerer<'a> {
    fn is_known_symbol(&self, sym: &str) -> bool {
        self.macros.symbols.contains(sym) || self.local_symbols.contains(sym)
    }

    fn process_line(&mut self, line: &str, line_no: usize) -> Result<String, String> {
        let at = format!("<input>:{line_no}");
        let code_raw = strip_comment(line);
        let comment = &line[code_raw.len()..];
        let indent_len = code_raw.len() - code_raw.trim_start().len();
        let indent = &code_raw[..indent_len];
        let trimmed = code_raw.trim();

        // Inside `.macro ... .endm`: pass through verbatim (do not track `.proc`
        // aliases inside macro templates).
        if matches!(self.block, BlockState::InMacro) {
            if trimmed == ".endm" {
                self.block = BlockState::Top;
            }
            return Ok(line.to_string());
        }

        // Inside declarative blocks: `.struct`, `.accounts`, `.frame`.
        if !matches!(self.block, BlockState::Top) {
            return self.process_block_line(line, trimmed, indent, &at, line_no);
        }

        // Blank or comment-only line
        if trimmed.is_empty() {
            return Ok(line.to_string());
        }

        // Pass `.use` lines through untouched (handled by expander).
        if is_use_line(trimmed) {
            return Ok(line.to_string());
        }

        // Track entering `.macro`
        if strip_keyword(trimmed, ".macro").is_some() {
            self.block = BlockState::InMacro;
            return Ok(line.to_string());
        }

        // Declarative block openings
        if let Some(rest) = match_directive(trimmed, ".struct") {
            let name = rest.trim();
            if !is_ident(name) {
                return Err(format!("{at}: invalid `.struct` name `{name}`"));
            }
            if self.structs.contains_key(name) {
                return Err(format!("{at}: duplicate `.struct` definition `{name}`"));
            }
            self.block = BlockState::InStruct {
                name: name.to_string(),
                start_line: line_no,
                offset: 0,
                fields: BTreeMap::new(),
            };
            return Ok(format!("{indent}# .struct {name}"));
        }

        if let Some(rest) = match_directive(trimmed, ".accounts") {
            let name = rest.trim();
            if !is_ident(name) {
                return Err(format!("{at}: invalid `.accounts` name `{name}`"));
            }
            if self.accounts.contains_key(name) {
                return Err(format!("{at}: duplicate `.accounts` definition `{name}`"));
            }
            self.block = BlockState::InAccounts {
                name: name.to_string(),
                start_line: line_no,
                slots: Vec::new(),
                by_name: BTreeMap::new(),
            };
            return Ok(format!("{indent}# .accounts {name}"));
        }

        if let Some(rest) = match_directive(trimmed, ".frame") {
            if !rest.is_empty() {
                return Err(format!("{at}: unexpected arguments `{rest}` on `.frame`"));
            }
            if !self.proc_state.in_proc {
                return Err(format!("{at}: `.frame` is only allowed inside a `.proc`"));
            }
            if !self.is_known_symbol("STD_STACK_RESET") || !self.is_known_symbol("STD_STACK_ALLOC")
            {
                return Err(format!(
                    "{at}: `.frame` requires `.use std.stack` (or `.use std.lib`)"
                ));
            }
            self.block = BlockState::InFrame {
                start_line: line_no,
            };
            return Ok(format!("{indent}STD_STACK_RESET"));
        }

        // `.proc <label> [, <AccountsType>]`
        if let Some(rest) = match_directive(trimmed, ".proc") {
            let parts: Vec<&str> = rest
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() || parts.len() > 2 || !is_ident(parts[0]) {
                return Err(format!(
                    "{at}: malformed `.proc` — expected `.proc <label> [, <AccountsType>]`"
                ));
            }
            let label = parts[0];
            self.proc_state.reset_proc(label.to_string());
            self.local_symbols.insert(label.to_string());
            if let Some(&accts_name) = parts.get(1) {
                if !self.accounts.contains_key(accts_name) {
                    return Err(format!(
                        "{at}: unknown accounts layout `{accts_name}` in `.proc {label}, {accts_name}`"
                    ));
                }
                self.proc_state.bind(
                    "accts".to_string(),
                    3,
                    RegType::Accounts(accts_name.to_string()),
                    line_no,
                    "bound by `.proc`",
                );
            }
            return Ok(format!("{indent}{label}:{comment}"));
        }

        if let Some(rest) = match_directive(trimmed, ".endproc") {
            if !rest.is_empty() {
                return Err(format!("{at}: unexpected arguments `{rest}` on `.endproc`"));
            }
            self.proc_state.clear_proc();
            return Ok(format!("{indent}# .endproc"));
        }

        // `.let name = rN [: Type]`
        if let Some(rest) = match_directive(trimmed, ".let") {
            let (name, reg, explicit_ty) = self.parse_let_spec(rest, &at, ".let")?;
            let ty = explicit_ty.unwrap_or(RegType::Raw);
            let reason = format!("rebound to `{name}` by `.let`");
            self.proc_state.bind(name, reg, ty, line_no, &reason);
            return Ok(format!("{indent}# {trimmed}"));
        }

        // `.rebind name = rN [: Type]` (preserves previous type if `: Type` omitted)
        if let Some(rest) = match_directive(trimmed, ".rebind") {
            let (name, reg, explicit_ty) = self.parse_let_spec(rest, &at, ".rebind")?;
            let ty = explicit_ty
                .or_else(|| {
                    self.proc_state
                        .live_by_name
                        .get(&name)
                        .map(|b| b.ty.clone())
                })
                .or_else(|| self.proc_state.dead.get(&name).map(|d| d.ty.clone()))
                .unwrap_or(RegType::Raw);
            let reason = format!("rebound to `{name}` by `.rebind`");
            self.proc_state.bind(name, reg, ty, line_no, &reason);
            return Ok(format!("{indent}# {trimmed}"));
        }

        // `.live name1 [, name2, ...]` — control-flow join escape hatch
        if let Some(rest) = match_directive(trimmed, ".live") {
            let names: Vec<&str> = rest
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if names.is_empty() {
                return Err(format!("{at}: `.live` requires at least one alias name"));
            }
            for name in names {
                if !is_ident(name) {
                    return Err(format!("{at}: invalid alias name `{name}` in `.live`"));
                }
                self.proc_state.revive(name, line_no)?;
            }
            return Ok(format!("{indent}# {trimmed}"));
        }

        // `.unbind name1 [, name2, ...]`
        if let Some(rest) = match_directive(trimmed, ".unbind") {
            let names: Vec<&str> = rest
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if names.is_empty() {
                return Err(format!("{at}: `.unbind` requires at least one alias name"));
            }
            for name in names {
                if !is_ident(name) || parse_reg(name).is_some() {
                    return Err(format!("{at}: invalid alias name `{name}` in `.unbind`"));
                }
                if !self
                    .proc_state
                    .kill_name(name, line_no, "unbound by `.unbind`")
                    && !self.proc_state.dead.contains_key(name)
                {
                    return Err(format!(
                        "{at}: `.unbind {name}`: `{name}` was never bound in this scope"
                    ));
                }
            }
            return Ok(format!("{indent}# {trimmed}"));
        }

        if let Some(rest) = match_directive(trimmed, ".end") {
            if !rest.is_empty() {
                return Err(format!(
                    "{at}: unexpected `.end {rest}` with no open `.struct`, `.accounts`, or `.frame`"
                ));
            }
            return Err(format!(
                "{at}: unexpected `.end` with no open `.struct`, `.accounts`, or `.frame`"
            ));
        }

        // Section switch ends active `.proc` scope (e.g. `.rodata` after code).
        if matches!(trimmed, ".rodata" | ".data" | ".bss") || trimmed.starts_with(".section") {
            self.proc_state.clear_proc();
            return Ok(line.to_string());
        }

        // `.equ NAME, VALUE` — lower string immediates / constants in VALUE
        if let Some(rest) = strip_keyword(trimmed, ".equ") {
            if let Some((sym, val)) = rest.split_once(',') {
                let sym_t = sym.trim();
                if is_ident(sym_t) {
                    self.local_symbols.insert(sym_t.to_string());
                }
                let val_lowered = self.lower_const_expr(val.trim(), &at)?;
                return Ok(format!("{indent}.equ {sym_t}, {val_lowered}{comment}"));
            }
            return Ok(line.to_string());
        }

        // Other assembler directives (`.globl`, `.if`, `.else`, `.endif`, `.ascii`, `.include`, etc.)
        if trimmed.starts_with('.') {
            return Ok(line.to_string());
        }

        // Standalone label `foo:`
        if let Some(label) = trimmed.strip_suffix(':')
            && is_ident(label.trim())
        {
            self.local_symbols.insert(label.trim().to_string());
            return Ok(line.to_string());
        }

        // Label followed by statement on the same line: `foo: mov64 r0, 0`
        let (label_prefix, stmt) = split_inline_label(trimmed);
        if let Some(lbl) = label_prefix {
            self.local_symbols.insert(lbl.to_string());
        }

        let lowered_stmt = self.process_statement(stmt, &at, line_no, comment)?;
        if let Some(lbl) = label_prefix {
            Ok(format!("{indent}{lbl}: {lowered_stmt}"))
        } else {
            Ok(format!("{indent}{lowered_stmt}"))
        }
    }

    fn process_block_line(
        &mut self,
        line: &str,
        trimmed: &str,
        indent: &str,
        at: &str,
        line_no: usize,
    ) -> Result<String, String> {
        if trimmed.is_empty() {
            return Ok(line.to_string());
        }
        if trimmed == ".end" {
            let finished = std::mem::replace(&mut self.block, BlockState::Top);
            match finished {
                BlockState::InStruct {
                    name,
                    offset,
                    fields,
                    ..
                } => {
                    let size_sym = format!("{name}__size");
                    self.local_symbols.insert(size_sym.clone());
                    self.structs.insert(
                        name,
                        StructDef {
                            size: offset,
                            size_sym: size_sym.clone(),
                            fields,
                        },
                    );
                    return Ok(format!("{indent}.equ {size_sym}, {offset}"));
                }
                BlockState::InAccounts {
                    name,
                    slots,
                    by_name,
                    ..
                } => {
                    let len = slots.len();
                    let len_sym = format!("{name}__len");
                    self.local_symbols.insert(len_sym.clone());
                    self.accounts.insert(
                        name,
                        AccountsDef {
                            len_sym: len_sym.clone(),
                            slots,
                            by_name,
                        },
                    );
                    return Ok(format!("{indent}.equ {len_sym}, {len}"));
                }
                BlockState::InFrame { .. } => {
                    return Ok(format!("{indent}# .end frame"));
                }
                BlockState::Top | BlockState::InMacro => unreachable!(),
            }
        }

        // Inside block body
        match &mut self.block {
            BlockState::InStruct {
                name,
                offset,
                fields,
                ..
            } => {
                let (fname, ftype_str) = parse_name_and_type(trimmed)
                    .ok_or_else(|| format!("{at}: invalid `.struct` field `{trimmed}`"))?;
                if fname == "size" {
                    return Err(format!(
                        "{at}: `.struct {name}` field cannot be named `size` (reserved for `{name}.size`)"
                    ));
                }
                if fields.contains_key(fname) {
                    return Err(format!(
                        "{at}: duplicate field `{fname}` in `.struct {name}`"
                    ));
                }
                let fwidth = parse_type_width(ftype_str, &self.structs).ok_or_else(|| {
                    format!("{at}: unknown field type `{ftype_str}` in `.struct {name}`")
                })?;
                let field_off = *offset;
                *offset += fwidth.byte_len();
                let sym = format!("{name}__{fname}");
                self.local_symbols.insert(sym.clone());
                fields.insert(
                    fname.to_string(),
                    StructField {
                        sym: sym.clone(),
                        width: fwidth,
                    },
                );
                Ok(format!("{indent}.equ {sym}, {field_off}"))
            }
            BlockState::InAccounts {
                name,
                slots,
                by_name,
                ..
            } => {
                let (aname, atype_opt) = parse_account_entry(trimmed)
                    .ok_or_else(|| format!("{at}: invalid `.accounts` entry `{trimmed}`"))?;
                if aname == "len" {
                    return Err(format!(
                        "{at}: `.accounts {name}` entry cannot be named `len` (reserved for `{name}.len`)"
                    ));
                }
                if by_name.contains_key(aname) {
                    return Err(format!(
                        "{at}: duplicate account `{aname}` in `.accounts {name}`"
                    ));
                }
                let data_struct = match atype_opt {
                    Some(sname) => {
                        if !self.structs.contains_key(sname) {
                            return Err(format!(
                                "{at}: unknown struct `{sname}` for account `{aname}` in `.accounts {name}`"
                            ));
                        }
                        Some(sname.to_string())
                    }
                    None => None,
                };
                let idx = slots.len();
                let off = (idx as u64) * 8;
                let sym = format!("{name}__{aname}");
                self.local_symbols.insert(sym.clone());
                by_name.insert(aname.to_string(), idx);
                slots.push(AccountSlot {
                    sym: sym.clone(),
                    data_struct,
                });
                Ok(format!("{indent}.equ {sym}, {off}"))
            }
            BlockState::InFrame { .. } => {
                let (slot_name, type_str) = parse_name_and_type(trimmed)
                    .ok_or_else(|| format!("{at}: invalid `.frame` slot `{trimmed}`"))?;
                if self.proc_state.frame.contains_key(slot_name) {
                    return Err(format!(
                        "{at}: duplicate `.frame` slot `{slot_name}` in `.proc {}`",
                        self.proc_state.proc_name
                    ));
                }
                let (size, width, reg_type) = self.parse_frame_slot_type(type_str, at)?;
                let sym = format!("__frame_{}_{}", self.proc_state.proc_name, slot_name);
                self.local_symbols.insert(sym.clone());
                self.proc_state.frame.insert(
                    slot_name.to_string(),
                    FrameSlot {
                        sym: sym.clone(),
                        width,
                        declared_type: reg_type.clone(),
                        reg_type,
                    },
                );
                let _ = line_no;
                Ok(format!("{indent}STD_STACK_ALLOC {sym}, {size}"))
            }
            BlockState::Top | BlockState::InMacro => unreachable!(),
        }
    }

    fn process_statement(
        &mut self,
        stmt: &str,
        at: &str,
        line_no: usize,
        comment: &str,
    ) -> Result<String, String> {
        let (raw_mnemonic, rest) = split_mnemonic(stmt);
        let display_mnemonic = raw_mnemonic;

        // 0. Synthesized `pda.seeds` helper (1-to-1 call to a prelude macro).
        if raw_mnemonic == "pda.seeds" {
            return self.lower_pda_seeds(rest, at, line_no);
        }

        // 1. Resolve dotted namespace mnemonic (e.g. `require.signer` -> `STD_REQUIRE_SIGNER`)
        let lowered_mnemonic = if raw_mnemonic.contains('.') {
            self.resolve_dotted_symbol(raw_mnemonic, at)?
        } else {
            raw_mnemonic.to_string()
        };

        let is_macro = self.macros.macros.contains_key(&lowered_mnemonic);
        let insn_effect = if is_macro {
            InsnEffect::Unknown
        } else {
            classify_insn(&lowered_mnemonic)
        };
        let keep_string_literals = matches!(lowered_mnemonic.as_str(), "DEF_STR");
        let is_branch_or_call = matches!(
            lowered_mnemonic.to_ascii_lowercase().as_str(),
            "ja" | "call"
                | "jeq"
                | "jne"
                | "jgt"
                | "jge"
                | "jlt"
                | "jle"
                | "jset"
                | "jsgt"
                | "jsge"
                | "jslt"
                | "jsle"
                | "jeq32"
                | "jne32"
                | "jgt32"
                | "jge32"
                | "jlt32"
                | "jle32"
                | "jset32"
                | "jsgt32"
                | "jsge32"
                | "jslt32"
                | "jsle32"
        );

        let raw_ops = split_operands(rest);
        let (raw_ops, named_arg_positions) = self.reorder_named_macro_args(
            &lowered_mnemonic,
            display_mnemonic,
            is_macro,
            raw_ops,
            at,
        )?;
        let mut lowered_args: Vec<String> = Vec::with_capacity(raw_ops.len());
        let mut arg_kinds: Vec<ArgKind> = Vec::with_capacity(raw_ops.len());
        let mut pending_rebinds: Vec<PendingRebind> = Vec::new();
        let mut inferred_mem_rhs_type: Option<RegType> = None;
        let mut inferred_reg_rhs_type: Option<RegType> = None;
        let mut stored_frame_slot: Option<String> = None;
        let mem_access_check = if is_macro {
            None
        } else {
            mem_insn_width(&lowered_mnemonic)
        };

        for (op_idx, raw_op) in raw_ops.iter().enumerate() {
            let op = raw_op.trim();
            if op.is_empty() {
                continue;
            }
            // Don't treat branch/call label targets as register aliases!
            let is_label_target = is_branch_or_call
                && ((lowered_mnemonic.eq_ignore_ascii_case("ja")
                    || lowered_mnemonic.eq_ignore_ascii_case("call"))
                    && op_idx == 0
                    || (op_idx == 2));
            if is_label_target && is_ident(op) {
                lowered_args.push(op.to_string());
                arg_kinds.push(ArgKind::Other);
                continue;
            }

            // Inline register rebinding: `name=rN` or `name=rN:Type`
            if let Some((name, reg, explicit_ty)) = self.try_parse_inline_rebind(op, at)? {
                let arg_idx = lowered_args.len();
                pending_rebinds.push(PendingRebind {
                    arg_idx,
                    name,
                    reg,
                    explicit_ty,
                });
                lowered_args.push(format!("r{reg}"));
                arg_kinds.push(ArgKind::Rebind);
                continue;
            }

            // Memory operand `[...]`
            if op.starts_with('[') && op.ends_with(']') {
                let mem = self.lower_mem_operand(op, at)?;
                if let Some((expected_op_idx, insn_w, kind)) = mem_access_check
                    && op_idx == expected_op_idx
                    && let Some((field_label, fwidth)) = &mem.field_info
                {
                    check_mem_width(display_mnemonic, insn_w, kind, field_label, *fwidth, at)?;
                }
                if op_idx == 0 && mem.frame_slot.is_some() {
                    stored_frame_slot = mem.frame_slot;
                }
                if op_idx == 1 && inferred_mem_rhs_type.is_none() {
                    inferred_mem_rhs_type = mem.inferred_ty;
                }
                lowered_args.push(mem.text);
                arg_kinds.push(ArgKind::Other);
                continue;
            }

            // Standalone string literal immediate `"escrow"` -> `0x776f72637365`
            if !keep_string_literals && op.starts_with('"') && op.ends_with('"') && op.len() >= 2 {
                let hex = decode_ascii_u64_lit(op, at)?;
                lowered_args.push(hex);
                arg_kinds.push(ArgKind::Other);
                continue;
            }

            // Standalone alias field access outside brackets: `escrow.data.maker` / `maker.key`
            // -> expands to `(rN, offset)` pair!
            if let Some((reg_str, off_str)) = self.try_lower_pair_operand(op, at)? {
                if named_arg_positions.contains(&op_idx) {
                    return Err(format!(
                        "{at}: `{op}` expands to a two-argument `(reg, offset)` pair and cannot be bound to a single named parameter in `{display_mnemonic}` (pass separate named arguments or use positional pair syntax)"
                    ));
                }
                lowered_args.push(reg_str);
                arg_kinds.push(ArgKind::Other);
                lowered_args.push(off_str);
                arg_kinds.push(ArgKind::Other);
                continue;
            }

            // Standalone live/dead alias or raw register or constant expression
            if is_ident(op) {
                if let Some(r) = parse_reg(op) {
                    lowered_args.push(op.to_string());
                    arg_kinds.push(if r < 10 {
                        ArgKind::RawReg(r)
                    } else {
                        ArgKind::Other
                    });
                    continue;
                }
                if let Some(binding) = self.proc_state.live_by_name.get(op) {
                    if op_idx == 1 && inferred_reg_rhs_type.is_none() {
                        inferred_reg_rhs_type = Some(binding.ty.clone());
                    }
                    lowered_args.push(format!("r{}", binding.reg));
                    arg_kinds.push(ArgKind::LiveAlias {
                        name: op.to_string(),
                    });
                    continue;
                }
                if self.proc_state.dead.contains_key(op) {
                    return Err(self.proc_state.dead_error(op, at));
                }
                lowered_args.push(op.to_string());
                arg_kinds.push(ArgKind::Other);
                continue;
            }

            // Compound expression / dotted constant (e.g. `err.invalid_argument`,
            // `Escrow.size`, `ACCT_DATA + Escrow.seed`, `"escrow"` inside expr)
            let expr = self.lower_expr(op, at, keep_string_literals)?;
            lowered_args.push(expr);
            arg_kinds.push(ArgKind::Other);
        }

        // 2. Apply register safety checks & effects!
        if is_macro {
            // Run derived clobber + macro-arg aliasing lint!
            let effect = analyze_macro_call(
                self.macros,
                &lowered_mnemonic,
                &lowered_args,
                at,
                display_mnemonic,
            )?;

            // Validate inline rebindings:
            // - only on written non-scratch output params
            // - no duplicate alias names or duplicate target registers in one call
            let mut seen_rebind_names: BTreeSet<&str> = BTreeSet::new();
            let mut seen_rebind_regs: BTreeMap<u8, &str> = BTreeMap::new();
            for rb in &pending_rebinds {
                if !effect.written_output_params.contains_key(&rb.arg_idx) {
                    return Err(format!(
                        "{at}: inline register binding `{}=r{}` is only allowed on an output register operand of `{display_mnemonic}`",
                        rb.name, rb.reg
                    ));
                }
                if !seen_rebind_names.insert(rb.name.as_str()) {
                    return Err(format!(
                        "{at}: duplicate inline register binding name `{}` in `{display_mnemonic}`",
                        rb.name
                    ));
                }
                if let Some(prev_name) = seen_rebind_regs.insert(rb.reg, rb.name.as_str()) {
                    return Err(format!(
                        "{at}: cannot bind both `{prev_name}` and `{}` to r{} in `{display_mnemonic}`",
                        rb.name, rb.reg
                    ));
                }
            }

            // Check special type propagation and layout bounds for `STD_ACCTS_LOAD` and `STD_ACCT_AT`
            let mut macro_inferred_types: BTreeMap<usize, RegType> = BTreeMap::new();
            if lowered_mnemonic == "STD_ACCTS_LOAD"
                && let Some(ArgKind::LiveAlias { name: tbl_name, .. }) = arg_kinds.first()
                && let Some(AliasBinding {
                    ty: RegType::Accounts(layout_name),
                    ..
                }) = self.proc_state.live_by_name.get(tbl_name)
                && let Some(layout) = self.accounts.get(layout_name)
            {
                let loaded_count = lowered_args.len().saturating_sub(1);
                if loaded_count > layout.slots.len() {
                    return Err(format!(
                        "{at}: `{display_mnemonic}` loads {loaded_count} accounts, but `{layout_name}` only defines {}",
                        layout.slots.len()
                    ));
                }
                for (slot_idx, slot) in layout.slots.iter().enumerate() {
                    let arg_idx = slot_idx + 1;
                    if arg_idx < lowered_args.len() {
                        macro_inferred_types
                            .insert(arg_idx, RegType::Account(slot.data_struct.clone()));
                    }
                }
            } else if lowered_mnemonic == "STD_ACCT_AT"
                && let Some(ArgKind::LiveAlias { name: tbl_name, .. }) = arg_kinds.get(1)
                && let Some(AliasBinding {
                    ty: RegType::Accounts(layout_name),
                    ..
                }) = self.proc_state.live_by_name.get(tbl_name)
                && let Some(layout) = self.accounts.get(layout_name)
                && let Some(idx_str) = lowered_args.get(2)
                && let Ok(slot_idx) = idx_str.parse::<usize>()
            {
                let Some(slot) = layout.slots.get(slot_idx) else {
                    return Err(format!(
                        "{at}: account index {slot_idx} out of bounds for `{layout_name}` (len {})",
                        layout.slots.len()
                    ));
                };
                macro_inferred_types.insert(0, RegType::Account(slot.data_struct.clone()));
            }

            let clobber_reason = format!("clobbered by `{display_mnemonic}`");

            // Kill registers clobbered by hardcoded writes / `call` / scratch params
            for r in 0..10u8 {
                if (effect.clobbered_mask & (1u16 << r)) != 0 {
                    self.proc_state.kill_reg(r, line_no, &clobber_reason);
                }
            }
            for &r in effect.written_scratch_params.values() {
                self.proc_state.kill_reg(r, line_no, &clobber_reason);
            }

            // Handle written non-scratch output params:
            // - raw `rN` -> kills any alias on `rN`
            // - live alias -> keeps `Raw` aliases live (e.g. `math.checked_add amt, 1, err`);
            //   for typed pointer aliases (`Account`/`Accounts`/`Struct`), only keeps live
            //   if the macro produces the exact same type, otherwise kills the invalidated alias
            //   (e.g. `acct.snapshot_all accts, ...`, `pda.bump owner`, `acct.load accts, r6, accts`).
            // - inline rebind -> applied below
            for (&p_idx, &r) in &effect.written_output_params {
                match arg_kinds.get(p_idx) {
                    Some(ArgKind::RawReg(_)) => {
                        self.proc_state.kill_reg(r, line_no, &clobber_reason);
                    }
                    Some(ArgKind::LiveAlias { name }) => {
                        if let Some(binding) = self.proc_state.live_by_name.get(name)
                            && binding.ty != RegType::Raw
                        {
                            let preserves_type = macro_inferred_types
                                .get(&p_idx)
                                .is_some_and(|t| *t == binding.ty);
                            if !preserves_type {
                                let reason = format!(
                                    "modified by `{display_mnemonic}` (invalidating `{}` pointer)",
                                    binding.ty.display()
                                );
                                self.proc_state.kill_reg(r, line_no, &reason);
                            }
                        }
                    }
                    _ => {}
                }
            }

            // Apply inline rebindings
            for rb in pending_rebinds {
                let ty = rb
                    .explicit_ty
                    .or_else(|| macro_inferred_types.get(&rb.arg_idx).cloned())
                    .unwrap_or(RegType::Raw);
                let reason = format!("rebound to `{}` by `{display_mnemonic}`", rb.name);
                self.proc_state.bind(rb.name, rb.reg, ty, line_no, &reason);
            }
        } else {
            // Primitive sBPF instruction
            let is_mov64 = matches!(
                lowered_mnemonic.to_ascii_lowercase().as_str(),
                "mov" | "mov64"
            );
            let is_ldxdw = lowered_mnemonic.eq_ignore_ascii_case("ldxdw");
            let propagated_rhs_type = if is_ldxdw {
                inferred_mem_rhs_type
            } else if is_mov64 {
                inferred_reg_rhs_type.clone()
            } else {
                None
            };

            match insn_effect {
                InsnEffect::WriteDst | InsnEffect::ReadWriteDst => {
                    for rb in &pending_rebinds {
                        if rb.arg_idx != 0 {
                            return Err(format!(
                                "{at}: inline register binding `{}=r{}` is only allowed on the destination operand of `{display_mnemonic}`",
                                rb.name, rb.reg
                            ));
                        }
                    }
                    if let Some(rb) = pending_rebinds.into_iter().next() {
                        let ty = rb
                            .explicit_ty
                            .or(propagated_rhs_type)
                            .unwrap_or(RegType::Raw);
                        let reason = format!("rebound to `{}` by `{display_mnemonic}`", rb.name);
                        self.proc_state.bind(rb.name, rb.reg, ty, line_no, &reason);
                    } else if let Some(ArgKind::RawReg(r)) = arg_kinds.first() {
                        let reason = format!("overwritten by `{display_mnemonic} r{r}, ...`");
                        self.proc_state.kill_reg(*r, line_no, &reason);
                    } else if let Some(ArgKind::LiveAlias { name }) = arg_kinds.first()
                        && let Some(binding) = self.proc_state.live_by_name.get(name)
                        && binding.ty != RegType::Raw
                    {
                        let preserves_type = propagated_rhs_type
                            .as_ref()
                            .is_some_and(|t| *t == binding.ty);
                        if !preserves_type {
                            let r = binding.reg;
                            let reason = format!(
                                "overwritten by `{display_mnemonic}` (invalidating `{}` pointer)",
                                binding.ty.display()
                            );
                            self.proc_state.kill_reg(r, line_no, &reason);
                        }
                    }
                }
                InsnEffect::Call => {
                    if !pending_rebinds.is_empty() {
                        let rb = &pending_rebinds[0];
                        return Err(format!(
                            "{at}: inline register binding `{}=r{}` is not allowed on `{display_mnemonic}`",
                            rb.name, rb.reg
                        ));
                    }
                    let reason = format!("clobbered by `{stmt}`");
                    for r in 0..6u8 {
                        self.proc_state.kill_reg(r, line_no, &reason);
                    }
                }
                InsnEffect::ReadOnly | InsnEffect::Exit | InsnEffect::Unknown => {
                    if !pending_rebinds.is_empty() {
                        let rb = &pending_rebinds[0];
                        return Err(format!(
                            "{at}: inline register binding `{}=r{}` is not allowed on `{display_mnemonic}`",
                            rb.name, rb.reg
                        ));
                    }
                    // Propagate typed alias stored into an untyped `u64` `.frame` slot
                    // (e.g. `stxdw [sp.accts], accts`) so reloading `ldxdw accts=r4, [sp.accts]`
                    // preserves its type even when the slot was declared as `u64`, and reset
                    // back to `Raw` if that untyped slot is later overwritten with a raw value.
                    if lowered_mnemonic.eq_ignore_ascii_case("stxdw")
                        && let Some(slot_name) = stored_frame_slot
                        && let Some(slot) = self.proc_state.frame.get_mut(&slot_name)
                        && slot.declared_type == RegType::Raw
                    {
                        slot.reg_type = inferred_reg_rhs_type.unwrap_or(RegType::Raw);
                    }
                }
            }
        }

        // 3. Reconstruct lowered single line.
        // Note: on `sbpf <= 0.3.0`, trailing `# comments` on macro call lines
        // get absorbed into the final macro argument, so omit trailing comments
        // on lowered macro invocations.
        let suffix_comment = if is_macro { "" } else { comment };
        if lowered_args.is_empty() {
            Ok(format!("{lowered_mnemonic}{suffix_comment}"))
        } else {
            Ok(format!(
                "{lowered_mnemonic} {}{suffix_comment}",
                lowered_args.join(", ")
            ))
        }
    }

    fn parse_let_spec(
        &self,
        rest: &str,
        at: &str,
        directive: &str,
    ) -> Result<(String, u8, Option<RegType>), String> {
        let Some((lhs, rhs)) = rest.split_once('=') else {
            return Err(format!(
                "{at}: malformed `{directive}` — expected `{directive} <name> = rN [: Type]`"
            ));
        };
        let name = lhs.trim();
        validate_alias_name(name, at)?;
        let (reg_str, ty_str) = match rhs.split_once(':') {
            Some((r, t)) => (r.trim(), Some(t.trim())),
            None => (rhs.trim(), None),
        };
        let reg = parse_bindable_reg(reg_str, at)?;
        let ty = match ty_str {
            Some(t) => Some(self.parse_reg_type(t, at)?),
            None => None,
        };
        Ok((name.to_string(), reg, ty))
    }

    fn try_parse_inline_rebind(
        &self,
        op: &str,
        at: &str,
    ) -> Result<Option<(String, u8, Option<RegType>)>, String> {
        if op.starts_with('[') || op.starts_with('"') {
            return Ok(None);
        }
        let Some((lhs, rhs)) = op.split_once('=') else {
            return Ok(None);
        };
        // Avoid matching `==`, `!=`, `<=`, `>=`
        if rhs.starts_with('=') || lhs.ends_with('!') || lhs.ends_with('<') || lhs.ends_with('>') {
            return Ok(None);
        }
        let name = lhs.trim();
        validate_alias_name(name, at)?;
        let (reg_str, ty_str) = match rhs.split_once(':') {
            Some((r, t)) => (r.trim(), Some(t.trim())),
            None => (rhs.trim(), None),
        };
        let reg = parse_bindable_reg(reg_str, at)?;
        let ty = match ty_str {
            Some(t) => Some(self.parse_reg_type(t, at)?),
            None => None,
        };
        Ok(Some((name.to_string(), reg, ty)))
    }

    fn parse_reg_type(&self, t: &str, at: &str) -> Result<RegType, String> {
        let t = t.trim();
        if t == "Account" {
            return Ok(RegType::Account(None));
        }
        if let Some(inner) = t
            .strip_prefix("Account<")
            .and_then(|s| s.strip_suffix('>'))
            .or_else(|| t.strip_prefix("Account(").and_then(|s| s.strip_suffix(')')))
        {
            let inner = inner.trim();
            if !self.structs.contains_key(inner) {
                return Err(format!(
                    "{at}: unknown struct `{inner}` in `Account<{inner}>`"
                ));
            }
            return Ok(RegType::Account(Some(inner.to_string())));
        }
        if self.accounts.contains_key(t) {
            return Ok(RegType::Accounts(t.to_string()));
        }
        if self.structs.contains_key(t) {
            return Ok(RegType::Struct(t.to_string()));
        }
        Err(format!("{at}: unknown register type `{t}`"))
    }

    fn parse_frame_slot_type(
        &self,
        t: &str,
        at: &str,
    ) -> Result<(u64, FieldWidth, RegType), String> {
        let t = t.trim();
        if let Ok(n) = parse_u64_lit(t) {
            if n == 0 {
                return Err(format!("{at}: `.frame` slot size must be > 0"));
            }
            return Ok((n, FieldWidth::Bytes(n), RegType::Raw));
        }
        if t == "Account" {
            return Ok((8, FieldWidth::Scalar(8), RegType::Account(None)));
        }
        if let Some(inner) = t.strip_prefix("Account<").and_then(|s| s.strip_suffix('>')) {
            let inner = inner.trim();
            if !self.structs.contains_key(inner) {
                return Err(format!(
                    "{at}: unknown struct `{inner}` in `Account<{inner}>`"
                ));
            }
            return Ok((
                8,
                FieldWidth::Scalar(8),
                RegType::Account(Some(inner.to_string())),
            ));
        }
        if self.accounts.contains_key(t) {
            return Ok((8, FieldWidth::Scalar(8), RegType::Accounts(t.to_string())));
        }
        if let Some(s) = self.structs.get(t) {
            return Ok((
                s.size,
                FieldWidth::Bytes(s.size),
                RegType::Struct(t.to_string()),
            ));
        }
        if let Some(w) = parse_type_width(t, &self.structs) {
            return Ok((w.byte_len(), w, RegType::Raw));
        }
        Err(format!("{at}: unknown `.frame` slot type `{t}`"))
    }

    fn lower_mem_operand(&self, op: &str, at: &str) -> Result<LoweredMem, String> {
        let inner = op[1..op.len() - 1].trim();
        // Split leading term from optional `+ tail` / `- tail`
        let (head, tail) = split_mem_head(inner);
        let lowered_tail = if tail.is_empty() {
            String::new()
        } else {
            self.lower_mem_tail(tail, at)?
        };

        // `[sp.<slot>]` or `[sp.<slot>.<field>]`
        if let Some(sp_rest) = head.strip_prefix("sp.") {
            if !self.proc_state.in_proc {
                return Err(format!(
                    "{at}: `[sp.{sp_rest}]` is only valid inside a `.proc`"
                ));
            }
            let mut parts = sp_rest.split('.');
            let slot_name = parts.next().unwrap_or("");
            let sub_field = parts.next();
            if parts.next().is_some() {
                return Err(format!("{at}: invalid frame access `[sp.{sp_rest}]`"));
            }
            let Some(slot) = self.proc_state.frame.get(slot_name) else {
                return Err(format!(
                    "{at}: unknown `.frame` slot `sp.{slot_name}` in `.proc {}`",
                    self.proc_state.proc_name
                ));
            };
            if let Some(field) = sub_field {
                let RegType::Struct(sname) = &slot.reg_type else {
                    return Err(format!(
                        "{at}: frame slot `sp.{slot_name}` is not a struct (cannot access `.{field}`)"
                    ));
                };
                let sdef = &self.structs[sname];
                let Some(f) = sdef.fields.get(field) else {
                    return Err(format!("{at}: struct `{sname}` has no field `{field}`"));
                };
                let field_info = lowered_tail
                    .is_empty()
                    .then(|| (format!("{sname}.{field}"), f.width));
                return Ok(LoweredMem {
                    text: format!("[r10 - {} + {}{lowered_tail}]", slot.sym, f.sym),
                    inferred_ty: None,
                    frame_slot: None,
                    field_info,
                });
            }
            let (inferred_ty, frame_slot, field_info) = if lowered_tail.is_empty() {
                (
                    Some(slot.reg_type.clone()),
                    Some(slot_name.to_string()),
                    Some((format!("sp.{slot_name}"), slot.width)),
                )
            } else {
                (None, None, None)
            };
            return Ok(LoweredMem {
                text: format!("[r10 - {}{lowered_tail}]", slot.sym),
                inferred_ty,
                frame_slot,
                field_info,
            });
        }

        // `[alias.field]` or `[alias.data.field]`
        if head.contains('.') {
            let (reg, off_expr, elem_ty, field_label, width) =
                self.resolve_alias_field_access(head, at)?;
            let (inferred_ty, field_info) = if lowered_tail.is_empty() {
                (elem_ty, Some((field_label, width)))
            } else {
                (None, None)
            };
            return Ok(LoweredMem {
                text: format!("[r{reg} + {off_expr}{lowered_tail}]"),
                inferred_ty,
                frame_slot: None,
                field_info,
            });
        }

        // `[alias]` or `[alias + disp]`
        if is_ident(head) {
            if parse_reg(head).is_some() {
                return Ok(LoweredMem {
                    text: format!("[{head}{lowered_tail}]"),
                    inferred_ty: None,
                    frame_slot: None,
                    field_info: None,
                });
            }
            if let Some(binding) = self.proc_state.live_by_name.get(head) {
                return Ok(LoweredMem {
                    text: format!("[r{}{lowered_tail}]", binding.reg),
                    inferred_ty: None,
                    frame_slot: None,
                    field_info: None,
                });
            }
            if self.proc_state.dead.contains_key(head) {
                return Err(self.proc_state.dead_error(head, at));
            }
        }

        Ok(LoweredMem {
            text: format!("[{head}{lowered_tail}]"),
            inferred_ty: None,
            frame_slot: None,
            field_info: None,
        })
    }

    fn lower_mem_tail(&self, tail: &str, at: &str) -> Result<String, String> {
        self.lower_expr(tail, at, false)
    }

    /// Resolve `alias.field` or `alias.data.field` into
    /// `(reg, offset_expr, optional_loaded_type, display_field_name, width)`.
    fn resolve_alias_field_access(
        &self,
        expr: &str,
        at: &str,
    ) -> Result<(u8, String, Option<RegType>, String, FieldWidth), String> {
        let parts: Vec<&str> = expr.split('.').collect();
        if parts.len() < 2 || parts.len() > 3 || parts.iter().any(|p| !is_ident(p)) {
            return Err(format!("{at}: invalid field access `{expr}`"));
        }
        let base = parts[0];
        if self.proc_state.dead.contains_key(base) {
            return Err(self.proc_state.dead_error(base, at));
        }
        let Some(binding) = self.proc_state.live_by_name.get(base) else {
            return Err(format!("{at}: unknown register alias `{base}` in `{expr}`"));
        };
        let reg = binding.reg;

        match &binding.ty {
            RegType::Accounts(layout_name) => {
                if parts.len() != 2 {
                    return Err(format!(
                        "{at}: accounts table `{base}` ({layout_name}) only supports `<accts>.<name>`, got `{expr}`"
                    ));
                }
                let layout = &self.accounts[layout_name];
                let Some(&idx) = layout.by_name.get(parts[1]) else {
                    return Err(format!(
                        "{at}: accounts layout `{layout_name}` has no account `{}`",
                        parts[1]
                    ));
                };
                let slot = &layout.slots[idx];
                Ok((
                    reg,
                    slot.sym.clone(),
                    Some(RegType::Account(slot.data_struct.clone())),
                    format!("{layout_name}.{}", parts[1]),
                    FieldWidth::Scalar(8),
                ))
            }
            RegType::Account(opt_struct) => {
                if parts.len() == 3 {
                    if parts[1] != "data" {
                        return Err(format!(
                            "{at}: invalid account field `{expr}` — expected `{base}.data.<field>`"
                        ));
                    }
                    let Some(sname) = opt_struct else {
                        return Err(format!(
                            "{at}: account `{base}` has no struct type for `{expr}` (bind it in `.accounts` or `.let {base} = r{reg} : Account<Struct>`)"
                        ));
                    };
                    let sdef = &self.structs[sname];
                    let Some(f) = sdef.fields.get(parts[2]) else {
                        return Err(format!(
                            "{at}: struct `{sname}` has no field `{}` in `{expr}`",
                            parts[2]
                        ));
                    };
                    return Ok((
                        reg,
                        format!("ACCT_DATA + {}", f.sym),
                        None,
                        format!("{sname}.{}", parts[2]),
                        f.width,
                    ));
                }
                if let Some((hdr, width)) = account_header_field(parts[1]) {
                    return Ok((
                        reg,
                        hdr.to_string(),
                        None,
                        format!("Account.{}", parts[1]),
                        width,
                    ));
                }
                if let Some(sname) = opt_struct
                    && self.structs[sname].fields.contains_key(parts[1])
                {
                    return Err(format!(
                        "{at}: use `{base}.data.{}` to access struct field `{}` of account `{base}`",
                        parts[1], parts[1]
                    ));
                }
                Err(format!(
                    "{at}: unknown account field `{}` in `{expr}`",
                    parts[1]
                ))
            }
            RegType::Struct(sname) => {
                let sdef = &self.structs[sname];
                if parts.len() == 3 {
                    if parts[1] != "data" {
                        return Err(format!("{at}: invalid field access `{expr}`"));
                    }
                    let Some(f) = sdef.fields.get(parts[2]) else {
                        return Err(format!(
                            "{at}: struct `{sname}` has no field `{}` in `{expr}`",
                            parts[2]
                        ));
                    };
                    return Ok((
                        reg,
                        format!("ACCT_DATA + {}", f.sym),
                        None,
                        format!("{sname}.{}", parts[2]),
                        f.width,
                    ));
                }
                if let Some(f) = sdef.fields.get(parts[1]) {
                    return Ok((
                        reg,
                        f.sym.clone(),
                        None,
                        format!("{sname}.{}", parts[1]),
                        f.width,
                    ));
                }
                if let Some((hdr, width)) = account_header_field(parts[1]) {
                    return Ok((
                        reg,
                        hdr.to_string(),
                        None,
                        format!("Account.{}", parts[1]),
                        width,
                    ));
                }
                Err(format!(
                    "{at}: struct `{sname}` has no field `{}` in `{expr}`",
                    parts[1]
                ))
            }
            RegType::Raw => Err(format!(
                "{at}: register alias `{base}` (r{reg}) is untyped — cannot access `{expr}`"
            )),
        }
    }

    /// Outside brackets: if `op` is `<alias>.<field>` or `<alias>.data.<field>`,
    /// expand it into the `(reg, offset)` pair for `STD_MEMCPY32` / `STD_REQUIRE_MEM_EQ32`.
    fn try_lower_pair_operand(
        &self,
        op: &str,
        at: &str,
    ) -> Result<Option<(String, String)>, String> {
        if !op.contains('.')
            || op.contains(char::is_whitespace)
            || op.contains('+')
            || op.contains('-')
        {
            return Ok(None);
        }
        let first = op.split('.').next().unwrap_or("");
        if !is_ident(first) {
            return Ok(None);
        }
        if self.proc_state.live_by_name.contains_key(first)
            || self.proc_state.dead.contains_key(first)
        {
            let (reg, off_expr, _, _, _) = self.resolve_alias_field_access(op, at)?;
            return Ok(Some((format!("r{reg}"), off_expr)));
        }
        Ok(None)
    }

    fn lower_const_expr(&self, expr: &str, at: &str) -> Result<String, String> {
        self.lower_expr(expr, at, false)
    }

    /// Lower dotted constants, type constants (`Escrow.size`, `MakeAccts.len`),
    /// and short ASCII string immediates inside an expression.
    fn lower_expr(
        &self,
        expr: &str,
        at: &str,
        keep_string_literals: bool,
    ) -> Result<String, String> {
        let mut out = String::with_capacity(expr.len());
        let bytes = expr.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                let start = i;
                i += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    if escaped {
                        escaped = false;
                    } else if bytes[i] == b'\\' {
                        escaped = true;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let lit = &expr[start..i];
                if keep_string_literals {
                    out.push_str(lit);
                } else {
                    out.push_str(&decode_ascii_u64_lit(lit, at)?);
                }
                continue;
            }

            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                let tok = &expr[start..i];
                if tok.contains('.') {
                    let resolved = self.resolve_dotted_value(tok, at)?;
                    out.push_str(&resolved);
                } else {
                    out.push_str(tok);
                }
                continue;
            }

            let ch = expr[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }

        Ok(out)
    }

    /// Resolve a dotted value in expression position:
    /// 1. `Struct.size` / `Struct.field`
    /// 2. `Accounts.len` / `Accounts.acct`
    /// 3. Dotted namespace (`err.*`, `spl.*`, `cpi.*`, `acct.*`, `std.*`, ...)
    fn resolve_dotted_value(&self, tok: &str, at: &str) -> Result<String, String> {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() != 2 || parts.iter().any(|p| !is_ident(p)) {
            return Err(format!("{at}: unknown dotted symbol `{tok}`"));
        }
        let (head, member) = (parts[0], parts[1]);

        // 1. User or builtin struct constant (`Escrow.size`, `Token.size`, `Escrow.seed`)
        if let Some(sdef) = self.structs.get(head) {
            if member == "size" {
                return Ok(sdef.size_sym.clone());
            }
            if let Some(f) = sdef.fields.get(member) {
                return Ok(f.sym.clone());
            }
            return Err(format!("{at}: struct `{head}` has no field `{member}`"));
        }

        // 2. Accounts layout constant (`MakeAccts.len`, `MakeAccts.vault`)
        if let Some(adef) = self.accounts.get(head) {
            if member == "len" {
                return Ok(adef.len_sym.clone());
            }
            if let Some(&idx) = adef.by_name.get(member) {
                return Ok(adef.slots[idx].sym.clone());
            }
            return Err(format!(
                "{at}: accounts layout `{head}` has no account `{member}`"
            ));
        }

        // 3. Dotted std namespace
        self.resolve_dotted_symbol(tok, at)
    }

    /// Resolve a dotted std namespace name (`require.signer`, `err.invalid_argument`,
    /// `sys.transfer`, `spl.*`, `pda.*`, `sysvar.*`, `acct.*`, `cpi.*`, `std.*`, etc.)
    /// against `known_symbols`, reporting the original dotted name on error.
    fn resolve_dotted_symbol(&self, tok: &str, at: &str) -> Result<String, String> {
        let Some((ns, member)) = tok.split_once('.') else {
            return Err(format!("{at}: unknown symbol `{tok}`"));
        };
        if !is_ident(ns) || !is_ident(member) {
            return Err(format!("{at}: unknown symbol `{tok}`"));
        }
        let candidates = namespace_candidates(ns, member);
        if candidates.is_empty() {
            return Err(format!("{at}: unknown namespace `{ns}` in `{tok}`"));
        }
        for cand in &candidates {
            if self.is_known_symbol(cand) {
                return Ok(cand.clone());
            }
        }
        // Check if any candidate exists in builtin std modules that weren't `.use`d!
        for cand in &candidates {
            if let Some(module) = (self.std_hint)(cand) {
                return Err(format!(
                    "{at}: `{tok}` is not imported — add `.use {module}` (or `.use std.lib`)"
                ));
            }
        }
        Err(format!("{at}: unknown symbol `{tok}`"))
    }
}

/// Candidate `STD_*` / stdlib symbol names for a dotted namespace reference.
pub fn namespace_candidates(ns: &str, member: &str) -> Vec<String> {
    let up = member.to_ascii_uppercase();
    match ns {
        "require" => vec![format!("STD_REQUIRE_{up}")],
        "err" => vec![format!("STD_ERR_{up}")],
        "sys" => vec![format!("STD_SYS_{up}")],
        "spl" => {
            let mut v = vec![format!("STD_SPL_{up}"), format!("SPL_{up}")];
            if up.starts_with("ATA_") {
                v.push(format!("STD_{up}"));
            }
            v
        }
        "ata" => vec![format!("STD_ATA_{up}"), format!("ATA_{up}")],
        "pda" => vec![format!("STD_PDA_{up}")],
        "sysvar" => {
            let mut v = vec![format!("STD_SYSVAR_{up}")];
            if up.starts_with("RENT_") || up.starts_with("IX_SYSVAR_") {
                v.push(format!("STD_{up}"));
            }
            v.push(format!("CLOCK_{up}"));
            v.push(format!("RENT_{up}"));
            v.push(format!("EPOCH_{up}"));
            v
        }
        "acct" => vec![
            format!("STD_ACCT_{up}"),
            format!("STD_ACCTS_{up}"),
            format!("ACCT_{up}"),
        ],
        "cpi" => vec![format!("STD_CPI_{up}"), format!("CPI_{up}")],
        "std" => {
            let mut v = vec![format!("STD_{up}")];
            if matches!(
                up.as_str(),
                "DISPATCH" | "DISPATCH8_BEGIN" | "DISPATCH8_CASE" | "DISPATCH8_END" | "DEF_STR"
            ) {
                v.push(up);
            }
            v
        }
        "mem" => {
            let mut v = vec![format!("STD_MEM{up}")];
            if up.starts_with("MEM") || up == "IS_ZERO32" {
                v.push(format!("STD_{up}"));
            }
            v
        }
        "math" => {
            let mut v = vec![format!("STD_CHECKED_{up}")];
            if up.starts_with("CHECKED_")
                || up.starts_with("MUL_DIV")
                || up.starts_with("WIDENING_MUL")
                || matches!(up.as_str(), "MIN" | "MAX" | "CEIL_DIV")
            {
                v.push(format!("STD_{up}"));
            }
            v
        }
        "log" => vec![format!("STD_LOG_{up}")],
        "hash" => {
            if up.starts_with("SHA256")
                || up.starts_with("KECCAK256")
                || up.starts_with("BLAKE3")
                || up.starts_with("MERKLE_")
            {
                vec![format!("STD_{up}")]
            } else {
                // Keep a sentinel candidate so `hash.typo` reports "unknown symbol"
                // rather than "unknown namespace".
                vec![format!("STD_HASH_{up}")]
            }
        }
        "id" => vec![format!("ID_{up}")],
        _ => Vec::new(),
    }
}

fn account_header_field(field: &str) -> Option<(&'static str, FieldWidth)> {
    match field {
        "is_signer" => Some(("ACCT_IS_SIGNER", FieldWidth::Scalar(1))),
        "is_writable" => Some(("ACCT_IS_WRITABLE", FieldWidth::Scalar(1))),
        "is_executable" => Some(("ACCT_IS_EXECUTABLE", FieldWidth::Scalar(1))),
        "orig_data_len" => Some(("ACCT_ORIG_DATA_LEN", FieldWidth::Scalar(4))),
        "key" => Some(("ACCT_KEY", FieldWidth::Bytes(32))),
        "owner" => Some(("ACCT_OWNER", FieldWidth::Bytes(32))),
        "lamports" => Some(("ACCT_LAMPORTS", FieldWidth::Scalar(8))),
        "data_len" => Some(("ACCT_DATA_LEN", FieldWidth::Scalar(8))),
        "data" => Some(("ACCT_DATA", FieldWidth::Bytes(u64::MAX))),
        _ => None,
    }
}

fn builtin_structs() -> BTreeMap<String, StructDef> {
    let mut map = BTreeMap::new();
    let field_map = |entries: &[(&str, &str, FieldWidth)]| -> BTreeMap<String, StructField> {
        entries
            .iter()
            .map(|(k, v, w)| {
                (
                    (*k).to_string(),
                    StructField {
                        sym: (*v).to_string(),
                        width: *w,
                    },
                )
            })
            .collect()
    };

    // SPL Token Account (std.spl, 165 bytes)
    map.insert(
        "Token".to_string(),
        StructDef {
            size: 165,
            size_sym: "SPL_ACCT_SIZE".to_string(),
            fields: field_map(&[
                ("mint", "SPL_ACCT_MINT", FieldWidth::Bytes(32)),
                ("owner", "SPL_ACCT_OWNER", FieldWidth::Bytes(32)),
                ("amount", "SPL_ACCT_AMOUNT", FieldWidth::Scalar(8)),
                (
                    "delegate_opt",
                    "SPL_ACCT_DELEGATE_OPT",
                    FieldWidth::Scalar(4),
                ),
                ("delegate", "SPL_ACCT_DELEGATE", FieldWidth::Bytes(32)),
                ("state", "SPL_ACCT_STATE", FieldWidth::Scalar(1)),
                (
                    "is_native_opt",
                    "SPL_ACCT_IS_NATIVE_OPT",
                    FieldWidth::Scalar(4),
                ),
                ("is_native", "SPL_ACCT_IS_NATIVE", FieldWidth::Scalar(8)),
                (
                    "delegated_amount",
                    "SPL_ACCT_DELEGATED_AMOUNT",
                    FieldWidth::Scalar(8),
                ),
                (
                    "close_auth_opt",
                    "SPL_ACCT_CLOSE_AUTH_OPT",
                    FieldWidth::Scalar(4),
                ),
                ("close_auth", "SPL_ACCT_CLOSE_AUTH", FieldWidth::Bytes(32)),
            ]),
        },
    );

    // SPL Token Mint (std.spl, 82 bytes)
    map.insert(
        "Mint".to_string(),
        StructDef {
            size: 82,
            size_sym: "SPL_MINT_SIZE".to_string(),
            fields: field_map(&[
                ("auth_opt", "SPL_MINT_AUTH_OPT", FieldWidth::Scalar(4)),
                ("mint_auth_opt", "SPL_MINT_AUTH_OPT", FieldWidth::Scalar(4)),
                ("auth", "SPL_MINT_AUTH", FieldWidth::Bytes(32)),
                ("mint_auth", "SPL_MINT_AUTH", FieldWidth::Bytes(32)),
                ("supply", "SPL_MINT_SUPPLY", FieldWidth::Scalar(8)),
                ("decimals", "SPL_MINT_DECIMALS", FieldWidth::Scalar(1)),
                ("is_init", "SPL_MINT_IS_INIT", FieldWidth::Scalar(1)),
                ("is_initialized", "SPL_MINT_IS_INIT", FieldWidth::Scalar(1)),
                (
                    "freeze_auth_opt",
                    "SPL_MINT_FREEZE_AUTH_OPT",
                    FieldWidth::Scalar(4),
                ),
                ("freeze_auth", "SPL_MINT_FREEZE_AUTH", FieldWidth::Bytes(32)),
            ]),
        },
    );

    // Clock sysvar (std.sysvar, 40 bytes)
    map.insert(
        "Clock".to_string(),
        StructDef {
            size: 40,
            size_sym: "CLOCK_SIZE".to_string(),
            fields: field_map(&[
                ("slot", "CLOCK_SLOT", FieldWidth::Scalar(8)),
                (
                    "epoch_start_timestamp",
                    "CLOCK_EPOCH_START_TIMESTAMP",
                    FieldWidth::Scalar(8),
                ),
                ("epoch", "CLOCK_EPOCH", FieldWidth::Scalar(8)),
                (
                    "leader_schedule_epoch",
                    "CLOCK_LEADER_SCHEDULE_EPOCH",
                    FieldWidth::Scalar(8),
                ),
                (
                    "unix_timestamp",
                    "CLOCK_UNIX_TIMESTAMP",
                    FieldWidth::Scalar(8),
                ),
            ]),
        },
    );

    // Rent sysvar (std.sysvar, 24 bytes)
    map.insert(
        "Rent".to_string(),
        StructDef {
            size: 24,
            size_sym: "RENT_SIZE".to_string(),
            fields: field_map(&[
                (
                    "lamports_per_byte",
                    "RENT_LAMPORTS_PER_BYTE",
                    FieldWidth::Scalar(8),
                ),
                (
                    "exemption_threshold",
                    "RENT_EXEMPTION_THRESHOLD",
                    FieldWidth::Scalar(8),
                ),
                ("burn_percent", "RENT_BURN_PERCENT", FieldWidth::Scalar(1)),
            ]),
        },
    );

    // EpochSchedule sysvar (std.sysvar, 40 bytes)
    map.insert(
        "EpochSchedule".to_string(),
        StructDef {
            size: 40,
            size_sym: "EPOCH_SCHEDULE_SIZE".to_string(),
            fields: field_map(&[
                (
                    "slots_per_epoch",
                    "EPOCH_SLOTS_PER_EPOCH",
                    FieldWidth::Scalar(8),
                ),
                (
                    "leader_schedule_slot_offset",
                    "EPOCH_LEADER_SCHEDULE_SLOT_OFFSET",
                    FieldWidth::Scalar(8),
                ),
                ("warmup", "EPOCH_WARMUP", FieldWidth::Scalar(1)),
                (
                    "first_normal_epoch",
                    "EPOCH_FIRST_NORMAL_EPOCH",
                    FieldWidth::Scalar(8),
                ),
                (
                    "first_normal_slot",
                    "EPOCH_FIRST_NORMAL_SLOT",
                    FieldWidth::Scalar(8),
                ),
            ]),
        },
    );

    map
}

fn parse_type_width(t: &str, structs: &BTreeMap<String, StructDef>) -> Option<FieldWidth> {
    let t = t.trim();
    match t {
        "u8" | "i8" | "bool" => Some(FieldWidth::Scalar(1)),
        "u16" | "i16" => Some(FieldWidth::Scalar(2)),
        "u32" | "i32" => Some(FieldWidth::Scalar(4)),
        "u64" | "i64" => Some(FieldWidth::Scalar(8)),
        "pubkey" | "Pubkey" => Some(FieldWidth::Bytes(32)),
        _ => {
            if let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let (elem, len_str) = inner.split_once(';')?;
                if elem.trim() != "u8" {
                    return None;
                }
                let n = parse_u64_lit(len_str.trim()).ok()?;
                return (n > 0).then_some(FieldWidth::Bytes(n));
            }
            structs.get(t).map(|s| FieldWidth::Bytes(s.size))
        }
    }
}

fn parse_u64_lit(s: &str) -> Result<u64, ()> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| ())
    } else {
        s.parse::<u64>().map_err(|_| ())
    }
}

fn parse_name_and_type(line: &str) -> Option<(&str, &str)> {
    if let Some((lhs, rhs)) = line.split_once(':') {
        let name = lhs.trim();
        let ty = rhs.trim();
        if is_ident(name) && !ty.is_empty() {
            return Some((name, ty));
        }
        return None;
    }
    let (name, ty) = split_mnemonic(line);
    if is_ident(name) && !ty.is_empty() {
        Some((name, ty.trim()))
    } else {
        None
    }
}

fn parse_account_entry(line: &str) -> Option<(&str, Option<&str>)> {
    if let Some((lhs, rhs)) = line.split_once(':') {
        let name = lhs.trim();
        let ty = rhs.trim();
        if is_ident(name) && is_ident(ty) {
            return Some((name, Some(ty)));
        }
        return None;
    }
    let (name, rest) = split_mnemonic(line);
    if !is_ident(name) {
        return None;
    }
    let rest = rest.trim();
    if rest.is_empty() {
        Some((name, None))
    } else if is_ident(rest) {
        Some((name, Some(rest)))
    } else {
        None
    }
}

/// Decode a short ASCII string immediate `"escrow"` -> `"0x776f72637365"`.
/// Compile error if non-ASCII or > 8 bytes.
fn decode_ascii_u64_lit(lit: &str, at: &str) -> Result<String, String> {
    let bytes = decode_string_bytes(lit, at, true)?;
    if bytes.len() > 8 {
        return Err(format!(
            "{at}: string immediate {lit} is {} bytes (maximum 8 bytes for u64 immediate)",
            bytes.len()
        ));
    }
    let mut val: u64 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        val |= (b as u64) << (i * 8);
    }
    Ok(format!("0x{val:x}"))
}

fn split_mem_head(inner: &str) -> (&str, &str) {
    for (i, c) in inner.char_indices() {
        if c == '+' || c == '-' || c.is_whitespace() {
            return (&inner[..i], &inner[i..]);
        }
    }
    (inner, "")
}

fn split_inline_label(trimmed: &str) -> (Option<&str>, &str) {
    if let Some((lhs, rhs)) = trimmed.split_once(':') {
        let lbl = lhs.trim();
        let rest = rhs.trim_start();
        if is_ident(lbl) && !rest.is_empty() && !lhs.contains(char::is_whitespace) {
            return (Some(lbl), rest);
        }
    }
    (None, trimmed)
}

fn validate_alias_name(name: &str, at: &str) -> Result<(), String> {
    if !is_ident(name) {
        return Err(format!("{at}: invalid register alias name `{name}`"));
    }
    if name == "sp" || parse_reg(name).is_some() {
        return Err(format!(
            "{at}: `{name}` is reserved and cannot be used as a register alias"
        ));
    }
    Ok(())
}

fn parse_bindable_reg(reg_str: &str, at: &str) -> Result<u8, String> {
    match parse_reg(reg_str) {
        Some(r) if r < 10 => Ok(r),
        Some(10) => Err(format!(
            "{at}: frame pointer `r10` cannot be bound as a register alias"
        )),
        _ => Err(format!(
            "{at}: invalid register `{reg_str}` (expected r0..r9)"
        )),
    }
}

fn is_use_line(trimmed: &str) -> bool {
    trimmed
        .strip_prefix(".use")
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

fn strip_keyword<'a>(code: &'a str, kw: &str) -> Option<&'a str> {
    let rest = code.strip_prefix(kw)?;
    rest.starts_with(char::is_whitespace)
        .then(|| rest.trim_start())
}

/// Match a directive keyword whether followed by whitespace+args or standing bare.
fn match_directive<'a>(code: &'a str, kw: &str) -> Option<&'a str> {
    let rest = code.strip_prefix(kw)?;
    if rest.is_empty() {
        Some("")
    } else if rest.starts_with(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
        } else if c == '#' {
            return &line[..i];
        }
    }
    line
}

struct LoweredMem {
    text: String,
    inferred_ty: Option<RegType>,
    frame_slot: Option<String>,
    field_info: Option<(String, FieldWidth)>,
}

impl<'a> Lowerer<'a> {
    fn reorder_named_macro_args(
        &self,
        lowered_mnemonic: &str,
        display_mnemonic: &str,
        is_macro: bool,
        raw_ops: Vec<String>,
        at: &str,
    ) -> Result<(Vec<String>, BTreeSet<usize>), String> {
        let mut has_named = false;
        for op in &raw_ops {
            if try_split_named_arg(op.trim()).is_some() {
                has_named = true;
                break;
            }
        }
        if !has_named {
            return Ok((raw_ops, BTreeSet::new()));
        }
        if !is_macro {
            let (param, _) = raw_ops
                .iter()
                .find_map(|op| try_split_named_arg(op.trim()))
                .unwrap();
            return Err(format!(
                "{at}: named argument `{param}: ...` is only supported on macro calls, not `{display_mnemonic}`"
            ));
        }

        let mdef = &self.macros.macros[lowered_mnemonic];
        if mdef.params.iter().any(|p| p.is_vararg) {
            return Err(format!(
                "{at}: named arguments are not supported on variadic macro `{display_mnemonic}`"
            ));
        }

        let mut slots: Vec<Option<String>> = vec![None; mdef.params.len()];
        let mut named_positions = BTreeSet::new();
        let mut seen_named = false;
        let mut pos_idx = 0usize;

        for raw_op in &raw_ops {
            let op = raw_op.trim();
            if op.is_empty() {
                continue;
            }
            if let Some((pname, pval)) = try_split_named_arg(op) {
                seen_named = true;
                if pval.is_empty() {
                    return Err(format!(
                        "{at}: missing value for named argument `{pname}:` in `{display_mnemonic}`"
                    ));
                }
                let Some(idx) = mdef.params.iter().position(|p| p.name == pname) else {
                    let valid: Vec<&str> = mdef.params.iter().map(|p| p.name.as_str()).collect();
                    return Err(format!(
                        "{at}: `{display_mnemonic}` has no parameter `{pname}` (expected one of: {})",
                        valid.join(", ")
                    ));
                };
                if slots[idx].is_some() {
                    return Err(format!(
                        "{at}: duplicate argument for parameter `{pname}` in `{display_mnemonic}`"
                    ));
                }
                slots[idx] = Some(pval.to_string());
                named_positions.insert(idx);
            } else {
                if seen_named {
                    return Err(format!(
                        "{at}: positional argument `{op}` cannot follow named arguments in `{display_mnemonic}`"
                    ));
                }
                let pair = self.try_lower_pair_operand(op, at)?;
                let needed_slots = if pair.is_some() { 2 } else { 1 };
                if pos_idx + needed_slots > mdef.params.len() {
                    return Err(format!(
                        "{at}: too many arguments for `{display_mnemonic}` (takes {})",
                        mdef.params.len()
                    ));
                }
                if let Some((reg_str, off_str)) = pair {
                    slots[pos_idx] = Some(reg_str);
                    slots[pos_idx + 1] = Some(off_str);
                    pos_idx += 2;
                } else {
                    slots[pos_idx] = Some(op.to_string());
                    pos_idx += 1;
                }
            }
        }

        let missing: Vec<&str> = mdef
            .params
            .iter()
            .enumerate()
            .filter(|(i, _)| slots[*i].is_none())
            .map(|(_, p)| p.name.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "{at}: missing required parameter(s) for `{display_mnemonic}`: {}",
                missing.join(", ")
            ));
        }

        let ordered = slots.into_iter().map(Option::unwrap).collect();
        Ok((ordered, named_positions))
    }

    /// Lower `pda.seeds <seeds_reg>, <stage_reg>, <tmp_reg>, <seed0>, ...`
    /// into a single 1-to-1 invocation of a synthesized helper macro in
    /// `generated_prelude`.
    fn lower_pda_seeds(&mut self, rest: &str, at: &str, line_no: usize) -> Result<String, String> {
        if !self.is_known_symbol("STD_PDA_SEEDS") {
            return Err(format!(
                "{at}: `pda.seeds` requires `std.pda` (add `.use std.pda` or `.use std.lib`)"
            ));
        }

        let raw_ops = split_operands(rest);
        if raw_ops.len() < 4 {
            return Err(format!(
                "{at}: `pda.seeds` expects `<seeds_reg>, <stage_reg>, <tmp_reg>, <seed0> [, ...]`"
            ));
        }
        let seed_ops = &raw_ops[3..];
        if seed_ops.len() > 16 {
            return Err(format!(
                "{at}: `pda.seeds` accepts at most 16 seeds (got {})",
                seed_ops.len()
            ));
        }

        let (seeds_reg, seeds_rebind) = self.parse_pda_out_reg(raw_ops[0].trim(), "seeds", at)?;
        let (stage_reg, stage_rebind) = self.parse_pda_out_reg(raw_ops[1].trim(), "stage", at)?;
        let tmp_reg = self.parse_pda_tmp_reg(raw_ops[2].trim(), at)?;

        if seeds_reg == stage_reg || seeds_reg == tmp_reg || stage_reg == tmp_reg {
            return Err(format!(
                "{at}: `pda.seeds` requires distinct seeds (r{seeds_reg}), stage (r{stage_reg}), and tmp (r{tmp_reg}) registers"
            ));
        }

        let reserved = [seeds_reg, stage_reg, tmp_reg];
        let mut macro_body = String::new();
        macro_body.push_str("  STD_PDA_BEGIN \\_seeds, \\_stage\n");

        let mut stage_off: u64 = 0;
        for (idx, raw_seed) in seed_ops.iter().enumerate() {
            let seed = raw_seed.trim();
            let seed_off = (idx as u64) * 16;
            if seed.is_empty() {
                return Err(format!("{at}: empty seed #{idx} in `pda.seeds`"));
            }

            // 1. String literal `"..."` (1..=32 bytes, auto-chunked into 8-byte staging writes)
            if seed.starts_with('"') && seed.ends_with('"') && seed.len() >= 2 {
                let bytes = decode_string_bytes(seed, at, false)?;
                if bytes.is_empty() || bytes.len() > 32 {
                    return Err(format!(
                        "{at}: PDA seed string {seed} must be 1..=32 bytes (got {})",
                        bytes.len()
                    ));
                }
                let staged_len = bytes.len() as u64;
                let padded = staged_len.div_ceil(8) * 8;
                if stage_off + padded > 512 {
                    return Err(format!(
                        "{at}: `pda.seeds` staged bytes exceed 512-byte staging buffer"
                    ));
                }
                emit_staged_bytes(&mut macro_body, stage_off, &bytes);
                emit_seed_ptr_from_stage(&mut macro_body, seed_off, stage_off, staged_len);
                stage_off += padded;
                continue;
            }

            // 2. Explicit-length memory slice `[mem]:len`
            if seed.starts_with('[')
                && let Some((mem_part, len_part)) = split_mem_and_len(seed)
            {
                let len = parse_u64_lit(len_part).map_err(|_| {
                    format!("{at}: invalid seed length `{len_part}` in `pda.seeds`")
                })?;
                if len == 0 || len > 32 {
                    return Err(format!(
                        "{at}: PDA seed `{seed}` length must be 1..=32 bytes (got {len})"
                    ));
                }
                let mem = self.lower_mem_operand(mem_part, at)?;
                emit_seed_from_mem(
                    &mut macro_body,
                    &mem.text,
                    seed_off,
                    len,
                    &reserved,
                    seed,
                    at,
                )?;
                continue;
            }

            // 3. Typed memory operand `[sp.slot]`, `[acct.data.field]`, `[struct.field]`
            if seed.starts_with('[') && seed.ends_with(']') {
                let mem = self.lower_mem_operand(seed, at)?;
                let Some((_, width)) = mem.field_info else {
                    return Err(format!(
                        "{at}: untyped memory seed `{seed}` in `pda.seeds` needs an explicit byte length (e.g. `{seed}:8`)"
                    ));
                };
                let len = width.byte_len();
                if len == 0 || len > 32 {
                    return Err(format!(
                        "{at}: PDA seed `{seed}` has size {len} bytes (must be 1..=32)"
                    ));
                }
                emit_seed_from_mem(
                    &mut macro_body,
                    &mem.text,
                    seed_off,
                    len,
                    &reserved,
                    seed,
                    at,
                )?;
                continue;
            }

            // 4. Scalar register seed `<reg_or_alias>:<type>` (u8/u16/u32/u64)
            if let Some((lhs, ty_str)) = seed.split_once(':') {
                let lhs = lhs.trim();
                let ty_str = ty_str.trim();
                let reg = self.resolve_live_reg_or_raw(lhs, at)?;
                check_seed_reg_not_reserved(reg, &reserved, seed, at)?;
                let (store_op, sz) = match ty_str {
                    "u8" | "i8" | "bool" | "1" => ("stxb", 1u64),
                    "u16" | "i16" | "2" => ("stxh", 2u64),
                    "u32" | "i32" | "4" => ("stxw", 4u64),
                    "u64" | "i64" | "8" => ("stxdw", 8u64),
                    _ => {
                        return Err(format!(
                            "{at}: unsupported register seed width `{ty_str}` in `{seed}` (use u8, u16, u32, or u64)"
                        ));
                    }
                };
                if stage_off + 8 > 512 {
                    return Err(format!(
                        "{at}: `pda.seeds` staged bytes exceed 512-byte staging buffer"
                    ));
                }
                macro_body.push_str(&format!("  {store_op} [\\_stage + {stage_off}], r{reg}\n"));
                emit_seed_ptr_from_stage(&mut macro_body, seed_off, stage_off, sz);
                stage_off += 8;
                continue;
            }

            // 5. Account key / typed field address `<alias>.key` or `<alias>.data.<field>`
            if seed.contains('.') {
                let (reg, off_expr, _, _, width) = self.resolve_alias_field_access(seed, at)?;
                check_seed_reg_not_reserved(reg, &reserved, seed, at)?;
                let len = width.byte_len();
                if len == 0 || len > 32 {
                    return Err(format!(
                        "{at}: PDA seed `{seed}` has size {len} bytes (must be 1..=32)"
                    ));
                }
                macro_body.push_str(&format!(
                    "  mov64 \\_tmp, r{reg}\n  add64 \\_tmp, {off_expr}\n  stxdw [\\_seeds + {seed_off}], \\_tmp\n  stdw [\\_seeds + {}], {len}\n",
                    seed_off + 8
                ));
                continue;
            }

            return Err(format!(
                "{at}: unsupported seed `{seed}` in `pda.seeds` (expected \"string\", `<acct>.key`, `[sp.slot]`, `[acct.data.field]`, `[mem]:len`, or `<reg>:u8|u16|u32|u64`)"
            ));
        }

        let macro_name = format!("__charybdis_pda_seeds_{}", self.pda_seeds_counter);
        self.pda_seeds_counter += 1;
        self.generated_prelude.push_str(&format!(
            ".macro {macro_name} _seeds, _stage, _tmp\n{macro_body}.endm\n"
        ));

        let reason = "clobbered by `pda.seeds`";
        self.proc_state.kill_reg(seeds_reg, line_no, reason);
        self.proc_state.kill_reg(stage_reg, line_no, reason);
        self.proc_state.kill_reg(tmp_reg, line_no, reason);
        if let Some((name, ty)) = seeds_rebind {
            self.proc_state
                .bind(name, seeds_reg, ty, line_no, "rebound by `pda.seeds`");
        }
        if let Some((name, ty)) = stage_rebind {
            self.proc_state
                .bind(name, stage_reg, ty, line_no, "rebound by `pda.seeds`");
        }

        Ok(format!(
            "{macro_name} r{seeds_reg}, r{stage_reg}, r{tmp_reg}"
        ))
    }

    fn parse_pda_out_reg(
        &self,
        op: &str,
        role: &str,
        at: &str,
    ) -> Result<(u8, Option<(String, RegType)>), String> {
        if let Some((name, reg, explicit_ty)) = self.try_parse_inline_rebind(op, at)? {
            return Ok((reg, Some((name, explicit_ty.unwrap_or(RegType::Raw)))));
        }
        if let Some(r) = parse_reg(op) {
            if r >= 10 {
                return Err(format!("{at}: `pda.seeds` {role} register cannot be r{r}"));
            }
            return Ok((r, None));
        }
        if let Some(binding) = self.proc_state.live_by_name.get(op) {
            return Ok((binding.reg, None));
        }
        if self.proc_state.dead.contains_key(op) {
            return Err(self.proc_state.dead_error(op, at));
        }
        Err(format!(
            "{at}: `pda.seeds` {role} operand `{op}` must be a register (e.g. `r1` or `{role}=r1`)"
        ))
    }

    fn parse_pda_tmp_reg(&self, op: &str, at: &str) -> Result<u8, String> {
        if let Some(r) = parse_reg(op) {
            if r >= 10 {
                return Err(format!("{at}: `pda.seeds` tmp register cannot be r{r}"));
            }
            return Ok(r);
        }
        if let Some(binding) = self.proc_state.live_by_name.get(op) {
            return Ok(binding.reg);
        }
        if self.proc_state.dead.contains_key(op) {
            return Err(self.proc_state.dead_error(op, at));
        }
        Err(format!(
            "{at}: `pda.seeds` tmp operand `{op}` must be a register (e.g. `r0`)"
        ))
    }

    fn resolve_live_reg_or_raw(&self, tok: &str, at: &str) -> Result<u8, String> {
        if let Some(r) = parse_reg(tok) {
            if r >= 10 {
                return Err(format!("{at}: cannot use r{r} as a register seed"));
            }
            return Ok(r);
        }
        if let Some(binding) = self.proc_state.live_by_name.get(tok) {
            return Ok(binding.reg);
        }
        if self.proc_state.dead.contains_key(tok) {
            return Err(self.proc_state.dead_error(tok, at));
        }
        Err(format!(
            "{at}: unknown register or alias `{tok}` in `pda.seeds`"
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemAccessKind {
    Load,
    StoreReg,
    StoreImm,
}

fn mem_insn_width(mnemonic: &str) -> Option<(usize, u64, MemAccessKind)> {
    match mnemonic.to_ascii_lowercase().as_str() {
        "ldxb" => Some((1, 1, MemAccessKind::Load)),
        "ldxh" => Some((1, 2, MemAccessKind::Load)),
        "ldxw" => Some((1, 4, MemAccessKind::Load)),
        "ldxdw" => Some((1, 8, MemAccessKind::Load)),
        "stxb" => Some((0, 1, MemAccessKind::StoreReg)),
        "stxh" => Some((0, 2, MemAccessKind::StoreReg)),
        "stxw" => Some((0, 4, MemAccessKind::StoreReg)),
        "stxdw" => Some((0, 8, MemAccessKind::StoreReg)),
        "stb" => Some((0, 1, MemAccessKind::StoreImm)),
        "sth" => Some((0, 2, MemAccessKind::StoreImm)),
        "stw" => Some((0, 4, MemAccessKind::StoreImm)),
        "stdw" => Some((0, 8, MemAccessKind::StoreImm)),
        _ => None,
    }
}

fn suggest_mem_insn(kind: MemAccessKind, width: u64) -> &'static str {
    match (kind, width) {
        (MemAccessKind::Load, 1) => "ldxb",
        (MemAccessKind::Load, 2) => "ldxh",
        (MemAccessKind::Load, 4) => "ldxw",
        (MemAccessKind::Load, 8) => "ldxdw",
        (MemAccessKind::StoreReg, 1) => "stxb",
        (MemAccessKind::StoreReg, 2) => "stxh",
        (MemAccessKind::StoreReg, 4) => "stxw",
        (MemAccessKind::StoreReg, 8) => "stxdw",
        (MemAccessKind::StoreImm, 1) => "stb",
        (MemAccessKind::StoreImm, 2) => "sth",
        (MemAccessKind::StoreImm, 4) => "stw",
        (MemAccessKind::StoreImm, 8) => "stdw",
        _ => "ldxdw/stxdw",
    }
}

fn check_mem_width(
    display_mnemonic: &str,
    insn_w: u64,
    kind: MemAccessKind,
    field_label: &str,
    fwidth: FieldWidth,
    at: &str,
) -> Result<(), String> {
    let unit = |n| if n == 1 { "byte" } else { "bytes" };
    match fwidth {
        FieldWidth::Scalar(w) if insn_w != w => {
            let suggestion = suggest_mem_insn(kind, w);
            Err(format!(
                "{at}: `{display_mnemonic}` ({insn_w} {}) does not match field `{field_label}` ({w} {}); use `{suggestion}`",
                unit(insn_w),
                unit(w),
            ))
        }
        FieldWidth::Bytes(n) if insn_w > n => Err(format!(
            "{at}: `{display_mnemonic}` ({insn_w} {}) exceeds field `{field_label}` ({n} {})",
            unit(insn_w),
            unit(n),
        )),
        _ => Ok(()),
    }
}

/// Split a named macro argument `param: value` outside quotes/brackets.
/// Does NOT match inline register rebinds like `alias=rN:Type` (which contain
/// `=` before `:`).
fn try_split_named_arg(op: &str) -> Option<(&str, &str)> {
    let bytes = op.as_bytes();
    let mut bracket_depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if bracket_depth == 0 => {
                let before = op[..i].trim();
                let after = op[i + 1..].trim();
                if is_ident(before) {
                    return Some((before, after));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

fn split_mem_and_len(seed: &str) -> Option<(&str, &str)> {
    let close = seed.rfind(']')?;
    let rest = seed[close + 1..].trim();
    let len_part = rest.strip_prefix(':')?.trim();
    if len_part.is_empty() {
        return None;
    }
    Some((&seed[..=close], len_part))
}

fn check_seed_reg_not_reserved(
    reg: u8,
    reserved: &[u8; 3],
    seed: &str,
    at: &str,
) -> Result<(), String> {
    if reg == reserved[0] || reg == reserved[1] || reg == reserved[2] {
        return Err(format!(
            "{at}: PDA seed `{seed}` reads r{reg}, which is overwritten by `pda.seeds` (seeds=r{}, stage=r{}, tmp=r{})",
            reserved[0], reserved[1], reserved[2]
        ));
    }
    Ok(())
}

fn emit_staged_bytes(out: &mut String, base_off: u64, bytes: &[u8]) {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let rem = bytes.len() - pos;
        let off = base_off + (pos as u64);
        if rem >= 8 {
            let mut val: u64 = 0;
            for i in 0..8 {
                val |= (bytes[pos + i] as u64) << (i * 8);
            }
            out.push_str(&format!(
                "  lddw \\_tmp, 0x{val:x}\n  stxdw [\\_stage + {off}], \\_tmp\n"
            ));
            pos += 8;
        } else if rem >= 4 {
            let mut val: u32 = 0;
            for i in 0..4 {
                val |= (bytes[pos + i] as u32) << (i * 8);
            }
            if val <= 0x7fff_ffff {
                out.push_str(&format!("  stw [\\_stage + {off}], 0x{val:x}\n"));
            } else {
                out.push_str(&format!(
                    "  lddw \\_tmp, 0x{val:x}\n  stxw [\\_stage + {off}], \\_tmp\n"
                ));
            }
            pos += 4;
        } else if rem >= 2 {
            let val: u16 = (bytes[pos] as u16) | ((bytes[pos + 1] as u16) << 8);
            if val <= 0x7fff {
                out.push_str(&format!("  sth [\\_stage + {off}], 0x{val:x}\n"));
            } else {
                out.push_str(&format!(
                    "  mov64 \\_tmp, 0x{val:x}\n  stxh [\\_stage + {off}], \\_tmp\n"
                ));
            }
            pos += 2;
        } else {
            let val = bytes[pos];
            if val <= 0x7f {
                out.push_str(&format!("  stb [\\_stage + {off}], 0x{val:x}\n"));
            } else {
                out.push_str(&format!(
                    "  mov64 \\_tmp, 0x{val:x}\n  stxb [\\_stage + {off}], \\_tmp\n"
                ));
            }
            pos += 1;
        }
    }
}

fn emit_seed_ptr_from_stage(out: &mut String, seed_off: u64, stage_off: u64, len: u64) {
    if stage_off == 0 {
        out.push_str(&format!(
            "  stxdw [\\_seeds + {seed_off}], \\_stage\n  stdw [\\_seeds + {}], {len}\n",
            seed_off + 8
        ));
    } else {
        out.push_str(&format!(
            "  mov64 \\_tmp, \\_stage\n  add64 \\_tmp, {stage_off}\n  stxdw [\\_seeds + {seed_off}], \\_tmp\n  stdw [\\_seeds + {}], {len}\n",
            seed_off + 8
        ));
    }
}

fn emit_seed_from_mem(
    out: &mut String,
    mem_text: &str,
    seed_off: u64,
    len: u64,
    reserved: &[u8; 3],
    orig_seed: &str,
    at: &str,
) -> Result<(), String> {
    let inner = mem_text
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("{at}: invalid memory seed `{orig_seed}`"))?
        .trim();
    let (base_tok, tail) = split_mem_head(inner);
    let Some(base_reg) = parse_reg(base_tok) else {
        return Err(format!(
            "{at}: memory seed `{orig_seed}` must have a register base"
        ));
    };
    if base_reg < 10 {
        check_seed_reg_not_reserved(base_reg, reserved, orig_seed, at)?;
    }

    let tail = tail.trim();
    if tail.is_empty() {
        out.push_str(&format!(
            "  stxdw [\\_seeds + {seed_off}], r{base_reg}\n  stdw [\\_seeds + {}], {len}\n",
            seed_off + 8
        ));
        return Ok(());
    }

    out.push_str(&format!("  mov64 \\_tmp, r{base_reg}\n"));
    let mut rest = tail;
    while !rest.is_empty() {
        let (sign, after_sign) = if let Some(r) = rest.strip_prefix('+') {
            ('+', r.trim_start())
        } else if let Some(r) = rest.strip_prefix('-') {
            ('-', r.trim_start())
        } else {
            return Err(format!(
                "{at}: unsupported memory offset `{tail}` in PDA seed `{orig_seed}`"
            ));
        };
        let next_op = after_sign.find(['+', '-']).unwrap_or(after_sign.len());
        let term = after_sign[..next_op].trim();
        if !term.is_empty() && term != "0" {
            let op = if sign == '+' { "add64" } else { "sub64" };
            out.push_str(&format!("  {op} \\_tmp, {term}\n"));
        }
        rest = after_sign[next_op..].trim_start();
    }
    out.push_str(&format!(
        "  stxdw [\\_seeds + {seed_off}], \\_tmp\n  stdw [\\_seeds + {}], {len}\n",
        seed_off + 8
    ));
    Ok(())
}

fn decode_string_bytes(lit: &str, at: &str, ascii_only: bool) -> Result<Vec<u8>, String> {
    let inner = lit
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| format!("{at}: unterminated string literal `{lit}`"))?;

    let mut bytes = Vec::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => bytes.push(b'\\'),
                Some('"') => bytes.push(b'"'),
                Some('n') => bytes.push(b'\n'),
                Some('r') => bytes.push(b'\r'),
                Some('t') => bytes.push(b'\t'),
                Some('0') => bytes.push(0),
                Some('x') => {
                    let h1 = chars.next().ok_or_else(|| {
                        format!("{at}: incomplete hex escape in string literal {lit}")
                    })?;
                    let h2 = chars.next().ok_or_else(|| {
                        format!("{at}: incomplete hex escape in string literal {lit}")
                    })?;
                    let hex = format!("{h1}{h2}");
                    let val = u8::from_str_radix(&hex, 16).map_err(|_| {
                        format!("{at}: invalid hex escape `\\x{hex}` in string literal {lit}")
                    })?;
                    if ascii_only && val > 0x7f {
                        return Err(format!(
                            "{at}: string immediate {lit} must contain only ASCII bytes"
                        ));
                    }
                    bytes.push(val);
                }
                Some(other) => {
                    return Err(format!(
                        "{at}: unsupported escape `\\{other}` in string literal {lit}"
                    ));
                }
                None => {
                    return Err(format!("{at}: trailing backslash in string literal {lit}"));
                }
            }
        } else if !ascii_only || c.is_ascii() {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        } else {
            return Err(format!("{at}: string immediate {lit} must be ASCII"));
        }
    }
    Ok(bytes)
}
