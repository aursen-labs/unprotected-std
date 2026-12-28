//! Derived clobber analysis and macro-argument aliasing / scratch-register lint.
//!
//! Instead of maintaining error-prone `@clobbers` comments, this module parses
//! the actual `.macro ... .endm` bodies from expanded modules and user source,
//! expands each macro invocation with operand provenance, and runs a small CFG
//! abstract interpretation to:
//! 1. Derive the exact set of registers clobbered on fall-through paths
//!    (ignoring fail-only `exit` paths like `STD_FAIL`).
//! 2. Catch macro-argument aliasing and scratch-register hazards statically
//!    (e.g. passing `r0` as `\tmp` to `STD_REQUIRE_MEM_EQ32`, overlapping
//!    scratch/base registers, or passing a caller-saved register clobbered
//!    before it is read), while allowing known-safe cases such as
//!    `STD_CHECKED_MUL r6, r6, err, r1`.

use {
    crate::strip_comment,
    std::collections::{BTreeMap, BTreeSet, VecDeque},
};

/// Parsed `.macro` definition.
#[derive(Debug, Clone)]
pub struct MacroDef {
    pub name: String,
    pub params: Vec<MacroParam>,
    pub body: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MacroParam {
    pub name: String,
    pub is_vararg: bool,
}

/// Collection of all macros and known symbols available in the compilation unit.
#[derive(Debug, Default, Clone)]
pub struct MacroTable {
    pub macros: BTreeMap<String, MacroDef>,
    /// All defined symbol names (top-level `.macro`, `.equ`, labels, and
    /// in-macro `.equ` / `STD_STACK_ALLOC` names like `STD_CPI_SIG_N`).
    pub symbols: BTreeSet<String>,
    /// Known compile-time integer constants (from config `defines` and
    /// top-level `.equ` literals) for evaluating `.if` inside macros.
    pub defines: BTreeMap<String, i64>,
    /// `.equ` symbols defined more than once or under a top-level `.if`:
    /// `defines` holds only their last value, not the one live at a given line.
    pub ambiguous: BTreeSet<String>,
}

impl MacroTable {
    /// An empty table that knows the config `defines`.
    pub fn with_defines(defines: &BTreeMap<String, i64>) -> Self {
        Self {
            symbols: defines.keys().cloned().collect(),
            defines: defines.clone(),
            ..Self::default()
        }
    }

    /// Parse macro definitions and symbol names from an assembly source string.
    pub fn ingest(&mut self, src: &str) {
        let mut cur: Option<MacroDef> = None;
        let mut if_depth = 0usize;
        for line in src.lines() {
            let code = strip_comment(line).trim();
            if code.is_empty() {
                continue;
            }
            if cur.is_none() {
                if strip_keyword(code, ".if").is_some() {
                    if_depth += 1;
                } else if code == ".endif" {
                    if_depth = if_depth.saturating_sub(1);
                }
            }
            if let Some(m) = cur.as_mut() {
                if code == ".endm" {
                    let finished = cur.take().unwrap();
                    self.symbols.insert(finished.name.clone());
                    self.macros.insert(finished.name.clone(), finished);
                    continue;
                }
                // Record in-macro `.equ NAME, ...` and `STD_STACK_ALLOC NAME, ...`
                // so constants like `STD_CPI_SIG_N` and `STD_CPI_DATA` are known.
                // Any symbol assigned inside a macro may change at call time, so
                // mark it ambiguous for static `STD_FAIL` narrowing.
                if let Some(rest) =
                    strip_keyword(code, ".equ").or_else(|| strip_keyword(code, "STD_STACK_ALLOC"))
                {
                    let sym = rest.split(',').next().unwrap_or("").trim();
                    if is_plain_ident(sym) {
                        self.symbols.insert(sym.to_string());
                        self.ambiguous.insert(sym.to_string());
                    }
                }
                m.body.push(line.to_string());
                continue;
            }

            if let Some(rest) = strip_keyword(code, ".macro") {
                if let Some(def) = parse_macro_header(rest) {
                    self.symbols.insert(def.name.clone());
                    cur = Some(def);
                }
            } else if let Some(rest) = strip_keyword(code, ".equ") {
                if let Some((sym_raw, val_raw)) = rest.split_once(',') {
                    let sym = sym_raw.trim();
                    if is_plain_ident(sym) {
                        if if_depth > 0 || !self.symbols.insert(sym.to_string()) {
                            self.ambiguous.insert(sym.to_string());
                        }
                        if let Some(v) = eval_const_i64(val_raw.trim(), &self.defines) {
                            self.defines.insert(sym.to_string(), v);
                        }
                    }
                } else {
                    let sym = rest.trim();
                    if is_plain_ident(sym) {
                        self.symbols.insert(sym.to_string());
                    }
                }
            } else if let Some(label) = code.strip_suffix(':') {
                let label = label.trim();
                if is_plain_ident(label) {
                    self.symbols.insert(label.to_string());
                }
            }
        }
        if let Some(finished) = cur {
            self.symbols.insert(finished.name.clone());
            self.macros.insert(finished.name.clone(), finished);
        }
    }
}

/// Result of analyzing one macro invocation.
#[derive(Debug, Clone, Default)]
pub struct MacroCallEffect {
    /// Physical registers `r0..r9` (bit `1 << r`) clobbered on any reachable
    /// fall-through path (excluding registers whose final owner on all
    /// fall-through paths is a non-scratch output parameter).
    pub clobbered_mask: u16,
    /// Non-scratch parameter indices written on a reachable fall-through path
    /// (along with their physical register, if they are registers).
    pub written_output_params: BTreeMap<usize, u8>,
    /// Scratch parameter indices written on a reachable fall-through path
    /// (along with their physical register).
    pub written_scratch_params: BTreeMap<usize, u8>,
}

/// Analyze a macro invocation for aliasing/scratch hazards and derive its
/// fall-through clobber mask.
pub fn analyze_macro_call(
    table: &MacroTable,
    macro_name: &str,
    args: &[String],
    at: &str,
    display_name: &str,
) -> Result<MacroCallEffect, String> {
    let Some(def) = table.macros.get(macro_name) else {
        return Ok(MacroCallEffect::default());
    };

    // Expand macro body into flat template instructions with root provenance.
    let mut seq = Vec::new();
    let mut counter = 0usize;
    expand_macro_body(
        table,
        def,
        &build_root_bindings(def, args),
        &mut seq,
        &mut counter,
        0,
    );

    let mut labels: BTreeMap<String, usize> = BTreeMap::new();
    let mut insns: Vec<ExpandedInsn> = Vec::new();
    for item in seq {
        match item {
            SeqItem::Label(lbl) => {
                labels.insert(lbl, insns.len());
            }
            SeqItem::Insn(insn) => {
                insns.push(insn);
            }
        }
    }

    let n = insns.len();
    if n == 0 {
        return Ok(MacroCallEffect::default());
    }

    // Compute CFG edges (accounting for constant-folded self-comparisons on
    // Param pairs like `jne \dst, \rhs, L` when `\dst == \rhs`).
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, insn) in insns.iter().enumerate() {
        match &insn.kind {
            InsnKind::Exit => {}
            InsnKind::Jump(target) => {
                if let Some(&t) = labels.get(target) {
                    succs[i].push(t);
                }
                // Jumps to external labels (e.g. DISPATCH targets) don't fall through.
            }
            InsnKind::CondJump {
                op,
                lhs,
                rhs,
                target,
            } => {
                let target_idx = labels.get(target).copied();
                let taken = fold_param_branch(*op, lhs.as_ref(), rhs.as_ref());
                if taken != Some(true) {
                    succs[i].push(i + 1);
                }
                if taken != Some(false) {
                    succs[i].extend(target_idx);
                }
            }
            _ => {
                succs[i].push(i + 1);
            }
        }
    }

    // Backward reachability from `n` (macro fall-through exit) so we know
    // which instructions can reach fall-through vs fail-only `exit` paths.
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    for (u, edges) in succs.iter().enumerate() {
        for &v in edges {
            preds[v].push(u);
        }
    }
    let mut reaches_exit = vec![false; n + 1];
    let mut q = VecDeque::new();
    reaches_exit[n] = true;
    q.push_back(n);
    while let Some(v) = q.pop_front() {
        for &u in &preds[v] {
            if !reaches_exit[u] {
                reaches_exit[u] = true;
                q.push_back(u);
            }
        }
    }

    // Forward abstract interpretation from entry (0).
    let mut in_states: Vec<Option<AbstractState>> = vec![None; n + 1];
    let mut worklist = VecDeque::new();
    in_states[0] = Some(AbstractState::entry());
    worklist.push_back(0usize);

    // Track per-instruction visit count to guarantee termination even on loops.
    let mut visits = vec![0u8; n + 1];
    let mut tracker = StepTracker {
        at,
        display_name,
        effect: MacroCallEffect::default(),
    };
    let mut fallthrough_exit_state: Option<AbstractState> = None;

    while let Some(pc) = worklist.pop_front() {
        if pc == n {
            if let Some(st) = &in_states[n] {
                fallthrough_exit_state = Some(match fallthrough_exit_state {
                    None => st.clone(),
                    Some(prev) => prev.join(st),
                });
            }
            continue;
        }
        if visits[pc] >= 64 {
            continue;
        }
        visits[pc] += 1;

        let mut state = in_states[pc].clone().unwrap();
        tracker.check_and_step(&insns[pc], &mut state, reaches_exit[pc])?;

        for &next in &succs[pc] {
            let changed = match &in_states[next] {
                None => {
                    in_states[next] = Some(state.clone());
                    true
                }
                Some(existing) => {
                    let merged = existing.join(&state);
                    if merged != *existing {
                        in_states[next] = Some(merged);
                        true
                    } else {
                        false
                    }
                }
            };
            if changed {
                worklist.push_back(next);
            }
        }
    }

    let mut effect = tracker.effect;
    let Some(exit_state) = fallthrough_exit_state else {
        return Ok(effect);
    };

    // Hazard 3: check that no non-scratch output parameter written by this
    // macro was subsequently clobbered by a different origin before returning.
    for (&p_idx, &reg) in &effect.written_output_params {
        if let Some(param_name) = param_name_at(def, p_idx) {
            match &exit_state.regs[reg as usize] {
                RegVal::Owned {
                    origin: Origin::Param { idx, .. },
                    ..
                } if *idx == p_idx => {}
                RegVal::CallerInput => {}
                RegVal::CallClobbered => {
                    return Err(format!(
                        "{at}: macro `{display_name}` output argument `\\{param_name}` (r{reg}) is clobbered by a call before returning"
                    ));
                }
                RegVal::Owned { origin, .. } => {
                    return Err(format!(
                        "{at}: macro `{display_name}` output argument `\\{param_name}` (r{reg}) is overwritten by {} before returning",
                        origin.describe()
                    ));
                }
                RegVal::Conflict(other) => {
                    return Err(format!(
                        "{at}: macro `{display_name}` output argument `\\{param_name}` (r{reg}) conflicts with {other} before returning"
                    ));
                }
            }
        }
    }

    // Refine clobbered_mask: if a register's final owner at macro exit is a
    // non-scratch output parameter, let the caller's binding logic decide
    // whether that register becomes/stays bound to the output alias (still
    // tracked in `written_output_params`).
    for (&p_idx, &reg) in &effect.written_output_params {
        if let RegVal::Owned {
            origin: Origin::Param { idx, .. },
            ..
        } = &exit_state.regs[reg as usize]
            && *idx == p_idx
        {
            effect.clobbered_mask &= !(1u16 << reg);
        }
    }

    Ok(effect)
}

struct StepTracker<'a> {
    at: &'a str,
    display_name: &'a str,
    effect: MacroCallEffect,
}

impl StepTracker<'_> {
    fn check_and_step(
        &mut self,
        insn: &ExpandedInsn,
        state: &mut AbstractState,
        on_fallthrough: bool,
    ) -> Result<(), String> {
        let at = self.at;
        let display_name = self.display_name;
        // 1. Check collapsed distinct-origin comparisons / binary reads (Hazard 2a):
        // e.g. `jne r0, \tmp` where `\tmp == r0`, or `or64 r0, \tmp` where `\tmp == r0`.
        if insn.reads.len() >= 2 {
            for a in 0..insn.reads.len() {
                for b in (a + 1)..insn.reads.len() {
                    let ra = &insn.reads[a];
                    let rb = &insn.reads[b];
                    if ra.reg() == rb.reg() && ra != rb && ra.reg() < 10 {
                        let r = ra.reg();
                        let reg_val = &state.regs[r as usize];
                        // If at least one operand is hardcoded/scratch OR the register
                        // was written inside this macro (not untouched CallerInput),
                        // collapsing two distinct template operands onto the same
                        // register is a bug (e.g. `jne r0, \tmp` with `\tmp = r0`).
                        let involves_internal = matches!(ra, Origin::Hardcoded(_))
                            || matches!(rb, Origin::Hardcoded(_))
                            || ra.is_scratch()
                            || rb.is_scratch()
                            || !matches!(reg_val, RegVal::CallerInput);
                        if involves_internal {
                            return Err(format!(
                                "{at}: macro `{display_name}` register aliasing hazard: {} and {} both resolve to r{r}",
                                ra.describe(),
                                rb.describe()
                            ));
                        }
                    }
                }
            }
        }

        // 2. Check all reads (Hazard 1: clobbered before read).
        for read in &insn.reads {
            let r = read.reg();
            if r >= 10 {
                continue;
            }
            match &state.regs[r as usize] {
                RegVal::CallerInput => {}
                RegVal::CallClobbered => match read {
                    Origin::Param { name, .. } => {
                        return Err(format!(
                            "{at}: macro `{display_name}` argument `\\{name}` (r{r}) is clobbered by a call before being read"
                        ));
                    }
                    Origin::Hardcoded(_) => {}
                },
                RegVal::Owned { origin, .. } => {
                    if origin != read {
                        match (read, origin) {
                            (Origin::Param { name, .. }, other) => {
                                return Err(format!(
                                    "{at}: macro `{display_name}` argument `\\{name}` (r{r}) is clobbered by {} before being read",
                                    other.describe()
                                ));
                            }
                            (Origin::Hardcoded(_), Origin::Param { name, .. }) => {
                                return Err(format!(
                                    "{at}: macro `{display_name}` argument `\\{name}` (r{r}) clobbers internal register r{r} before it is read"
                                ));
                            }
                            (Origin::Hardcoded(_), Origin::Hardcoded(_)) => {}
                        }
                    } else {
                        // Consumed by its expected reader.
                        state.regs[r as usize] = RegVal::Owned {
                            origin: origin.clone(),
                            unread: false,
                        };
                    }
                }
                RegVal::Conflict(other) => {
                    if let Origin::Param { name, .. } = read {
                        return Err(format!(
                            "{at}: macro `{display_name}` argument `\\{name}` (r{r}) conflicts with {other} before being read"
                        ));
                    }
                }
            }
        }

        // 3. Apply writes / calls.
        match &insn.kind {
            InsnKind::Call => {
                // `call` consumes r1..r5 as syscall/function arguments: if the macro
                // staged a hardcoded arg in r1..r5 and a caller parameter subsequently
                // overwrote it before `call`, flag the collision.
                for r in 1..6u8 {
                    if (state.hardcoded_live_for_call & (1u8 << r)) != 0 {
                        match &state.regs[r as usize] {
                            RegVal::Owned {
                                origin: Origin::Param { name, .. },
                                ..
                            } => {
                                return Err(format!(
                                    "{at}: macro `{display_name}` argument `\\{name}` (r{r}) clobbers syscall argument register r{r} before call"
                                ));
                            }
                            RegVal::Conflict(other) => {
                                return Err(format!(
                                    "{at}: macro `{display_name}` syscall argument register r{r} conflicts with {other} before call"
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                state.hardcoded_live_for_call = 0;
                // `call` clobbers r0..r5.
                for r in 0..6u8 {
                    if on_fallthrough {
                        self.effect.clobbered_mask |= 1u16 << r;
                    }
                    state.regs[r as usize] = RegVal::CallClobbered;
                }
            }
            _ => {
                if let Some(write) = &insn.write {
                    let r = write.reg();
                    if r == 10 {
                        return Err(format!(
                            "{at}: macro `{display_name}` writes to read-only frame pointer r10 via {}",
                            write.describe()
                        ));
                    }
                    if r < 10 {
                        // Hazard 2b: overwriting an unread value produced by a DIFFERENT
                        // origin inside this macro (e.g. `ldxdw r0, ...; ldxdw \tmp, ...`
                        // when `\tmp == r0`, or `ldxdw \dst, ...; ldxdw \tmp, ...` when
                        // `\dst == \tmp`, or `mov64 \hi, r1; mov64 \lo, r2` when `\hi == \lo`).
                        if let RegVal::Owned {
                            origin: prev,
                            unread: true,
                        } = &state.regs[r as usize]
                            && prev != write
                        {
                            return Err(format!(
                                "{at}: macro `{display_name}` register aliasing hazard: {} overwrites {} on r{r}",
                                write.describe(),
                                prev.describe()
                            ));
                        }

                        if on_fallthrough {
                            self.effect.clobbered_mask |= 1u16 << r;
                            if let Origin::Param { idx, name, .. } = write {
                                if is_scratch_param_name(name) {
                                    self.effect.written_scratch_params.insert(*idx, r);
                                } else {
                                    self.effect.written_output_params.insert(*idx, r);
                                }
                            }
                        }

                        if matches!(write, Origin::Hardcoded(_)) && (1..6).contains(&r) {
                            state.hardcoded_live_for_call |= 1u8 << r;
                        }
                        state.regs[r as usize] = RegVal::Owned {
                            origin: write.clone(),
                            unread: true,
                        };
                    }
                }
            }
        }

        Ok(())
    }
}

/// Whether a macro parameter name designates a pure scratch/temporary register.
fn is_scratch_param_name(name: &str) -> bool {
    matches!(name, "tmp" | "scratch")
        || name.starts_with("tmp_")
        || name.starts_with("scratch_")
        || name
            .strip_prefix('t')
            .is_some_and(|d| d.len() == 1 && d.bytes().all(|b| b.is_ascii_digit()))
        || name
            .strip_prefix("tmp")
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        || name
            .strip_prefix("scratch")
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    Hardcoded(u8),
    Param { idx: usize, name: String, reg: u8 },
}

impl Origin {
    fn reg(&self) -> u8 {
        match self {
            Self::Hardcoded(r) => *r,
            Self::Param { reg, .. } => *reg,
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Hardcoded(r) => format!("internal register r{r}"),
            Self::Param { name, reg, .. } => format!("argument `\\{name}` (r{reg})"),
        }
    }

    fn is_scratch(&self) -> bool {
        match self {
            Self::Param { name, .. } => is_scratch_param_name(name),
            Self::Hardcoded(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RegVal {
    CallerInput,
    Owned { origin: Origin, unread: bool },
    CallClobbered,
    Conflict(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AbstractState {
    regs: [RegVal; 10],
    /// Bitmask of r1..r5 written by `Origin::Hardcoded` since the last `call`.
    hardcoded_live_for_call: u8,
}

impl AbstractState {
    fn entry() -> Self {
        Self {
            regs: std::array::from_fn(|_| RegVal::CallerInput),
            hardcoded_live_for_call: 0,
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut out = self.clone();
        for i in 0..10 {
            out.regs[i] = join_reg_val(&self.regs[i], &other.regs[i]);
        }
        out.hardcoded_live_for_call = self.hardcoded_live_for_call | other.hardcoded_live_for_call;
        out
    }
}

fn join_reg_val(a: &RegVal, b: &RegVal) -> RegVal {
    if a == b {
        return a.clone();
    }
    match (a, b) {
        (
            RegVal::Owned {
                origin: oa,
                unread: ua,
            },
            RegVal::Owned {
                origin: ob,
                unread: ub,
            },
        ) if oa == ob => RegVal::Owned {
            origin: oa.clone(),
            unread: *ua || *ub,
        },
        // One branch leaves a register untouched while another writes it
        // (e.g. `STD_MIN dst, rhs` conditionally writes `\dst`, or `STD_MUL_DIV`
        // loop entry). Preserve `unread` so the lattice stays strictly monotone
        // (`CallerInput < Owned(o, false) < Owned(o, true) < Conflict < CallClobbered`)
        // and overwriting an unread value on a merge path is still caught.
        (RegVal::CallerInput, RegVal::Owned { origin: o, unread })
        | (RegVal::Owned { origin: o, unread }, RegVal::CallerInput) => RegVal::Owned {
            origin: o.clone(),
            unread: *unread,
        },
        (RegVal::CallClobbered, _) | (_, RegVal::CallClobbered) => RegVal::CallClobbered,
        (RegVal::Conflict(s), _) | (_, RegVal::Conflict(s)) => RegVal::Conflict(s.clone()),
        (RegVal::Owned { origin: oa, .. }, _) => RegVal::Conflict(oa.describe()),
        _ => RegVal::Conflict("another register".to_string()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BranchOp {
    Jeq,
    Jne,
    Other,
}

#[derive(Debug, Clone)]
enum InsnKind {
    Normal,
    Call,
    Exit,
    Jump(String),
    CondJump {
        op: BranchOp,
        lhs: Option<Origin>,
        rhs: Option<Origin>,
        target: String,
    },
}

#[derive(Debug, Clone)]
struct ExpandedInsn {
    kind: InsnKind,
    reads: Vec<Origin>,
    write: Option<Origin>,
}

impl ExpandedInsn {
    /// Control flow that touches no register itself.
    fn control(kind: InsnKind) -> Self {
        Self {
            kind,
            reads: Vec::new(),
            write: None,
        }
    }
}

enum SeqItem {
    Label(String),
    Insn(ExpandedInsn),
}

#[derive(Debug, Clone)]
enum BoundArg {
    Single {
        text: String,
        origin: Option<Origin>,
    },
    Vararg(Vec<(String, Option<Origin>)>),
}

/// Provenance of a root-call argument: `r0`..`r9` are tracked for aliasing,
/// and `r10` is tracked solely to catch illegal writes to the frame pointer.
fn param_origin(arg: &str, idx: usize, name: &str) -> Option<Origin> {
    parse_reg(arg)
        .filter(|r| *r <= 10)
        .map(|reg| Origin::Param {
            idx,
            name: name.to_string(),
            reg,
        })
}

/// Provenance of a register spelled out in a macro body (including `r10` so
/// hardcoded or nested writes to the read-only frame pointer are caught).
fn hardcoded_origin(tok: &str) -> Option<Origin> {
    parse_reg(tok).filter(|r| *r <= 10).map(Origin::Hardcoded)
}

fn build_root_bindings(def: &MacroDef, args: &[String]) -> BTreeMap<String, BoundArg> {
    let mut map = BTreeMap::new();
    for (i, param) in def.params.iter().enumerate() {
        if param.is_vararg {
            let items: Vec<(String, Option<Origin>)> = args
                .get(i..)
                .unwrap_or(&[])
                .iter()
                .enumerate()
                .map(|(off, a)| {
                    let trimmed = a.trim().to_string();
                    let origin = param_origin(&trimmed, i + off, &param.name);
                    (trimmed, origin)
                })
                .collect();
            map.insert(param.name.clone(), BoundArg::Vararg(items));
        } else {
            let text = args.get(i).map_or("", |s| s.trim()).to_string();
            let origin = param_origin(&text, i, &param.name);
            map.insert(param.name.clone(), BoundArg::Single { text, origin });
        }
    }
    map
}

fn param_name_at(def: &MacroDef, idx: usize) -> Option<&str> {
    if let Some(p) = def.params.get(idx) {
        return Some(p.name.as_str());
    }
    def.params
        .last()
        .filter(|p| p.is_vararg)
        .map(|p| p.name.as_str())
}

fn expand_macro_body(
    table: &MacroTable,
    def: &MacroDef,
    bindings: &BTreeMap<String, BoundArg>,
    out: &mut Vec<SeqItem>,
    counter: &mut usize,
    depth: usize,
) {
    if depth > 24 {
        return;
    }
    let id = *counter;
    *counter += 1;
    let suffix = format!("__m{id}");
    expand_lines(table, &def.body, bindings, &suffix, out, counter, depth);
}

fn expand_lines(
    table: &MacroTable,
    lines: &[String],
    bindings: &BTreeMap<String, BoundArg>,
    suffix: &str,
    out: &mut Vec<SeqItem>,
    counter: &mut usize,
    depth: usize,
) {
    let mut i = 0;
    while i < lines.len() {
        let code = strip_comment(&lines[i]).trim();
        if code.is_empty() {
            i += 1;
            continue;
        }
        // Handle `.if <cond> ... [.else ...] .endif`
        if let Some(cond_raw) = strip_keyword(code, ".if") {
            let mut end = i + 1;
            let mut else_pos: Option<usize> = None;
            let mut nest = 1usize;
            while end < lines.len() {
                let inner = strip_comment(&lines[end]).trim();
                if strip_keyword(inner, ".if").is_some() {
                    nest += 1;
                } else if inner == ".else" && nest == 1 {
                    else_pos = Some(end);
                } else if inner == ".endif" {
                    nest -= 1;
                    if nest == 0 {
                        break;
                    }
                }
                end += 1;
            }
            let then_slice = &lines[i + 1..else_pos.unwrap_or(end).min(lines.len())];
            let else_slice: &[String] = match else_pos {
                Some(ep) => &lines[ep + 1..end.min(lines.len())],
                None => &[],
            };
            let cond_subst = subst_text(cond_raw.trim(), bindings, suffix);
            match eval_const_i64(&cond_subst, &table.defines) {
                Some(v) if v != 0 => {
                    expand_lines(table, then_slice, bindings, suffix, out, counter, depth);
                }
                Some(_) => {
                    expand_lines(table, else_slice, bindings, suffix, out, counter, depth);
                }
                None => {
                    // Unknown compile-time condition: model as parallel CFG diamond
                    // rather than concatenating both branches linearly.
                    let branch_id = *counter;
                    *counter += 1;
                    let else_lbl = format!("__if_else_{branch_id}");
                    let end_lbl = format!("__if_end_{branch_id}");
                    out.push(SeqItem::Insn(ExpandedInsn::control(InsnKind::CondJump {
                        op: BranchOp::Other,
                        lhs: None,
                        rhs: None,
                        target: else_lbl.clone(),
                    })));
                    expand_lines(table, then_slice, bindings, suffix, out, counter, depth);
                    out.push(SeqItem::Insn(ExpandedInsn::control(InsnKind::Jump(
                        end_lbl.clone(),
                    ))));
                    out.push(SeqItem::Label(else_lbl));
                    expand_lines(table, else_slice, bindings, suffix, out, counter, depth);
                    out.push(SeqItem::Label(end_lbl));
                }
            }
            i = end + 1;
            continue;
        }
        // Handle `.irp var, \vararg ... .endr`
        if let Some(rest) = strip_keyword(code, ".irp") {
            let mut end = i + 1;
            let mut nest = 1usize;
            while end < lines.len() {
                let inner = strip_comment(&lines[end]).trim();
                if strip_keyword(inner, ".irp").is_some() {
                    nest += 1;
                } else if inner == ".endr" {
                    nest -= 1;
                    if nest == 0 {
                        break;
                    }
                }
                end += 1;
            }
            if let Some((var, list_expr)) = rest.split_once(',') {
                let var = var.trim();
                let list_expr = list_expr.trim();
                let items: Vec<(String, Option<Origin>)> =
                    if let Some(pname) = list_expr.strip_prefix('\\') {
                        match bindings.get(pname.trim()) {
                            Some(BoundArg::Vararg(v)) => v.clone(),
                            Some(BoundArg::Single { text, origin }) if !text.is_empty() => {
                                vec![(text.clone(), origin.clone())]
                            }
                            _ => Vec::new(),
                        }
                    } else {
                        list_expr
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .map(|s| {
                                let o = hardcoded_origin(&s);
                                (s, o)
                            })
                            .collect()
                    };
                let irp_body = &lines[i + 1..end.min(lines.len())];
                for (val_text, val_origin) in items {
                    let mut inner_bindings = bindings.clone();
                    inner_bindings.insert(
                        var.to_string(),
                        BoundArg::Single {
                            text: val_text,
                            origin: val_origin,
                        },
                    );
                    expand_lines(
                        table,
                        irp_body,
                        &inner_bindings,
                        suffix,
                        out,
                        counter,
                        depth,
                    );
                }
            }
            i = end + 1;
            continue;
        }

        expand_one_line(table, &lines[i], bindings, suffix, out, counter, depth);
        i += 1;
    }
}

fn expand_one_line(
    table: &MacroTable,
    line: &str,
    bindings: &BTreeMap<String, BoundArg>,
    suffix: &str,
    out: &mut Vec<SeqItem>,
    counter: &mut usize,
    depth: usize,
) {
    let mut code = strip_comment(line).trim();
    if code.is_empty() || code.starts_with('.') {
        return;
    }

    // Standalone label line (`foo:`)
    if let Some(lbl) = code.strip_suffix(':') {
        let substituted = subst_text(lbl.trim(), bindings, suffix);
        out.push(SeqItem::Label(substituted));
        return;
    }

    // Inline label prefix (`foo_@: mov64 r0, 0`)
    if let Some((lhs, rhs)) = code.split_once(':') {
        let lbl_raw = lhs.trim();
        let rest = rhs.trim_start();
        if !lbl_raw.is_empty() && !lbl_raw.contains(char::is_whitespace) && !rest.is_empty() {
            let substituted = subst_text(lbl_raw, bindings, suffix);
            out.push(SeqItem::Label(substituted));
            code = rest;
            if code.starts_with('.') {
                return;
            }
        }
    }

    let (mnemonic, rest) = split_mnemonic(code);
    if mnemonic == "STD_STACK_ALLOC" || mnemonic == "STD_STACK_RESET" {
        return;
    }

    // Nested macro invocation?
    if let Some(callee) = table.macros.get(mnemonic) {
        let raw_args = split_operands(rest);
        let mut child_bindings = BTreeMap::new();
        for (p_idx, param) in callee.params.iter().enumerate() {
            if param.is_vararg {
                let mut items = Vec::new();
                for arg in raw_args.get(p_idx..).unwrap_or(&[]) {
                    let t = arg.trim();
                    if let Some(pname) = t.strip_prefix('\\')
                        && let Some(BoundArg::Vararg(v)) = bindings.get(pname)
                    {
                        items.extend_from_slice(v);
                        continue;
                    }
                    items.push(eval_arg_provenance(t, bindings, suffix));
                }
                child_bindings.insert(param.name.clone(), BoundArg::Vararg(items));
            } else {
                let raw = raw_args.get(p_idx).copied().unwrap_or("");
                let (text, origin) = eval_arg_provenance(raw, bindings, suffix);
                child_bindings.insert(param.name.clone(), BoundArg::Single { text, origin });
            }
        }
        expand_macro_body(table, callee, &child_bindings, out, counter, depth + 1);
        return;
    }

    // Primitive sBPF instruction
    if let Some(insn) = parse_template_insn(mnemonic, rest, bindings, suffix) {
        out.push(SeqItem::Insn(insn));
    }
}

fn eval_arg_provenance(
    raw: &str,
    bindings: &BTreeMap<String, BoundArg>,
    suffix: &str,
) -> (String, Option<Origin>) {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_suffix("\\()").unwrap_or(trimmed);
    if let Some(pname) = stripped.strip_prefix('\\')
        && is_plain_ident(pname)
        && let Some(BoundArg::Single { text, origin }) = bindings.get(pname)
    {
        return (text.clone(), origin.clone());
    }
    let text = subst_text(trimmed, bindings, suffix);
    let origin = hardcoded_origin(&text);
    (text, origin)
}

fn subst_text(text: &str, bindings: &BTreeMap<String, BoundArg>, suffix: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'@' {
                out.push_str(suffix);
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 1] == b'(' && bytes[i + 2] == b')' {
                i += 3;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                let name = &text[start..end];
                if let Some(BoundArg::Single { text: val, .. }) = bindings.get(name) {
                    out.push_str(val);
                    i = end;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_template_insn(
    mnemonic: &str,
    rest: &str,
    bindings: &BTreeMap<String, BoundArg>,
    suffix: &str,
) -> Option<ExpandedInsn> {
    let m = mnemonic.to_ascii_lowercase();
    let ops = split_operands(rest);
    let reg = |i: usize| {
        ops.get(i)
            .and_then(|op| extract_reg_use(op, bindings, suffix))
    };
    let regs_from = |i: usize| {
        ops.iter()
            .skip(i)
            .flat_map(|op| extract_all_reg_uses(op, bindings, suffix))
    };
    let label = |i: usize| {
        ops.get(i)
            .map(|op| subst_text(op.trim(), bindings, suffix))
            .unwrap_or_default()
    };

    let (kind, reads, write) = match m.as_str() {
        "exit" | "return" => (InsnKind::Exit, Vec::new(), None),
        "call" => (InsnKind::Call, Vec::new(), None),
        "callx" => (InsnKind::Call, reg(0).into_iter().collect(), None),
        "ja" => (InsnKind::Jump(label(0)), Vec::new(), None),
        _ if is_cond_branch(&m) => {
            let (lhs, rhs) = (reg(0), reg(1));
            let reads = lhs.iter().chain(&rhs).cloned().collect();
            let op = match m.as_str() {
                "jeq" | "jeq32" => BranchOp::Jeq,
                "jne" | "jne32" => BranchOp::Jne,
                _ => BranchOp::Other,
            };
            let kind = InsnKind::CondJump {
                op,
                lhs,
                rhs,
                target: label(2),
            };
            (kind, reads, None)
        }
        _ if is_store(&m) => (InsnKind::Normal, regs_from(0).collect(), None),
        _ if is_pure_write_dst(&m) => (InsnKind::Normal, regs_from(1).collect(), reg(0)),
        _ if is_rmw_dst(&m) => {
            let dst = reg(0);
            let reads = dst.iter().cloned().chain(regs_from(1)).collect();
            (InsnKind::Normal, reads, dst)
        }
        _ => return None,
    };
    Some(ExpandedInsn { kind, reads, write })
}

fn fold_param_branch(op: BranchOp, lhs: Option<&Origin>, rhs: Option<&Origin>) -> Option<bool> {
    let (Some(a), Some(b)) = (lhs, rhs) else {
        return None;
    };
    // Only constant-fold when BOTH operands are distinct caller parameters
    // resolving to the same physical register (e.g. `STD_CHECKED_MUL r6, r6`).
    if matches!(a, Origin::Param { .. }) && matches!(b, Origin::Param { .. }) && a.reg() == b.reg()
    {
        return match op {
            BranchOp::Jeq => Some(true),
            BranchOp::Jne => Some(false),
            BranchOp::Other => None,
        };
    }
    None
}

fn extract_reg_use(
    op: &str,
    bindings: &BTreeMap<String, BoundArg>,
    suffix: &str,
) -> Option<Origin> {
    eval_arg_provenance(op, bindings, suffix).1
}

fn extract_all_reg_uses(
    op: &str,
    bindings: &BTreeMap<String, BoundArg>,
    suffix: &str,
) -> Vec<Origin> {
    let trimmed = op.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        // Memory operand `[base + disp]`: extract any register token inside.
        return inner
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '\\'))
            .filter_map(|tok| extract_reg_use(tok, bindings, suffix))
            .collect();
    }
    extract_reg_use(trimmed, bindings, suffix)
        .into_iter()
        .collect()
}

/// Source-order post-lowering check over the exact stream the assembler will
/// read: config `defines`, expanded `.use` prelude, synthesized helper macros,
/// and the 1-to-1 lowered user program.
///
/// Evaluates `.equ` sequentially, follows only the active arm of `.if`/`.else`
/// (leaving symbols from unknown-condition arms unknown without guessing),
/// expands macros and `.irp` with in-macro `.equ`, and verifies:
/// - every emitted primitive instruction's immediate fits its 32-bit slot
///   (signed `i32` for 64-bit ops, any 32-bit pattern for `*32`/`stw`/`hor64`,
///   and unrestricted 64-bit for `lddw`);
/// - every emitted memory operand's actual displacement fits signed `i16`;
/// - each `.proc` has at most one active `.frame`, and no active `.frame`
///   follows an active `STD_STACK_ALLOC` in the same `.proc`.
pub fn check_assembly(
    defines: &BTreeMap<String, i64>,
    prelude: &str,
    generated_prelude: &str,
    lowered_body: &str,
    orig_body: &str,
) -> Result<(), String> {
    let mut checker = AssemblyChecker {
        macros: BTreeMap::new(),
        env: defines.clone(),
        proc_name: None,
        has_frame: false,
        has_stack_alloc: false,
        counter: 0,
    };

    let prelude_lines: Vec<&str> = prelude.lines().collect();
    checker.walk_lines(&prelude_lines, 0, SourceOrigin::Prelude, None, "", 0)?;

    if !generated_prelude.is_empty() {
        let gen_lines: Vec<&str> = generated_prelude.lines().collect();
        checker.walk_lines(&gen_lines, 0, SourceOrigin::Prelude, None, "", 0)?;
    }

    let body_lines: Vec<&str> = lowered_body.lines().collect();
    let orig_lines: Vec<&str> = orig_body.lines().collect();
    checker.walk_lines(
        &body_lines,
        0,
        SourceOrigin::UserBody { orig: &orig_lines },
        None,
        "",
        0,
    )
}

#[derive(Clone, Copy)]
enum SourceOrigin<'a> {
    Prelude,
    UserBody { orig: &'a [&'a str] },
    InMacro { at: &'a str, macro_name: &'a str },
}

struct AssemblyChecker {
    macros: BTreeMap<String, MacroDef>,
    env: BTreeMap<String, i64>,
    proc_name: Option<String>,
    has_frame: bool,
    has_stack_alloc: bool,
    counter: usize,
}

impl AssemblyChecker {
    fn walk_lines(
        &mut self,
        lines: &[&str],
        base_idx: usize,
        origin: SourceOrigin<'_>,
        bindings: Option<&BTreeMap<String, BoundArg>>,
        suffix: &str,
        depth: usize,
    ) -> Result<(), String> {
        if depth > 24 {
            return Ok(());
        }
        let mut i = 0;
        while i < lines.len() {
            let code = strip_comment(lines[i]).trim();

            // `.macro ... .endm` definition (recorded, not executed until called).
            if matches!(
                origin,
                SourceOrigin::Prelude | SourceOrigin::UserBody { .. }
            ) && let Some(rest) = strip_keyword(code, ".macro")
            {
                let mut def = parse_macro_header(rest);
                i += 1;
                while i < lines.len() {
                    let inner = strip_comment(lines[i]).trim();
                    if inner == ".endm" {
                        i += 1;
                        break;
                    }
                    if let Some(d) = def.as_mut() {
                        d.body.push(lines[i].to_string());
                    }
                    i += 1;
                }
                if let Some(d) = def {
                    self.macros.insert(d.name.clone(), d);
                }
                continue;
            }

            // `.if <cond> ... [.else ...] .endif` (and any unknown `.if*` variant).
            if is_if_directive(code) {
                let (else_pos, end) = find_if_bounds(lines, i);
                let then_end = else_pos.unwrap_or(end).min(lines.len());
                let then_slice = &lines[i + 1..then_end];
                let else_slice: &[&str] = match else_pos {
                    Some(ep) => &lines[ep + 1..end.min(lines.len())],
                    None => &[],
                };
                let cond_val = strip_keyword(code, ".if").and_then(|cond_raw| {
                    let expr = match bindings {
                        Some(b) => subst_text(cond_raw.trim(), b, suffix),
                        None => cond_raw.trim().to_string(),
                    };
                    eval_const_i64(&expr, &self.env)
                });
                match cond_val {
                    Some(v) if v != 0 => {
                        self.walk_lines(
                            then_slice,
                            base_idx + i + 1,
                            origin,
                            bindings,
                            suffix,
                            depth,
                        )?;
                    }
                    Some(_) => {
                        if let Some(ep) = else_pos {
                            self.walk_lines(
                                else_slice,
                                base_idx + ep + 1,
                                origin,
                                bindings,
                                suffix,
                                depth,
                            )?;
                        }
                    }
                    None => {
                        // Unknown condition: do not guess which arm runs, do not
                        // check instructions inside either arm, and forget any
                        // symbols assigned in either arm.
                        self.invalidate_block(then_slice, bindings, suffix, depth);
                        self.invalidate_block(else_slice, bindings, suffix, depth);
                    }
                }
                i = end + 1;
                continue;
            }

            // `.irp var, list ... .endr`
            if let Some(rest) = strip_keyword(code, ".irp") {
                let end = find_irp_end(lines, i);
                if let Some((var, list_expr)) = rest.split_once(',') {
                    let var = var.trim();
                    let list_expr = list_expr.trim();
                    let items: Vec<String> = if let Some(pname) = list_expr.strip_prefix('\\')
                        && let Some(b) = bindings
                    {
                        match b.get(pname.trim()) {
                            Some(BoundArg::Vararg(v)) => v.iter().map(|(s, _)| s.clone()).collect(),
                            Some(BoundArg::Single { text, .. }) if !text.is_empty() => {
                                vec![text.clone()]
                            }
                            _ => Vec::new(),
                        }
                    } else {
                        let expanded = match bindings {
                            Some(b) => subst_text(list_expr, b, suffix),
                            None => list_expr.to_string(),
                        };
                        expanded
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    };
                    let irp_body = &lines[i + 1..end.min(lines.len())];
                    for val_text in items {
                        let mut inner_bindings = bindings.cloned().unwrap_or_default();
                        inner_bindings.insert(
                            var.to_string(),
                            BoundArg::Single {
                                text: val_text,
                                origin: None,
                            },
                        );
                        self.walk_lines(
                            irp_body,
                            base_idx + i + 1,
                            origin,
                            Some(&inner_bindings),
                            suffix,
                            depth,
                        )?;
                    }
                }
                i = end + 1;
                continue;
            }

            self.check_one_line(lines[i], base_idx + i, origin, bindings, suffix, depth)?;
            i += 1;
        }
        Ok(())
    }

    fn check_one_line(
        &mut self,
        line: &str,
        line_idx: usize,
        origin: SourceOrigin<'_>,
        bindings: Option<&BTreeMap<String, BoundArg>>,
        suffix: &str,
        depth: usize,
    ) -> Result<(), String> {
        // Track `.proc` / `.endproc` / section switches / `.frame` from the
        // original user source on active lines only.
        let orig_line = match origin {
            SourceOrigin::UserBody { orig } => {
                let raw = orig.get(line_idx).copied().unwrap_or("");
                let orig_code = strip_comment(raw).trim();
                let line_no = line_idx + 1;
                if let Some(rest) = match_directive(orig_code, ".proc") {
                    let name = rest.split(',').next().unwrap_or("").trim();
                    self.proc_name = Some(name.to_string());
                    self.has_frame = false;
                    self.has_stack_alloc = false;
                } else if match_directive(orig_code, ".endproc").is_some()
                    || matches!(orig_code, ".rodata" | ".data" | ".bss")
                    || orig_code.starts_with(".section")
                {
                    self.proc_name = None;
                    self.has_frame = false;
                    self.has_stack_alloc = false;
                } else if match_directive(orig_code, ".frame").is_some()
                    && let Some(proc_name) = &self.proc_name
                {
                    if self.has_frame {
                        return Err(format!(
                            "<input>:{line_no}: `.proc {proc_name}` already has a `.frame`"
                        ));
                    }
                    if self.has_stack_alloc {
                        return Err(format!(
                            "<input>:{line_no}: `.frame` in `.proc {proc_name}` cannot follow an earlier stack allocation (it resets `std.stack` and would overlap it)"
                        ));
                    }
                    self.has_frame = true;
                }
                Some(raw)
            }
            _ => None,
        };

        let mut code = strip_comment(line).trim();
        if code.is_empty() {
            return Ok(());
        }

        // `.equ SYM, EXPR`
        if let Some(rest) = strip_keyword(code, ".equ") {
            let rest_subst;
            let rest = match bindings {
                Some(b) => {
                    rest_subst = subst_text(rest, b, suffix);
                    rest_subst.as_str()
                }
                None => rest,
            };
            if let Some((sym_raw, val_raw)) = rest.split_once(',') {
                let sym = sym_raw.trim();
                if is_plain_ident(sym) {
                    if let Some(v) = eval_const_i64(val_raw.trim(), &self.env) {
                        self.env.insert(sym.to_string(), v);
                    } else {
                        self.env.remove(sym);
                    }
                }
            }
            return Ok(());
        }

        if code.starts_with('.') || code.ends_with(':') {
            return Ok(());
        }

        // Strip optional inline label prefix (`foo: mov64 r0, 0`).
        if let Some((lhs, rhs)) = code.split_once(':') {
            let lbl_raw = lhs.trim();
            let rest = rhs.trim_start();
            if !lbl_raw.is_empty() && !lbl_raw.contains(char::is_whitespace) && !rest.is_empty() {
                code = rest;
                if code.starts_with('.') {
                    return Ok(());
                }
            }
        }

        let (mnemonic_raw, rest) = split_mnemonic(code);
        let mnemonic_subst;
        let mnemonic = match bindings {
            Some(b) if mnemonic_raw.contains('\\') => {
                mnemonic_subst = subst_text(mnemonic_raw, b, suffix);
                mnemonic_subst.as_str()
            }
            _ => mnemonic_raw,
        };

        if mnemonic == "STD_STACK_ALLOC" && self.proc_name.is_some() {
            self.has_stack_alloc = true;
        }

        // Macro call?
        if let Some(callee) = self.macros.get(mnemonic).cloned() {
            let child_bindings = build_eval_bindings(&callee, rest, bindings, suffix);
            let id = self.counter;
            self.counter += 1;
            let child_suffix = format!("__c{id}");
            let body_refs: Vec<&str> = callee.body.iter().map(String::as_str).collect();
            match origin {
                SourceOrigin::Prelude => {
                    self.walk_lines(
                        &body_refs,
                        0,
                        SourceOrigin::Prelude,
                        Some(&child_bindings),
                        &child_suffix,
                        depth + 1,
                    )?;
                }
                SourceOrigin::UserBody { .. } => {
                    let at = format!("<input>:{}", line_idx + 1);
                    let display_name = orig_line
                        .and_then(extract_orig_mnemonic)
                        .unwrap_or(mnemonic);
                    self.walk_lines(
                        &body_refs,
                        0,
                        SourceOrigin::InMacro {
                            at: &at,
                            macro_name: display_name,
                        },
                        Some(&child_bindings),
                        &child_suffix,
                        depth + 1,
                    )?;
                }
                SourceOrigin::InMacro { at, macro_name } => {
                    self.walk_lines(
                        &body_refs,
                        0,
                        SourceOrigin::InMacro { at, macro_name },
                        Some(&child_bindings),
                        &child_suffix,
                        depth + 1,
                    )?;
                }
            }
            return Ok(());
        }

        // Primitive instruction check (skipped for prelude).
        if matches!(origin, SourceOrigin::Prelude) {
            return Ok(());
        }

        let ops_owned: Vec<String> = split_operands(rest)
            .iter()
            .map(|op| match bindings {
                Some(b) => subst_text(op.trim(), b, suffix),
                None => op.trim().to_string(),
            })
            .collect();
        let ops: Vec<&str> = ops_owned.iter().map(String::as_str).collect();
        if let Some(err) = check_insn_imms(mnemonic, &ops, &self.env) {
            return Err(match origin {
                SourceOrigin::UserBody { .. } => format!("<input>:{}: {err}", line_idx + 1),
                SourceOrigin::InMacro { at, macro_name } => {
                    format!("{at}: in macro `{macro_name}`: {err}")
                }
                SourceOrigin::Prelude => unreachable!(),
            });
        }
        Ok(())
    }

    /// Forget symbols that may be assigned by `.equ` (directly or via macro
    /// expansion) inside an `.if`/`.else` arm whose condition cannot be
    /// evaluated at compile time.
    fn invalidate_block(
        &mut self,
        lines: &[&str],
        bindings: Option<&BTreeMap<String, BoundArg>>,
        suffix: &str,
        depth: usize,
    ) {
        if depth > 24 {
            return;
        }
        let mut i = 0;
        while i < lines.len() {
            let mut code = strip_comment(lines[i]).trim();
            if strip_keyword(code, ".macro").is_some() {
                i += 1;
                while i < lines.len() && strip_comment(lines[i]).trim() != ".endm" {
                    i += 1;
                }
                i += 1;
                continue;
            }
            if let Some(rest) = strip_keyword(code, ".equ") {
                let sym_raw = rest.split(',').next().unwrap_or("").trim();
                let sym = match bindings {
                    Some(b) => subst_text(sym_raw, b, suffix),
                    None => sym_raw.to_string(),
                };
                if is_plain_ident(&sym) {
                    self.env.remove(&sym);
                }
                i += 1;
                continue;
            }
            if code.is_empty() || code.starts_with('.') || code.ends_with(':') {
                i += 1;
                continue;
            }
            if let Some((lhs, rhs)) = code.split_once(':') {
                let lbl_raw = lhs.trim();
                let rest = rhs.trim_start();
                if !lbl_raw.is_empty() && !lbl_raw.contains(char::is_whitespace) && !rest.is_empty()
                {
                    code = rest;
                }
            }
            let (mnemonic, rest) = split_mnemonic(code);
            if let Some(callee) = self.macros.get(mnemonic).cloned() {
                let child_bindings = build_eval_bindings(&callee, rest, bindings, suffix);
                let body_refs: Vec<&str> = callee.body.iter().map(String::as_str).collect();
                self.invalidate_block(&body_refs, Some(&child_bindings), suffix, depth + 1);
            }
            i += 1;
        }
    }
}

fn build_eval_bindings(
    callee: &MacroDef,
    rest: &str,
    outer: Option<&BTreeMap<String, BoundArg>>,
    suffix: &str,
) -> BTreeMap<String, BoundArg> {
    let raw_args = split_operands(rest);
    let subst = |s: &str| match outer {
        Some(b) => subst_text(s.trim(), b, suffix),
        None => s.trim().to_string(),
    };
    let mut map = BTreeMap::new();
    for (p_idx, param) in callee.params.iter().enumerate() {
        if param.is_vararg {
            let mut items = Vec::new();
            for arg in raw_args.get(p_idx..).unwrap_or(&[]) {
                let t = arg.trim();
                if let Some(pname) = t.strip_prefix('\\')
                    && let Some(b) = outer
                    && let Some(BoundArg::Vararg(v)) = b.get(pname)
                {
                    items.extend_from_slice(v);
                    continue;
                }
                items.push((subst(t), None));
            }
            map.insert(param.name.clone(), BoundArg::Vararg(items));
        } else {
            let raw = raw_args.get(p_idx).copied().unwrap_or("");
            map.insert(
                param.name.clone(),
                BoundArg::Single {
                    text: subst(raw),
                    origin: None,
                },
            );
        }
    }
    map
}

fn extract_orig_mnemonic(orig_line: &str) -> Option<&str> {
    let mut code = strip_comment(orig_line).trim();
    if code.is_empty() || code.starts_with('.') {
        return None;
    }
    if let Some((lhs, rhs)) = code.split_once(':') {
        let lbl = lhs.trim();
        let rest = rhs.trim_start();
        if !lbl.is_empty() && !lbl.contains(char::is_whitespace) && !rest.is_empty() {
            code = rest;
        }
    }
    let (m, _) = split_mnemonic(code);
    (!m.is_empty()).then_some(m)
}

fn is_if_directive(code: &str) -> bool {
    code.starts_with(".if")
        && code
            .as_bytes()
            .get(3)
            .is_some_and(|b| b.is_ascii_whitespace() || b.is_ascii_alphabetic())
}

fn find_if_bounds(lines: &[&str], start: usize) -> (Option<usize>, usize) {
    let mut end = start + 1;
    let mut else_pos = None;
    let mut nest = 1usize;
    while end < lines.len() {
        let inner = strip_comment(lines[end]).trim();
        if is_if_directive(inner) {
            nest += 1;
        } else if inner == ".else" && nest == 1 {
            else_pos = Some(end);
        } else if inner == ".endif" {
            nest -= 1;
            if nest == 0 {
                break;
            }
        }
        end += 1;
    }
    (else_pos, end)
}

fn find_irp_end(lines: &[&str], start: usize) -> usize {
    let mut end = start + 1;
    let mut nest = 1usize;
    while end < lines.len() {
        let inner = strip_comment(lines[end]).trim();
        if strip_keyword(inner, ".irp").is_some() {
            nest += 1;
        } else if inner == ".endr" {
            nest -= 1;
            if nest == 0 {
                break;
            }
        }
        end += 1;
    }
    end
}

fn split_mem_base(inner: &str) -> (&str, &str) {
    for (i, c) in inner.char_indices() {
        if c == '+' || c == '-' || c.is_whitespace() {
            return (&inner[..i], &inner[i..]);
        }
    }
    (inner, "")
}

/// Error text if an immediate or memory displacement of a primitive instruction
/// does not fit its encoding. Only `lddw` carries a 64-bit immediate; every
/// other immediate is 32 bits (sign-extended by 64-bit ops, raw 32-bit pattern
/// for `*32`/`stw`/`hor64`), and memory displacements are signed 16 bits.
fn check_insn_imms(mnemonic: &str, ops: &[&str], env: &BTreeMap<String, i64>) -> Option<String> {
    let m = mnemonic.to_ascii_lowercase();
    if m == "lddw" || classify_insn(&m) == InsnEffect::Unknown {
        return None;
    }
    let label_idx = if m == "ja" || m == "call" {
        Some(0)
    } else if is_cond_branch(&m) {
        Some(2)
    } else {
        None
    };
    // 32-bit operations, `stw`, and `hor64` take any 32-bit pattern.
    let max = if m.ends_with("32") || m == "stw" || m == "hor64" {
        i64::from(u32::MAX)
    } else {
        i64::from(i32::MAX)
    };
    ops.iter().enumerate().find_map(|(i, op)| {
        let op = op.trim();
        if Some(i) == label_idx || parse_reg(op).is_some() {
            return None;
        }
        // `[rN + disp]`: displacements are signed 16-bit and wrap silently.
        if let Some(inner) = op.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let (base_tok, disp) = split_mem_base(inner.trim());
            parse_reg(base_tok)?;
            let disp = disp.trim();
            let v = if disp.is_empty() {
                0
            } else {
                eval_const_i64(&format!("0 {disp}"), env)?
            };
            return (!(i64::from(i16::MIN)..=i64::from(i16::MAX)).contains(&v)).then(|| {
                format!(
                    "memory offset in `{op}` ({v}) does not fit the 16-bit displacement of `{mnemonic}` (the assembler would wrap it) — compute the pointer with `add64`"
                )
            });
        }
        let v = eval_const_i64(op, env)?;
        if (i64::from(i32::MIN)..=max).contains(&v) {
            return None;
        }
        if v > i64::from(i32::MAX) && v <= i64::from(u32::MAX) {
            let signed = v as i32;
            Some(format!(
                "immediate `{op}` ({v:#x}) does not fit the 32-bit operand of `{mnemonic}` (the assembler would sign-extend it to {signed}) — load it with `lddw` into a register, or write `{signed}` if you meant that negative number"
            ))
        } else {
            Some(format!(
                "immediate `{op}` ({v:#x}) does not fit the 32-bit operand of `{mnemonic}` (the assembler would truncate it) — load it with `lddw` into a register"
            ))
        }
    })
}

/// Classify a primitive sBPF instruction's write behavior on operand 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsnEffect {
    /// Writes operand 0 without reading it (e.g. `mov64`, `ldxdw`, `lddw`).
    WriteDst,
    /// Reads and writes operand 0 (e.g. `add64`, `sub64`, `neg64`).
    ReadWriteDst,
    /// Reads all operands, writes no register (stores, branches).
    ReadOnly,
    /// `call` / `callx`: clobbers `r0..r5`.
    Call,
    /// `exit` / `return`.
    Exit,
    /// Unknown mnemonic (not a primitive instruction).
    Unknown,
}

pub fn classify_insn(mnemonic: &str) -> InsnEffect {
    let m = mnemonic.to_ascii_lowercase();
    if m == "exit" || m == "return" {
        InsnEffect::Exit
    } else if m == "call" || m == "callx" {
        InsnEffect::Call
    } else if m == "ja" || is_cond_branch(&m) || is_store(&m) {
        InsnEffect::ReadOnly
    } else if is_pure_write_dst(&m) {
        InsnEffect::WriteDst
    } else if is_rmw_dst(&m) {
        InsnEffect::ReadWriteDst
    } else {
        InsnEffect::Unknown
    }
}

fn is_store(m: &str) -> bool {
    matches!(
        m,
        "stb" | "sth" | "stw" | "stdw" | "stxb" | "stxh" | "stxw" | "stxdw"
    )
}

pub fn is_cond_branch(m: &str) -> bool {
    matches!(
        m,
        "jeq"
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
    )
}

fn is_pure_write_dst(m: &str) -> bool {
    matches!(
        m,
        "mov"
            | "mov32"
            | "mov64"
            | "lddw"
            | "ldxb"
            | "ldxh"
            | "ldxw"
            | "ldxdw"
            | "ldabsb"
            | "ldabsh"
            | "ldabsw"
            | "ldabsdw"
            | "ldindb"
            | "ldindh"
            | "ldindw"
            | "ldinddw"
    )
}

fn is_rmw_dst(m: &str) -> bool {
    matches!(
        m,
        "add"
            | "add32"
            | "add64"
            | "sub"
            | "sub32"
            | "sub64"
            | "mul"
            | "mul32"
            | "mul64"
            | "lmul"
            | "lmul32"
            | "lmul64"
            | "uhmul64"
            | "shmul64"
            | "div"
            | "div32"
            | "div64"
            | "udiv"
            | "udiv32"
            | "udiv64"
            | "sdiv"
            | "sdiv32"
            | "sdiv64"
            | "mod"
            | "mod32"
            | "mod64"
            | "urem"
            | "urem32"
            | "urem64"
            | "srem"
            | "srem32"
            | "srem64"
            | "smod"
            | "smod32"
            | "smod64"
            | "or"
            | "or32"
            | "or64"
            | "and"
            | "and32"
            | "and64"
            | "xor"
            | "xor32"
            | "xor64"
            | "lsh"
            | "lsh32"
            | "lsh64"
            | "rsh"
            | "rsh32"
            | "rsh64"
            | "arsh"
            | "arsh32"
            | "arsh64"
            | "neg"
            | "neg32"
            | "neg64"
            | "be16"
            | "be32"
            | "be64"
            | "le16"
            | "le32"
            | "le64"
            | "bswap16"
            | "bswap32"
            | "bswap64"
            | "hor64"
    )
}

/// Parse `r0`..`r10` into its register number (exact spelling; rejects `r01`, `r+1`, etc.).
pub fn parse_reg(tok: &str) -> Option<u8> {
    match tok {
        "r0" => Some(0),
        "r1" => Some(1),
        "r2" => Some(2),
        "r3" => Some(3),
        "r4" => Some(4),
        "r5" => Some(5),
        "r6" => Some(6),
        "r7" => Some(7),
        "r8" => Some(8),
        "r9" => Some(9),
        "r10" => Some(10),
        _ => None,
    }
}

/// Evaluate a constant integer expression (used for `.if` inside macros).
fn eval_const_i64(expr: &str, defines: &BTreeMap<String, i64>) -> Option<i64> {
    let mut p = ConstExprParser {
        src: expr.as_bytes(),
        pos: 0,
        defines,
    };
    let val = p.parse_or_or()?;
    p.skip_ws();
    (p.pos == p.src.len()).then_some(val)
}

struct ConstExprParser<'a> {
    src: &'a [u8],
    pos: usize,
    defines: &'a BTreeMap<String, i64>,
}

impl ConstExprParser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn eat(&mut self, pat: &[u8]) -> bool {
        self.skip_ws();
        if self.src[self.pos..].starts_with(pat) {
            self.pos += pat.len();
            true
        } else {
            false
        }
    }

    /// Eat operator `c` unless it is doubled (`|` but not `||`).
    fn eat_single(&mut self, c: u8) -> bool {
        self.skip_ws();
        let found = self.src.get(self.pos) == Some(&c) && self.src.get(self.pos + 1) != Some(&c);
        self.pos += usize::from(found);
        found
    }

    fn parse_or_or(&mut self) -> Option<i64> {
        let mut lhs = self.parse_and_and()?;
        while self.eat(b"||") {
            let rhs = self.parse_and_and()?;
            lhs = i64::from(lhs != 0 || rhs != 0);
        }
        Some(lhs)
    }

    fn parse_and_and(&mut self) -> Option<i64> {
        let mut lhs = self.parse_bit_or()?;
        while self.eat(b"&&") {
            let rhs = self.parse_bit_or()?;
            lhs = i64::from(lhs != 0 && rhs != 0);
        }
        Some(lhs)
    }

    fn parse_bit_or(&mut self) -> Option<i64> {
        let mut lhs = self.parse_bit_xor()?;
        while self.eat_single(b'|') {
            lhs |= self.parse_bit_xor()?;
        }
        Some(lhs)
    }

    fn parse_bit_xor(&mut self) -> Option<i64> {
        let mut lhs = self.parse_bit_and()?;
        while self.eat(b"^") {
            lhs ^= self.parse_bit_and()?;
        }
        Some(lhs)
    }

    fn parse_bit_and(&mut self) -> Option<i64> {
        let mut lhs = self.parse_eq()?;
        while self.eat_single(b'&') {
            lhs &= self.parse_eq()?;
        }
        Some(lhs)
    }

    fn parse_eq(&mut self) -> Option<i64> {
        let mut lhs = self.parse_rel()?;
        loop {
            if self.eat(b"==") {
                let rhs = self.parse_rel()?;
                lhs = i64::from(lhs == rhs);
            } else if self.eat(b"!=") {
                let rhs = self.parse_rel()?;
                lhs = i64::from(lhs != rhs);
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_rel(&mut self) -> Option<i64> {
        let mut lhs = self.parse_shift()?;
        loop {
            if self.eat(b"<=") {
                let rhs = self.parse_shift()?;
                lhs = i64::from(lhs <= rhs);
            } else if self.eat(b">=") {
                let rhs = self.parse_shift()?;
                lhs = i64::from(lhs >= rhs);
            } else if self.eat_single(b'<') {
                let rhs = self.parse_shift()?;
                lhs = i64::from(lhs < rhs);
            } else if self.eat_single(b'>') {
                let rhs = self.parse_shift()?;
                lhs = i64::from(lhs > rhs);
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_shift(&mut self) -> Option<i64> {
        let mut lhs = self.parse_add()?;
        loop {
            if self.eat(b"<<") {
                let rhs = self.parse_add()?;
                lhs = lhs.wrapping_shl(rhs as u32);
            } else if self.eat(b">>") {
                let rhs = self.parse_add()?;
                lhs = lhs.wrapping_shr(rhs as u32);
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<i64> {
        let mut lhs = self.parse_mul()?;
        loop {
            if self.eat(b"+") {
                lhs = lhs.wrapping_add(self.parse_mul()?);
            } else if self.eat(b"-") {
                lhs = lhs.wrapping_sub(self.parse_mul()?);
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<i64> {
        let mut lhs = self.parse_unary()?;
        loop {
            if self.eat(b"*") {
                lhs = lhs.wrapping_mul(self.parse_unary()?);
            } else if self.eat(b"/") {
                let rhs = self.parse_unary()?;
                lhs = lhs.checked_div(rhs)?;
            } else if self.eat(b"%") {
                let rhs = self.parse_unary()?;
                lhs = lhs.checked_rem(rhs)?;
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<i64> {
        if self.eat(b"-") {
            return Some(self.parse_unary()?.wrapping_neg());
        }
        if self.eat(b"+") {
            return self.parse_unary();
        }
        if self.eat(b"!") {
            return Some(i64::from(self.parse_unary()? == 0));
        }
        if self.eat(b"~") {
            return Some(!self.parse_unary()?);
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Option<i64> {
        if self.eat(b"(") {
            let v = self.parse_or_or()?;
            return self.eat(b")").then_some(v);
        }
        self.skip_ws();
        let start = self.pos;
        while self
            .src
            .get(self.pos)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            self.pos += 1;
        }
        let tok = std::str::from_utf8(&self.src[start..self.pos]).ok()?;
        if tok.is_empty() {
            return None;
        }
        if tok.starts_with(|c: char| c.is_ascii_digit()) {
            let clean = tok.replace('_', "");
            let parsed = if let Some(hex) = clean
                .strip_prefix("0x")
                .or_else(|| clean.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16).ok()
            } else if let Some(bin) = clean
                .strip_prefix("0b")
                .or_else(|| clean.strip_prefix("0B"))
            {
                u64::from_str_radix(bin, 2).ok()
            } else {
                clean.parse::<u64>().ok()
            };
            parsed.map(|v| v as i64)
        } else {
            self.defines.get(tok).copied()
        }
    }
}

fn parse_macro_header(rest: &str) -> Option<MacroDef> {
    let (name, param_str) = split_mnemonic(rest.trim());
    if !is_plain_ident(name) {
        return None;
    }
    let mut params = Vec::new();
    for raw in param_str.split(',') {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        let (pname, is_vararg) = if let Some(base) = p.strip_suffix(":vararg") {
            (base.trim(), true)
        } else {
            (p, false)
        };
        if is_plain_ident(pname) {
            params.push(MacroParam {
                name: pname.to_string(),
                is_vararg,
            });
        }
    }
    Some(MacroDef {
        name: name.to_string(),
        params,
        body: Vec::new(),
    })
}

pub fn split_mnemonic(code: &str) -> (&str, &str) {
    match code.find(char::is_whitespace) {
        Some(i) => (&code[..i], code[i..].trim_start()),
        None => (code, ""),
    }
}

/// Split comma-separated operands, respecting `[...]` brackets and `"..."` strings.
pub fn split_operands(rest: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    for (i, c) in rest.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&rest[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = &rest[start..];
    if !last.trim().is_empty() || !out.is_empty() {
        out.push(last);
    }
    out
}

pub fn strip_keyword<'a>(code: &'a str, kw: &str) -> Option<&'a str> {
    let rest = code.strip_prefix(kw)?;
    rest.starts_with(char::is_whitespace)
        .then(|| rest.trim_start())
}

/// Match a directive keyword whether followed by whitespace+args or standing bare.
pub fn match_directive<'a>(code: &'a str, kw: &str) -> Option<&'a str> {
    let rest = code.strip_prefix(kw)?;
    if rest.is_empty() {
        Some("")
    } else if rest.starts_with(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

pub fn is_plain_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
