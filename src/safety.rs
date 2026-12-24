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

use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
}

impl MacroTable {
    /// Parse macro definitions and symbol names from an assembly source string.
    pub fn ingest(&mut self, src: &str) {
        let mut cur: Option<MacroDef> = None;
        for line in src.lines() {
            let code = strip_comment(line).trim();
            if code.is_empty() {
                continue;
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
                if let Some(rest) = strip_keyword(code, ".equ") {
                    let sym = rest.split(',').next().unwrap_or("").trim();
                    if is_plain_ident(sym) {
                        self.symbols.insert(sym.to_string());
                    }
                } else if let Some(rest) = strip_keyword(code, "STD_STACK_ALLOC") {
                    let sym = rest.split(',').next().unwrap_or("").trim();
                    if is_plain_ident(sym) {
                        self.symbols.insert(sym.to_string());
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
                let sym = rest.split(',').next().unwrap_or("").trim();
                if is_plain_ident(sym) {
                    self.symbols.insert(sym.to_string());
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

    if seq.is_empty() {
        return Ok(MacroCallEffect::default());
    }

    // Build label -> instruction index map.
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
                let folded = fold_param_branch(*op, lhs, rhs);
                match folded {
                    Some(true) => {
                        if let Some(t) = target_idx {
                            succs[i].push(t);
                        }
                    }
                    Some(false) => {
                        succs[i].push(i + 1);
                    }
                    None => {
                        succs[i].push(i + 1);
                        if let Some(t) = target_idx {
                            succs[i].push(t);
                        }
                    }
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
    let init_state = AbstractState::entry();
    let mut in_states: Vec<Option<AbstractState>> = vec![None; n + 1];
    let mut worklist = VecDeque::new();
    in_states[0] = Some(init_state);
    worklist.push_back(0usize);

    // Track per-instruction visit count to guarantee termination even on loops.
    let mut visits = vec![0u8; n + 1];
    let mut tracker = StepTracker {
        at,
        display_name,
        clobbered_on_fallthrough: 0,
        written_output_params: BTreeMap::new(),
        written_scratch_params: BTreeMap::new(),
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
        if visits[pc] >= 4 {
            continue;
        }
        visits[pc] += 1;

        let mut state = in_states[pc].clone().unwrap();
        let insn = &insns[pc];

        // Check aliasing hazards on this reachable instruction.
        tracker.check_and_step(insn, &mut state, reaches_exit[pc])?;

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

    let StepTracker {
        clobbered_on_fallthrough,
        written_output_params,
        written_scratch_params,
        ..
    } = tracker;

    let Some(exit_state) = fallthrough_exit_state else {
        return Ok(MacroCallEffect {
            clobbered_mask: clobbered_on_fallthrough,
            written_output_params,
            written_scratch_params,
        });
    };

    // Hazard 3: check that no non-scratch output parameter written by this
    // macro was subsequently clobbered by a different origin before returning.
    for (&p_idx, &reg) in &written_output_params {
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
    let mut final_clobbered = clobbered_on_fallthrough;
    for (&p_idx, &reg) in &written_output_params {
        if let RegVal::Owned {
            origin: Origin::Param { idx, .. },
            ..
        } = &exit_state.regs[reg as usize]
            && *idx == p_idx
        {
            final_clobbered &= !(1u16 << reg);
        }
    }

    Ok(MacroCallEffect {
        clobbered_mask: final_clobbered,
        written_output_params,
        written_scratch_params,
    })
}

struct StepTracker<'a> {
    at: &'a str,
    display_name: &'a str,
    clobbered_on_fallthrough: u16,
    written_output_params: BTreeMap<usize, u8>,
    written_scratch_params: BTreeMap<usize, u8>,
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
                    if ra.reg() == rb.reg() && ra.origin != rb.origin {
                        let r = ra.reg();
                        let reg_val = &state.regs[r as usize];
                        // If at least one operand is hardcoded/scratch OR the register
                        // was written inside this macro (not untouched CallerInput),
                        // collapsing two distinct template operands onto the same
                        // register is a bug (e.g. `jne r0, \tmp` with `\tmp = r0`).
                        let involves_internal = matches!(ra.origin, Origin::Hardcoded(_))
                            || matches!(rb.origin, Origin::Hardcoded(_))
                            || ra.origin.is_scratch()
                            || rb.origin.is_scratch()
                            || !matches!(reg_val, RegVal::CallerInput);
                        if involves_internal {
                            return Err(format!(
                                "{at}: macro `{display_name}` register aliasing hazard: {} and {} both resolve to r{r}",
                                ra.origin.describe(),
                                rb.origin.describe()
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
                RegVal::CallClobbered => match &read.origin {
                    Origin::Param { name, .. } => {
                        return Err(format!(
                            "{at}: macro `{display_name}` argument `\\{name}` (r{r}) is clobbered by a call before being read"
                        ));
                    }
                    Origin::Hardcoded(_) => {}
                },
                RegVal::Owned { origin, .. } => {
                    if *origin != read.origin {
                        match (&read.origin, origin) {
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
                        // Consumed by its expected reader!
                        state.regs[r as usize] = RegVal::Owned {
                            origin: origin.clone(),
                            unread: false,
                        };
                    }
                }
                RegVal::Conflict(other) => {
                    if let Origin::Param { name, .. } = &read.origin {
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
                // `call` consumes r1..r5 as syscall/function arguments, then clobbers r0..r5.
                for r in 0..6u8 {
                    if on_fallthrough {
                        self.clobbered_on_fallthrough |= 1u16 << r;
                    }
                    state.regs[r as usize] = RegVal::CallClobbered;
                }
            }
            _ => {
                if let Some(write) = &insn.write {
                    let r = write.reg();
                    if r < 10 {
                        // Hazard 2b: overwriting an unread value produced by a DIFFERENT
                        // origin inside this macro (e.g. `ldxdw r0, ...; ldxdw \tmp, ...`
                        // when `\tmp == r0`, or `ldxdw \dst, ...; ldxdw \tmp, ...` when
                        // `\dst == \tmp`, or `mov64 \hi, r1; mov64 \lo, r2` when `\hi == \lo`).
                        if let RegVal::Owned {
                            origin: prev,
                            unread: true,
                        } = &state.regs[r as usize]
                            && *prev != write.origin
                        {
                            return Err(format!(
                                "{at}: macro `{display_name}` register aliasing hazard: {} overwrites {} on r{r}",
                                write.origin.describe(),
                                prev.describe()
                            ));
                        }

                        if on_fallthrough {
                            self.clobbered_on_fallthrough |= 1u16 << r;
                            if let Origin::Param { idx, name, .. } = &write.origin {
                                if is_scratch_param_name(name) {
                                    self.written_scratch_params.insert(*idx, r);
                                } else {
                                    self.written_output_params.insert(*idx, r);
                                }
                            }
                        }

                        state.regs[r as usize] = RegVal::Owned {
                            origin: write.origin.clone(),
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
pub fn is_scratch_param_name(name: &str) -> bool {
    matches!(name, "tmp" | "t0" | "t1" | "t2" | "t3" | "scratch")
        || name.starts_with("tmp_")
        || name.starts_with("scratch_")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    Hardcoded(u8),
    Param { idx: usize, name: String, reg: u8 },
}

impl Origin {
    fn describe(&self) -> String {
        match self {
            Origin::Hardcoded(r) => format!("internal register r{r}"),
            Origin::Param { name, reg, .. } => format!("argument `\\{name}` (r{reg})"),
        }
    }

    fn is_scratch(&self) -> bool {
        match self {
            Origin::Param { name, .. } => is_scratch_param_name(name),
            Origin::Hardcoded(_) => false,
        }
    }
}

#[derive(Debug, Clone)]
struct RegUse {
    origin: Origin,
}

impl RegUse {
    fn reg(&self) -> u8 {
        match &self.origin {
            Origin::Hardcoded(r) => *r,
            Origin::Param { reg, .. } => *reg,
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
}

impl AbstractState {
    fn entry() -> Self {
        Self {
            regs: std::array::from_fn(|_| RegVal::CallerInput),
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut out = self.clone();
        for i in 0..10 {
            out.regs[i] = join_reg_val(&self.regs[i], &other.regs[i]);
        }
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
        // One branch leaves an input param untouched while another updates that
        // same param (e.g. `STD_MIN dst, rhs` conditionally writes `\dst`).
        (
            RegVal::CallerInput,
            RegVal::Owned {
                origin: o @ Origin::Param { .. },
                ..
            },
        )
        | (
            RegVal::Owned {
                origin: o @ Origin::Param { .. },
                ..
            },
            RegVal::CallerInput,
        ) => RegVal::Owned {
            origin: o.clone(),
            unread: false,
        },
        // One branch skips an internal write to a hardcoded scratch reg while
        // another writes it (e.g. `STD_MUL_DIV` loop entry).
        (
            RegVal::CallerInput,
            RegVal::Owned {
                origin: o @ Origin::Hardcoded(_),
                ..
            },
        )
        | (
            RegVal::Owned {
                origin: o @ Origin::Hardcoded(_),
                ..
            },
            RegVal::CallerInput,
        ) => RegVal::Owned {
            origin: o.clone(),
            unread: false,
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
        lhs: Option<RegUse>,
        rhs: Option<RegUse>,
        target: String,
    },
}

#[derive(Debug, Clone)]
struct ExpandedInsn {
    kind: InsnKind,
    reads: Vec<RegUse>,
    write: Option<RegUse>,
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
                    let origin = parse_reg(&trimmed).and_then(|r| {
                        (r < 10).then(|| Origin::Param {
                            idx: i + off,
                            name: param.name.clone(),
                            reg: r,
                        })
                    });
                    (trimmed, origin)
                })
                .collect();
            map.insert(param.name.clone(), BoundArg::Vararg(items));
        } else {
            let trimmed = args.get(i).map(|s| s.trim()).unwrap_or("").to_string();
            let origin = parse_reg(&trimmed).and_then(|r| {
                (r < 10).then(|| Origin::Param {
                    idx: i,
                    name: param.name.clone(),
                    reg: r,
                })
            });
            map.insert(
                param.name.clone(),
                BoundArg::Single {
                    text: trimmed,
                    origin,
                },
            );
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

    let mut i = 0;
    while i < def.body.len() {
        let code = strip_comment(&def.body[i]).trim();
        if code.is_empty() {
            i += 1;
            continue;
        }
        // Handle `.irp var, \vararg ... .endr`
        if let Some(rest) = strip_keyword(code, ".irp") {
            let mut end = i + 1;
            let mut nest = 1usize;
            while end < def.body.len() {
                let inner = strip_comment(&def.body[end]).trim();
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
                                let o = parse_reg(&s)
                                    .and_then(|r| (r < 10).then_some(Origin::Hardcoded(r)));
                                (s, o)
                            })
                            .collect()
                    };
                let irp_body = &def.body[i + 1..end.min(def.body.len())];
                for (val_text, val_origin) in items {
                    let mut inner_bindings = bindings.clone();
                    inner_bindings.insert(
                        var.to_string(),
                        BoundArg::Single {
                            text: val_text,
                            origin: val_origin,
                        },
                    );
                    for body_line in irp_body {
                        expand_one_line(
                            table,
                            body_line,
                            &inner_bindings,
                            &suffix,
                            out,
                            counter,
                            depth,
                        );
                    }
                }
            }
            i = end + 1;
            continue;
        }

        expand_one_line(table, &def.body[i], bindings, &suffix, out, counter, depth);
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
    let code = strip_comment(line).trim();
    if code.is_empty() || code.starts_with('.') {
        return;
    }

    // Label line
    if let Some(lbl) = code.strip_suffix(':') {
        let substituted = subst_text(lbl.trim(), bindings, suffix);
        out.push(SeqItem::Label(substituted));
        return;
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
                        items.extend(v.clone());
                        continue;
                    }
                    let (text, origin) = eval_arg_provenance(t, bindings, suffix);
                    items.push((text, origin));
                }
                child_bindings.insert(param.name.clone(), BoundArg::Vararg(items));
            } else {
                let raw = raw_args.get(p_idx).map(|s| s.trim()).unwrap_or("");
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
    if let Some(pname) = trimmed.strip_prefix('\\')
        && is_plain_ident(pname)
        && let Some(BoundArg::Single { text, origin }) = bindings.get(pname)
    {
        return (text.clone(), origin.clone());
    }
    let text = subst_text(trimmed, bindings, suffix);
    let origin = parse_reg(&text).and_then(|r| (r < 10).then_some(Origin::Hardcoded(r)));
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

    if m == "exit" || m == "return" {
        return Some(ExpandedInsn {
            kind: InsnKind::Exit,
            reads: Vec::new(),
            write: None,
        });
    }
    if m == "call" {
        return Some(ExpandedInsn {
            kind: InsnKind::Call,
            reads: Vec::new(),
            write: None,
        });
    }
    if m == "callx" {
        let mut reads = Vec::new();
        if let Some(op) = ops.first()
            && let Some(u) = extract_reg_use(op, bindings, suffix)
        {
            reads.push(u);
        }
        return Some(ExpandedInsn {
            kind: InsnKind::Call,
            reads,
            write: None,
        });
    }
    if m == "ja" {
        let target = ops
            .first()
            .map(|s| subst_text(s.trim(), bindings, suffix))
            .unwrap_or_default();
        return Some(ExpandedInsn {
            kind: InsnKind::Jump(target),
            reads: Vec::new(),
            write: None,
        });
    }
    if is_cond_branch(&m) {
        let lhs = ops
            .first()
            .and_then(|s| extract_reg_use(s, bindings, suffix));
        let rhs = ops
            .get(1)
            .and_then(|s| extract_reg_use(s, bindings, suffix));
        let target = ops
            .get(2)
            .map(|s| subst_text(s.trim(), bindings, suffix))
            .unwrap_or_default();
        let mut reads = Vec::new();
        if let Some(u) = &lhs {
            reads.push(u.clone());
        }
        if let Some(u) = &rhs {
            reads.push(u.clone());
        }
        let op = match m.as_str() {
            "jeq" | "jeq32" => BranchOp::Jeq,
            "jne" | "jne32" => BranchOp::Jne,
            _ => BranchOp::Other,
        };
        return Some(ExpandedInsn {
            kind: InsnKind::CondJump {
                op,
                lhs,
                rhs,
                target,
            },
            reads,
            write: None,
        });
    }
    if is_store(&m) {
        let mut reads = Vec::new();
        for op in &ops {
            reads.extend(extract_all_reg_uses(op, bindings, suffix));
        }
        return Some(ExpandedInsn {
            kind: InsnKind::Normal,
            reads,
            write: None,
        });
    }
    if is_pure_write_dst(&m) {
        let write = ops
            .first()
            .and_then(|s| extract_reg_use(s, bindings, suffix));
        let mut reads = Vec::new();
        for op in ops.iter().skip(1) {
            reads.extend(extract_all_reg_uses(op, bindings, suffix));
        }
        return Some(ExpandedInsn {
            kind: InsnKind::Normal,
            reads,
            write,
        });
    }
    if is_rmw_dst(&m) {
        let dst = ops
            .first()
            .and_then(|s| extract_reg_use(s, bindings, suffix));
        let mut reads = Vec::new();
        if let Some(u) = &dst {
            reads.push(u.clone());
        }
        for op in ops.iter().skip(1) {
            reads.extend(extract_all_reg_uses(op, bindings, suffix));
        }
        return Some(ExpandedInsn {
            kind: InsnKind::Normal,
            reads,
            write: dst,
        });
    }
    None
}

fn fold_param_branch(op: BranchOp, lhs: &Option<RegUse>, rhs: &Option<RegUse>) -> Option<bool> {
    let (Some(a), Some(b)) = (lhs, rhs) else {
        return None;
    };
    // Only constant-fold when BOTH operands are distinct caller parameters
    // resolving to the same physical register (e.g. `STD_CHECKED_MUL r6, r6`).
    if matches!(a.origin, Origin::Param { .. })
        && matches!(b.origin, Origin::Param { .. })
        && a.reg() == b.reg()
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
) -> Option<RegUse> {
    let (_, origin) = eval_arg_provenance(op, bindings, suffix);
    origin.map(|o| RegUse { origin: o })
}

fn extract_all_reg_uses(
    op: &str,
    bindings: &BTreeMap<String, BoundArg>,
    suffix: &str,
) -> Vec<RegUse> {
    let trimmed = op.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        // Memory operand `[base + disp]`: extract any register token inside.
        let mut out = Vec::new();
        for tok in split_expr_tokens(inner) {
            if let Some(u) = extract_reg_use(tok, bindings, suffix) {
                out.push(u);
            }
        }
        return out;
    }
    extract_reg_use(trimmed, bindings, suffix)
        .into_iter()
        .collect()
}

fn split_expr_tokens(expr: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in expr.char_indices() {
        let is_tok = c.is_ascii_alphanumeric() || c == '_' || c == '\\';
        if is_tok {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            out.push(&expr[s..i]);
        }
    }
    if let Some(s) = start {
        out.push(&expr[s..]);
    }
    out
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

pub fn is_store(m: &str) -> bool {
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

pub fn is_pure_write_dst(m: &str) -> bool {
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

pub fn is_rmw_dst(m: &str) -> bool {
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
            | "hor64"
    )
}

/// Parse `r0`..`r10` into its register number.
pub fn parse_reg(tok: &str) -> Option<u8> {
    let rest = tok.strip_prefix('r')?;
    let n: u8 = rest.parse().ok()?;
    (n <= 10).then_some(n)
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
pub fn split_operands(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    for c in rest.chars() {
        if in_str {
            cur.push(c);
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
            '"' => {
                in_str = true;
                cur.push(c);
            }
            '[' => {
                depth += 1;
                cur.push(c);
            }
            ']' => {
                depth = depth.saturating_sub(1);
                cur.push(c);
            }
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(cur);
    }
    out
}

fn strip_keyword<'a>(code: &'a str, kw: &str) -> Option<&'a str> {
    let rest = code.strip_prefix(kw)?;
    rest.starts_with(char::is_whitespace)
        .then(|| rest.trim_start())
}

fn is_plain_ident(s: &str) -> bool {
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
