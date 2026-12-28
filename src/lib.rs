//! `.use` for sBPF assembly: a source-to-source pass that runs before `sbpf`.
//!
//! `.use std.cpi` resolves `std/cpi.s` on a search path, expands it exactly
//! once (a doubled `.include` hard-errors with `DuplicateMacroDef` upstream),
//! and recurses. Output is a flat `.s` file the assembler already understands
//! — no fork of the sbpf parser.
//!
//! `.use std.cpi : STD_SYS_TRANSFER` emits only that definition and whatever it
//! reaches, transitively and across modules. `.use std.cpi` with no list emits
//! the module whole.
//!
//! Config symbols (`SBPF_VERSION`, `ABI`) come from `unprotected-std.toml` (with
//! `SBPF_VERSION` overridden by `-a`/`--arch`) and are emitted as `.equ` and
//! substituted into `.if`
//! conditions, because the upstream `.if` evaluator takes number literals only.

#[cfg(kani)]
mod kani_proofs;
mod lower;
mod safety;

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::PathBuf,
    sync::OnceLock,
};

/// ponytail: errors are strings — the only consumer prints them. Swap for a
/// typed enum when something needs to match on the variant.
pub type Result<T> = std::result::Result<T, String>;

/// Expand every `.use` in `src`, lower Phase 1/2 naming directives, and run
/// static register safety + macro aliasing checks.
///
/// `load` maps a module path (`"std.cpi"`) to its source. `defines` are
/// emitted as `.equ` and substituted into `.if` conditions.
pub fn expand(
    src: &str,
    load: &dyn Fn(&str) -> Result<String>,
    defines: &BTreeMap<String, i64>,
) -> Result<String> {
    // Collect imported macros/symbols from top-level `.use` directives so
    // lowering and static safety checks see all imported macros and constants
    // while reporting errors at exact `src` line numbers.
    let imported_prelude = collect_top_level_prelude(src, load, defines)?;
    let mut macro_table = safety::MacroTable::with_defines(defines);
    macro_table.ingest(&imported_prelude);
    macro_table.ingest(src);
    let lowered = lower::lower_and_check(src, &macro_table)?;
    safety::check_assembly(
        defines,
        &imported_prelude,
        &lowered.generated_prelude,
        &lowered.source,
        src,
    )?;

    let mut expander = Expander::new(load, defines);
    expander.emit_defines();
    let merged_source = if lowered.generated_prelude.is_empty() {
        lowered.source
    } else {
        inject_after_uses(&lowered.source, &lowered.generated_prelude)
    };
    expander.module(&merged_source, "<input>", "<input>", None, &BTreeSet::new())?;
    Ok(expander.out)
}

/// Output of [`expand_with_prelude`]: the program source with 1-to-1 line
/// numbers plus a generated `.include` prelude holding config defines and
/// expanded `.use` modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expanded {
    /// Program source with the first `.use` replaced by `.include "<prelude>"`
    /// and any further `.use` lines commented out, keeping line numbers intact.
    pub source: String,
    /// Config `.equ` defines and expanded `.use` modules. Empty when the source
    /// has no `.use` directives and references no config defines outside `.if`.
    pub prelude: String,
}

/// Expand every `.use` in `src` into a separate prelude referenced via a single
/// `.include`, lower Phase 1/2 naming directives 1-to-1, and run static
/// register safety + macro aliasing checks so `sbpf` diagnostics point at the
/// original source lines.
pub fn expand_with_prelude(
    src: &str,
    prelude_name: &str,
    load: &dyn Fn(&str) -> Result<String>,
    defines: &BTreeMap<String, i64>,
) -> Result<Expanded> {
    let extra: BTreeSet<String> = words(src).map(str::to_string).collect();
    let mut expander = Expander::new(load, defines);
    expander.emit_defines();
    expander.defined_by = exports(src)
        .into_iter()
        .map(|name| (name, "<input>".to_string()))
        .collect();

    let mut body = String::with_capacity(src.len());
    let mut current_section = ".text";
    let mut has_use = false;

    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if !is_use(trimmed) {
            if let Some(sec) = section_directive(trimmed) {
                current_section = sec;
            }
            body.push_str(&substitute(line, defines));
            body.push('\n');
            continue;
        }

        if has_use {
            body.push_str("# ");
            body.push_str(line);
            body.push('\n');
        } else {
            expander.active_section = current_section.to_string();
            body.push_str(&format!(".include \"{prelude_name}\"\n"));
            has_use = true;
        }

        let at = format!("<input>:{}", idx + 1);
        expander.expand_use(trimmed, &at, None, &extra, true)?;
    }

    // `expander.out` already begins with the emitted `.equ` config defines;
    // seeding `MacroTable` with `defines` again would mark every config define
    // as redefined (`ambiguous`).
    let mut macro_table = safety::MacroTable::default();
    macro_table.ingest(&expander.out);
    macro_table.ingest(&body);
    let lowered = lower::lower_and_check(&body, &macro_table)?;
    let mut body = lowered.source;
    expander.out.push_str(&lowered.generated_prelude);
    safety::check_assembly(defines, &expander.out, "", &body, src)?;

    if !has_use {
        let needs_prelude =
            !lowered.generated_prelude.is_empty() || words(&body).any(|w| defines.contains_key(w));
        if !needs_prelude {
            return Ok(Expanded {
                source: body,
                prelude: String::new(),
            });
        }
        body.insert_str(0, &format!(".include \"{prelude_name}\"\n"));
    }

    Ok(Expanded {
        source: body,
        prelude: expander.out,
    })
}

/// Insert synthesized helper macros right after the last top-level `.use`
/// line so flat `expand()` emits them after any imported `std.*` definitions.
fn inject_after_uses(src: &str, generated: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let insert_at = lines
        .iter()
        .rposition(|l| is_use(l.trim()))
        .map_or(0, |i| i + 1);
    let mut out = String::with_capacity(src.len() + generated.len() + 16);
    for (i, line) in lines.iter().enumerate() {
        if i == insert_at {
            out.push_str(generated);
        }
        out.push_str(line);
        out.push('\n');
    }
    if insert_at == lines.len() {
        out.push_str(generated);
    }
    out
}

fn collect_top_level_prelude(
    src: &str,
    load: &dyn Fn(&str) -> Result<String>,
    defines: &BTreeMap<String, i64>,
) -> Result<String> {
    let extra: BTreeSet<String> = words(src).map(str::to_string).collect();
    let mut expander = Expander::new(load, defines);
    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if is_use(trimmed) {
            let at = format!("<input>:{}", idx + 1);
            expander.expand_use(trimmed, &at, None, &extra, true)?;
        }
    }
    Ok(expander.out)
}

const BUILTIN_STD_MODULES: &[&str] = &[
    "std.input",
    "std.error",
    "std.assert",
    "std.ids",
    "std.struct",
    "std.mem",
    "std.math",
    "std.sysvar",
    "std.account",
    "std.cpi",
    "std.spl",
    "std.pda",
    "std.dispatch",
    "std.str",
    "std.stack",
    "std.log",
    "std.return_data",
    "std.hash",
];

/// The `std.*` module defining `sym`, for "not imported" hints.
fn find_builtin_module(sym: &str) -> Option<&'static str> {
    static INDEX: OnceLock<BTreeMap<String, &'static str>> = OnceLock::new();
    let index = INDEX.get_or_init(|| {
        let mut map = BTreeMap::new();
        for &module in BUILTIN_STD_MODULES {
            if let Some(src) = builtin(module) {
                let mut tbl = safety::MacroTable::default();
                tbl.ingest(src);
                for s in tbl.symbols {
                    map.entry(s).or_insert(module);
                }
            }
        }
        map
    });
    index.get(sym).copied()
}

/// Module loader: the filesystem first, then the compiled-in `std/`, so a
/// project vendors nothing but can still override `std/cpi.s` locally.
/// Only falls back to built-in modules when no local file exists; I/O errors
/// on an existing local file are surfaced.
pub fn modules(paths: Vec<PathBuf>) -> impl Fn(&str) -> Result<String> {
    move |module: &str| match read_fs_module(&paths, module)? {
        Some(src) => Ok(src),
        None => builtin(module)
            .map(str::to_string)
            .ok_or_else(|| not_found_error(&paths, module)),
    }
}

/// The standard library, baked into the binary.
pub fn builtin(module: &str) -> Option<&'static str> {
    Some(match module {
        "std.lib" => include_str!("../std/lib.s"),
        "std.input" => include_str!("../std/input.s"),
        "std.error" => include_str!("../std/error.s"),
        "std.assert" => include_str!("../std/assert.s"),
        "std.ids" => include_str!("../std/ids.s"),
        "std.struct" => include_str!("../std/struct.s"),
        "std.mem" => include_str!("../std/mem.s"),
        "std.math" => include_str!("../std/math.s"),
        "std.sysvar" => include_str!("../std/sysvar.s"),
        "std.account" => include_str!("../std/account.s"),
        "std.cpi" => include_str!("../std/cpi.s"),
        "std.spl" => include_str!("../std/spl.s"),
        "std.pda" => include_str!("../std/pda.s"),
        "std.dispatch" => include_str!("../std/dispatch.s"),
        "std.str" => include_str!("../std/str.s"),
        "std.stack" => include_str!("../std/stack.s"),
        "std.log" => include_str!("../std/log.s"),
        "std.return_data" => include_str!("../std/return_data.s"),
        "std.hash" => include_str!("../std/hash.s"),
        _ => return None,
    })
}

/// Resolve `std.cpi` to `<dir>/std/cpi.s`, first hit in `paths` wins.
pub fn fs_modules(paths: Vec<PathBuf>) -> impl Fn(&str) -> Result<String> {
    move |module: &str| {
        read_fs_module(&paths, module)?.ok_or_else(|| not_found_error(&paths, module))
    }
}

fn read_fs_module(paths: &[PathBuf], module: &str) -> Result<Option<String>> {
    let relative = format!("{}.s", module.replace('.', "/"));
    for dir in paths {
        let path = dir.join(&relative);
        match fs::read_to_string(&path) {
            Ok(text) => return Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Ok(None)
}

fn not_found_error(paths: &[PathBuf], module: &str) -> String {
    let relative = format!("{}.s", module.replace('.', "/"));
    let tried: Vec<String> = paths
        .iter()
        .map(|dir| dir.join(&relative).display().to_string())
        .collect();
    if tried.is_empty() {
        format!("module `{module}` not found")
    } else {
        format!("module `{module}` not found (tried {})", tried.join(", "))
    }
}

/// Parse a config file: `key = value` per line, `#` comments, `[section]`
/// headers skipped. Every key is a define — `sbpf_version = v3` becomes
/// `.equ SBPF_VERSION, 3`, `abi = 0` becomes `.equ ABI, 0`.
///
/// ponytail: hand-parsed instead of a toml+serde dep — the whole grammar is
/// `key = integer`. Swap in `toml` if a value ever needs to be a table.
pub fn parse_config(src: &str) -> Result<BTreeMap<String, i64>> {
    let mut defines = BTreeMap::new();
    for (n, line) in src.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("line {}: expected `key = value`", n + 1))?;
        let key = key.trim().to_ascii_uppercase();
        if !is_ident(&key) {
            return Err(format!("line {}: bad key `{key}`", n + 1));
        }
        let value = parse_value(value).map_err(|e| format!("line {}: {e}", n + 1))?;
        defines.insert(key, value);
    }
    Ok(defines)
}

/// `3`, `v3`, `"v3"`, `0x10`, `-1` — every spelling `--arch`, `-D` and a config
/// file plausibly use. Assembly sees a number either way.
pub fn parse_value(text: &str) -> Result<i64> {
    let text = text.trim().trim_matches('"');
    let text = text.strip_prefix('v').unwrap_or(text);
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map(|v| v as i64)
            .map_err(|_| format!("`{text}` is not an integer"))
    } else {
        text.parse::<i64>()
            .or_else(|_| text.parse::<u64>().map(|v| v as i64))
            .map_err(|_| format!("`{text}` is not an integer"))
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

struct Expander<'a> {
    load: &'a dyn Fn(&str) -> Result<String>,
    defines: &'a BTreeMap<String, i64>,
    /// Module -> definitions already written out.
    emitted: BTreeMap<String, BTreeSet<String>>,
    /// Module -> requested names already propagated through it (handles
    /// pass-through modules like `std.lib` that emit nothing themselves).
    requested: BTreeMap<String, BTreeSet<String>>,
    /// Modules already expanded whole (`want == None`).
    visited_all: BTreeSet<String>,
    /// Emitted symbol name -> owning module, to catch cross-module collisions.
    defined_by: BTreeMap<String, String>,
    /// Active assembler section in `out`.
    active_section: String,
    out: String,
}

impl<'a> Expander<'a> {
    fn new(load: &'a dyn Fn(&str) -> Result<String>, defines: &'a BTreeMap<String, i64>) -> Self {
        Self {
            load,
            defines,
            emitted: BTreeMap::new(),
            requested: BTreeMap::new(),
            visited_all: BTreeSet::new(),
            defined_by: BTreeMap::new(),
            active_section: ".text".to_string(),
            out: String::new(),
        }
    }

    fn emit_defines(&mut self) {
        for (name, value) in self.defines {
            self.out.push_str(&format!(".equ {name}, {value}\n"));
        }
    }

    /// Expand one module into `out`. `want` is the set of definitions to keep,
    /// `None` for all of them. `extra` are names the importers above still
    /// need, so a pruned module prunes its own `.use`s to match.
    fn module(
        &mut self,
        src: &str,
        origin: &str,
        module: &str,
        want: Option<&BTreeSet<String>>,
        extra: &BTreeSet<String>,
    ) -> Result<()> {
        if self.visited_all.contains(module) {
            return Ok(());
        }
        let items = split_items(src);
        let keep: BTreeSet<String> = match want {
            Some(want) => needed(&items, want),
            None => items
                .iter()
                .flat_map(|item| item.names.iter().cloned())
                .collect(),
        };
        let first = !self.emitted.contains_key(module);
        let done = self.emitted.entry(module.to_string()).or_default();
        let fresh: BTreeSet<String> = keep.difference(done).cloned().collect();
        done.extend(keep);

        match want {
            Some(want) => {
                let requested = self.requested.entry(module.to_string()).or_default();
                let nothing_new = want.is_subset(requested);
                requested.extend(want.iter().cloned());
                if !first && fresh.is_empty() && nothing_new {
                    return Ok(());
                }
            }
            None => {
                self.visited_all.insert(module.to_string());
            }
        }

        for name in &fresh {
            if let Some(prev) = self.defined_by.get(name)
                && prev != module
            {
                return Err(format!(
                    "{origin}: symbol `{name}` is already defined by `{prev}`"
                ));
            }
        }
        for name in &fresh {
            self.defined_by.insert(name.clone(), module.to_string());
        }

        let keeps = |item: &Item| {
            if item.names.is_empty() {
                first
            } else {
                item.names.iter().any(|n| fresh.contains(n))
            }
        };

        // Anything the kept code names, resolved or not — whatever this module
        // does not define, one of its `.use`s has to supply.
        let mut extra = extra.clone();
        extra.extend(
            items
                .iter()
                .filter(|item| keeps(item))
                .flat_map(|item| words(&item.text))
                .map(str::to_string),
        );

        for item in &items {
            let emit = keeps(item);
            if emit
                && let Some(sec) = &item.section
                && *sec != self.active_section
            {
                self.out.push_str(sec);
                self.out.push('\n');
                self.active_section.clone_from(sec);
            }
            for (n, line) in item.text.lines().enumerate() {
                let trimmed = line.trim();
                if !is_use(trimmed) {
                    if emit {
                        if let Some(sec) = section_directive(trimmed) {
                            self.active_section = sec.to_string();
                        }
                        self.out.push_str(&substitute(line, self.defines));
                        self.out.push('\n');
                    }
                    continue;
                }
                // A `.use` inside a dropped definition is dropped with it. One
                // in the preamble runs even on a repeat visit, because this
                // visit may need more from the child than the last one did.
                if !emit && !item.names.is_empty() {
                    continue;
                }

                let at = format!("{origin}:{}", item.start + n);
                self.expand_use(trimmed, &at, want, &extra, emit)?;
            }
        }
        Ok(())
    }

    fn expand_use(
        &mut self,
        trimmed: &str,
        at: &str,
        want: Option<&BTreeSet<String>>,
        extra: &BTreeSet<String>,
        emit: bool,
    ) -> Result<()> {
        let (child, imports) =
            parse_use(trimmed).ok_or_else(|| format!("{at}: malformed `.use`"))?;
        let path = module_path(child).ok_or_else(|| format!("{at}: bad module name `{child}`"))?;
        let source = (self.load)(child).map_err(|e| format!("{at}: {e}"))?;
        if let Some(names) = &imports {
            let exported = self.collect_exports(&source, &mut BTreeSet::from([child.to_string()]));
            for name in names {
                if !exported.contains(*name) {
                    return Err(format!("{at}: `{child}` does not define `{name}` ({path})"));
                }
            }
        }

        // Explicit import list: restrict to the listed names (plus their own
        // transitive dependencies inside `child`).
        // Unqualified `.use` inside a pruned module: forward the caller's
        // wanted names and referenced words so re-exports (like `std.lib`) and
        // transitive dependencies resolve.
        let child_want = match &imports {
            Some(names) => Some(names.iter().map(|s| (*s).to_string()).collect()),
            None => want.map(|w| {
                let mut child_w = extra.clone();
                child_w.extend(w.iter().cloned());
                child_w
            }),
        };
        let saved_section = self.active_section.clone();
        if emit {
            self.out.push_str(&format!("# --- .use {child} ({path})\n"));
        }
        self.module(&source, &path, child, child_want.as_ref(), extra)?;
        if self.active_section != saved_section {
            self.out.push_str(&saved_section);
            self.out.push('\n');
            self.active_section = saved_section;
        }
        Ok(())
    }

    /// Exports of `src` plus any symbols re-exported through its preamble
    /// `.use` directives (so `.use std.lib : STD_SYS_TRANSFER` works).
    /// `seen` holds the modules already visited, to stop on import cycles.
    fn collect_exports(&self, src: &str, seen: &mut BTreeSet<String>) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for item in split_items(src) {
            if !item.names.is_empty() {
                names.extend(item.names);
                continue;
            }
            for line in item.text.lines() {
                let trimmed = line.trim();
                if !is_use(trimmed) {
                    continue;
                }
                let Some((child, imports)) = parse_use(trimmed) else {
                    continue;
                };
                match imports {
                    Some(list) => names.extend(list.into_iter().map(str::to_string)),
                    None => {
                        if seen.insert(child.to_string())
                            && let Ok(child_src) = (self.load)(child)
                        {
                            names.extend(self.collect_exports(&child_src, seen));
                        }
                    }
                }
            }
        }
        names
    }
}

/// A definition (or `.if ... .endif` block / function body) with its leading
/// comment block, or — when `names` is empty — preamble lines (`.use`, file
/// header, loose directives).
struct Item {
    names: BTreeSet<String>,
    /// Active section directive for label/function items (e.g. `.text`, `.rodata`).
    section: Option<String>,
    text: String,
    /// 1-based line of `text`'s first line in the source, for error messages.
    start: usize,
}

impl Item {
    fn unnamed(text: String, start: usize) -> Self {
        Self {
            names: BTreeSet::new(),
            section: None,
            text,
            start,
        }
    }

    fn push_line(&mut self, line: &str) {
        self.text.push_str(line);
        self.text.push('\n');
    }
}

enum Def {
    Macro,
    Equ,
    Label,
}

/// Strip a `# ...`, `// ...` or `; ...` comment (the three forms the assembler
/// accepts) from a line, respecting double-quoted strings and the `;` inside
/// `[u8; N]` field types.
fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0usize;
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
        } else if c == '[' {
            depth += 1;
        } else if c == ']' {
            depth = depth.saturating_sub(1);
        } else if c == '#'
            || (c == ';' && depth == 0)
            || (c == '/' && line[i + 1..].starts_with('/'))
        {
            return &line[..i];
        }
    }
    line
}

fn section_directive(trimmed: &str) -> Option<&str> {
    let code = strip_comment(trimmed).trim();
    if matches!(code, ".text" | ".rodata" | ".data" | ".bss") || code.starts_with(".section") {
        Some(code)
    } else {
        None
    }
}

fn is_if_start(trimmed: &str) -> bool {
    let code = strip_comment(trimmed).trim();
    code.starts_with(".if")
        && code
            .as_bytes()
            .get(3)
            .is_some_and(|b| b.is_ascii_whitespace() || b.is_ascii_alphabetic())
}

fn is_endif(trimmed: &str) -> bool {
    strip_comment(trimmed).trim() == ".endif"
}

fn is_endm(trimmed: &str) -> bool {
    strip_comment(trimmed).trim() == ".endm"
}

fn is_globl(trimmed: &str) -> bool {
    let code = strip_comment(trimmed).trim();
    code.strip_prefix(".globl")
        .or_else(|| code.strip_prefix(".global"))
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

fn is_terminator(trimmed: &str) -> bool {
    let code = strip_comment(trimmed).trim();
    code == "exit" || code.starts_with("ja ") || code.starts_with("ja\t")
}

/// The definition a line opens, if it opens one.
fn def(trimmed: &str) -> Option<(String, Def)> {
    let code = strip_comment(trimmed).trim();
    let (name, kind) = if let Some(rest) = code
        .strip_prefix(".macro")
        .filter(|r| r.starts_with(char::is_whitespace))
    {
        (rest.split_whitespace().next()?, Def::Macro)
    } else if let Some(rest) = code
        .strip_prefix(".equ")
        .filter(|r| r.starts_with(char::is_whitespace))
    {
        (rest.split(',').next()?.trim(), Def::Equ)
    } else {
        (code.split_once(':')?.0.trim(), Def::Label)
    };
    is_ident(name).then(|| (name.to_string(), kind))
}

/// Cut a module into individually droppable pieces:
/// - `.macro ... .endm` is one item
/// - `.equ` is one item
/// - `.if ... .endif` (including nested `.if`s) is one item exporting every
///   definition inside it so guarded branches are never split
/// - a `.text` function label stays grouped with its internal sub-labels until
///   an explicit `.globl`, section switch, `.macro`, `.equ`, `.if`, or a label
///   following an `exit`/`ja` terminator
/// - section directives close open label items and record the active section
fn split_items(src: &str) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    let mut pending = String::new();
    let mut pending_start = 1;
    // The macro, `.if` block, or label body being collected. Macros and `.if`
    // blocks consume every line until they close, so past those two checks an
    // open item is always a label.
    let mut open: Option<Item> = None;
    let mut label_ended = false;
    let mut in_macro = false;
    let mut if_depth = 0usize;
    let mut cur_section = ".text";

    for (n, line) in src.lines().enumerate() {
        let trimmed = line.trim();

        if in_macro {
            open.as_mut().expect("a macro is open").push_line(line);
            if is_endm(trimmed) {
                items.extend(open.take());
                in_macro = false;
            }
            continue;
        }

        if if_depth > 0 {
            let item = open.as_mut().expect("an .if block is open");
            item.push_line(line);
            if let Some((name, _)) = def(trimmed) {
                item.names.insert(name);
            }
            if is_if_start(trimmed) {
                if_depth += 1;
            } else if is_endif(trimmed) {
                if_depth -= 1;
                if if_depth == 0 {
                    items.extend(open.take());
                }
            }
            continue;
        }

        if pending.is_empty() {
            pending_start = n + 1;
        }

        if is_if_start(trimmed) {
            items.extend(open.take());
            let mut item = Item::unnamed(std::mem::take(&mut pending), pending_start);
            item.push_line(line);
            open = Some(item);
            if_depth = 1;
            continue;
        }

        if let Some(sec) = section_directive(trimmed) {
            items.extend(open.take());
            cur_section = sec;
            let mut item = Item::unnamed(std::mem::take(&mut pending), pending_start);
            item.push_line(line);
            items.push(item);
            continue;
        }

        if is_globl(trimmed) {
            items.extend(open.take());
            pending.push_str(line);
            pending.push('\n');
            continue;
        }

        match (def(trimmed), open.as_mut()) {
            // Internal fallthrough label belonging to the currently open
            // `.text` function: keep it in the same item so pruning never
            // truncates a function body.
            (Some((name, Def::Label)), Some(item)) if cur_section == ".text" && !label_ended => {
                item.names.insert(name);
                item.push_line(line);
            }
            (Some((name, kind)), _) => {
                items.extend(open.take());
                let mut item = Item::unnamed(std::mem::take(&mut pending), pending_start);
                item.push_line(line);
                item.names.insert(name);
                match kind {
                    Def::Equ => items.push(item),
                    Def::Macro => {
                        open = Some(item);
                        in_macro = true;
                    }
                    Def::Label => {
                        item.section = Some(cur_section.to_string());
                        open = Some(item);
                        label_ended = false;
                    }
                }
            }
            (None, Some(item)) => {
                item.push_line(line);
                if !strip_comment(trimmed).trim().is_empty() {
                    label_ended = is_terminator(trimmed);
                }
            }
            // A comment waiting for the definition it documents — except a
            // `.use` or other directive, which stands alone and is never
            // dropped.
            (None, None) => {
                pending.push_str(line);
                pending.push('\n');
                if !strip_comment(trimmed).is_empty() {
                    items.push(Item::unnamed(std::mem::take(&mut pending), pending_start));
                }
            }
        }
    }
    items.extend(open);
    if !pending.is_empty() {
        items.push(Item::unnamed(pending, pending_start));
    }
    items
}

/// Identifiers a definition's *code* mentions. Comments are skipped, so a doc
/// line naming a macro does not drag it in.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(strip_comment)
        .flat_map(|code| code.split(|c: char| !(c.is_alphanumeric() || c == '_')))
        .filter(|word| is_ident(word))
}

/// `want` plus every definition in the same module it reaches — a macro is
/// dead weight without the `.equ`s and macros its body names.
///
/// ponytail: fixpoint over a Vec, O(items² · words). Modules are ~100 lines;
/// index by name if one ever isn't.
fn needed(items: &[Item], want: &BTreeSet<String>) -> BTreeSet<String> {
    let names: BTreeSet<&str> = items
        .iter()
        .flat_map(|i| i.names.iter().map(String::as_str))
        .collect();
    let mut keep: BTreeSet<String> = want
        .iter()
        .filter(|want| names.contains(want.as_str()))
        .cloned()
        .collect();
    // Selecting any name in a multi-name item (e.g. an `.if` block or a
    // function with internal labels) selects all names in that item.
    for item in items {
        if item.names.iter().any(|n| keep.contains(n)) {
            keep.extend(item.names.iter().cloned());
        }
    }
    loop {
        let mut grown: BTreeSet<String> = items
            .iter()
            .filter(|item| item.names.iter().any(|n| keep.contains(n)))
            .flat_map(|item| words(&item.text))
            .filter(|word| names.contains(word) && !keep.contains(*word))
            .map(str::to_string)
            .collect();
        for item in items {
            if item.names.iter().any(|n| grown.contains(n)) {
                for n in &item.names {
                    if !keep.contains(n) {
                        grown.insert(n.clone());
                    }
                }
            }
        }
        if grown.is_empty() {
            return keep;
        }
        keep.extend(grown);
    }
}

fn is_use(trimmed: &str) -> bool {
    trimmed
        .strip_prefix(".use")
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

/// Comma-separated entries, trimmed, with empty ones dropped.
fn split_list(list: &str) -> Vec<&str> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// `.use a.b : x, y` -> `("a.b", Some(["x", "y"]))`.
fn parse_use(trimmed: &str) -> Option<(&str, Option<Vec<&str>>)> {
    let rest = trimmed.strip_prefix(".use")?;
    let rest = strip_comment(rest);
    let (module, imports) = match rest.split_once(':') {
        Some((module, names)) => {
            let names = split_list(names);
            if names.is_empty() {
                return None;
            }
            (module, Some(names))
        }
        None => (rest, None),
    };
    let module = module.trim();
    (!module.is_empty()).then_some((module, imports))
}

/// `std.cpi` -> `std/cpi.s`.
fn module_path(module: &str) -> Option<String> {
    let ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_');
    module
        .split('.')
        .all(ok)
        .then(|| format!("{}.s", module.replace('.', "/")))
}

/// Names a module defines: `.macro`, `.equ`, and labels. Derived from the
/// source rather than an exports manifest — nobody maintains two lists.
pub fn exports(src: &str) -> BTreeSet<String> {
    split_items(src).into_iter().flat_map(|i| i.names).collect()
}

/// Replace define names with their values, on `.if` lines only — upstream
/// `.if` evaluates number literals and nothing else. Skips identifiers
/// preceded by `\` (macro parameters like `\ABI`) and trailing `#` comments.
fn substitute<'a>(line: &'a str, defines: &BTreeMap<String, i64>) -> Cow<'a, str> {
    if defines.is_empty() || !line.trim_start().starts_with(".if") {
        return Cow::Borrowed(line);
    }
    let code = strip_comment(line);
    let comment = &line[code.len()..];
    let mut out = String::with_capacity(line.len());
    let mut rest = code;
    let mut prev_backslash = false;
    while !rest.is_empty() {
        let end = match rest.find(|c: char| !(c.is_alphanumeric() || c == '_')) {
            Some(0) => rest.chars().next().map_or(1, char::len_utf8),
            Some(end) => end,
            None => rest.len(),
        };
        let (word, tail) = rest.split_at(end);
        if !prev_backslash && let Some(value) = defines.get(word) {
            out.push_str(&value.to_string());
        } else {
            out.push_str(word);
        }
        prev_backslash = word == "\\";
        rest = tail;
    }
    out.push_str(comment);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modules(files: &[(&str, &str)]) -> impl Fn(&str) -> Result<String> {
        let files: BTreeMap<String, String> = files
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |module: &str| {
            files
                .get(module)
                .cloned()
                .ok_or_else(|| format!("module `{module}` not found"))
        }
    }

    #[test]
    fn expands_once_and_recurses() {
        let load = modules(&[
            ("std.cpi", ".use std.input\n.macro std_cpi_transfer\n.endm"),
            ("std.input", ".equ ACCT_KEY, 0x08"),
        ]);
        let out = expand(
            ".use std.cpi\n.use std.input\n.use std.cpi\n",
            &load,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(out.matches("ACCT_KEY").count(), 1, "{out}");
        assert_eq!(out.matches("std_cpi_transfer").count(), 1, "{out}");
    }

    #[test]
    fn selective_import_is_checked() {
        let load = modules(&[("std.cpi", ".macro std_cpi_transfer\n.endm")]);
        assert!(expand(".use std.cpi : std_cpi_transfer\n", &load, &BTreeMap::new()).is_ok());
        let err = expand(".use std.cpi : std_cpi_close\n", &load, &BTreeMap::new()).unwrap_err();
        assert!(err.contains("std_cpi_close"), "{err}");
    }

    #[test]
    fn missing_module_names_the_path() {
        let err = expand(".use std.pda\n", &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("std.pda") && err.contains("<input>:1"),
            "{err}"
        );
    }

    #[test]
    fn defines_reach_if_conditions_only() {
        let defines = BTreeMap::from([("SBPF_VERSION".to_string(), 3)]);
        let out = expand(
            ".if SBPF_VERSION\ncall SBPF_VERSION_thing\n.endif\n",
            &modules(&[]),
            &defines,
        )
        .unwrap();
        assert!(out.contains(".equ SBPF_VERSION, 3"), "{out}");
        assert!(out.contains(".if 3"), "{out}");
        assert!(out.contains("call SBPF_VERSION_thing"), "{out}");
    }

    /// The std library resolves end to end from the compiled-in copy alone —
    /// no search path. Assembling it is `sbpf`'s job.
    #[test]
    fn std_library_resolves() {
        let out = expand(".use std.lib\n", &crate::modules(vec![]), &BTreeMap::new()).unwrap();
        for name in [
            ".macro STD_ACCTS_LOAD ",
            ".macro STD_PROGRAM_ID ",
            ".macro STD_REQUIRE_SIGNER ",
            ".macro STD_IS_OWNED_BY ",
            ".macro STD_SYS_TRANSFER ",
            ".macro STD_SYS_TRANSFER_SIGNED ",
            ".macro STD_SYS_CREATE_ACCOUNT ",
            ".macro STD_SYS_ALLOCATE ",
            ".macro STD_SYS_ASSIGN ",
            ".macro STD_CPI_SIGNERS_BEGIN ",
            ".macro STD_PDA_CHECK ",
            ".macro DISPATCH ",
            ".macro DISPATCH8_BEGIN",
            ".equ STD_ERR_INCORRECT_AUTHORITY,",
            ".equ ID_TOKEN_0,",
            ".macro STD_STRUCT_BEGIN",
            ".macro STD_MEMCPY32 ",
            ".macro STD_MUL_DIV ",
            ".macro STD_SYSVAR_RENT ",
            ".macro STD_RENT_MIN_BALANCE ",
            ".macro STD_ACCT_CLOSE ",
            ".macro STD_SPL_TRANSFER ",
            ".macro STD_ATA_CREATE_IDEMPOTENT ",
            ".macro STD_LOG_STR ",
            ".macro STD_SET_RETURN_DATA ",
            ".macro STD_MERKLE_VERIFY_SHA256 ",
        ] {
            assert!(out.contains(name), "missing {name}");
        }
    }

    /// A named import brings that definition and its transitive needs — across
    /// modules — and leaves the rest of the library out.
    #[test]
    fn selective_import_prunes() {
        let out = expand(
            ".use std.cpi : STD_SYS_TRANSFER\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        for name in [
            "STD_SYS_TRANSFER",
            "STD_CPI_META",     // called by STD_SYS_TRANSFER
            "STD_SYS_TRANSFER", // named by its body
            "ACCT_KEY",         // reached through std.cpi -> std.input
            "ACCT_DATA_LEN",    // reached through STD_CPI_INFO
        ] {
            assert!(out.contains(name), "missing {name}\n{out}");
        }
        for name in [
            ".equ STD_CPI_FRAME,",
            ".equ CPI_META_SIZE,",
            ".equ INPUT_NUM_ACCOUNTS,",
            ".macro STD_ACCT_TABLE ",
            ".macro STD_ACCTS_LOAD ",
        ] {
            assert!(!out.contains(name), "kept unused {name}\n{out}");
        }
    }

    /// A named import from std.pda reaches across modules: the exit it invokes
    /// in std.assert and the input-layout offset it names — and nothing else
    /// from those modules.
    #[test]
    fn selective_import_reaches_across_modules() {
        let out = expand(
            ".use std.pda : STD_PDA_CHECK\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        for name in [
            ".macro STD_PDA_CHECK ",
            ".macro STD_PDA_REQUIRE_DERIVED ",
            ".macro STD_FAIL ",
            ".equ STD_PDA_MARKER,",
            ".equ STD_PDA_ADDR,",
            ".equ ACCT_KEY,",
        ] {
            assert!(out.contains(name), "missing {name}\n{out}");
        }
        for name in [
            ".macro STD_PDA_FIND ",
            ".macro STD_PDA_STAGE8 ",
            ".macro STD_REQUIRE_SIGNER ",
            ".macro STD_REQUIRE_MEM32 ",
            ".macro STD_ACCTS_LOAD ",
            ".equ STD_PDA_BUMP,",
            ".equ STD_PDA_SEEDS,",
        ] {
            assert!(!out.contains(name), "kept unused {name}\n{out}");
        }
    }

    /// Dispatch exposes variadic 1-byte DISPATCH, STD_SWITCH, and 8-byte
    /// DISPATCH8_*. Selecting DISPATCH pulls in the standard
    /// InvalidInstructionData failure path and nothing else.
    #[test]
    fn dispatch_is_a_single_one_byte_operation() {
        let source = builtin("std.dispatch").unwrap();
        assert_eq!(
            exports(source),
            BTreeSet::from([
                "DISPATCH".to_string(),
                "DISPATCH_FROM".to_string(),
                "DISPATCH8_BEGIN".to_string(),
                "DISPATCH8_CASE".to_string(),
                "DISPATCH8_END".to_string(),
                "STD_SWITCH".to_string(),
            ])
        );
        assert!(source.contains("instructions:vararg"), "{source}");
        assert!(source.contains("targets:vararg"), "{source}");
        assert!(source.contains("ldxb r4, [r2 + 0]"), "{source}");

        let out = expand(
            ".use std.dispatch : DISPATCH\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(!out.contains(".macro STD_SWITCH "), "{out}");
        assert!(!out.contains(".macro DISPATCH8_BEGIN"), "{out}");
        for name in [
            ".macro DISPATCH ",
            ".macro STD_FAIL ",
            ".equ STD_ERR_INVALID_INSTRUCTION_DATA,",
        ] {
            assert!(out.contains(name), "missing {name}\n{out}");
        }
        for old in [
            ".macro STD_IX_DATA ",
            "std_disp_load1",
            "std_disp_load8",
            "std_disp_case",
        ] {
            assert!(!out.contains(old), "kept old dispatch API {old}\n{out}");
        }
    }

    #[test]
    fn new_modules_prune_selectively() {
        let out = expand(
            ".use std.math : STD_CHECKED_ADD\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(out.contains(".macro STD_CHECKED_ADD "), "{out}");
        assert!(out.contains(".macro STD_FAIL "), "{out}");
        assert!(!out.contains(".macro STD_MUL_DIV "), "{out}");
        assert!(!out.contains(".macro STD_DIV128_64_WIDE_R0R1"), "{out}");

        let out = expand(
            ".use std.math : STD_MUL_DIV\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(out.contains(".macro STD_MUL_DIV "), "{out}");
        assert!(out.contains(".macro STD_WIDENING_MUL_R1R2 "), "{out}");
        assert!(out.contains(".macro STD_DIV128_64_WIDE_R0R1"), "{out}");
        assert!(!out.contains(".macro STD_MUL_DIV_CEIL "), "{out}");

        let out = expand(
            ".use std.spl : STD_SPL_TRANSFER\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(out.contains(".macro STD_SPL_TRANSFER "), "{out}");
        assert!(out.contains(".macro STD_CPI_BEGIN "), "{out}");
        assert!(out.contains(".equ SPL_IX_TRANSFER,"), "{out}");
        assert!(!out.contains(".macro STD_ATA_CREATE "), "{out}");

        let out = expand(
            ".use std.hash : STD_MERKLE_VERIFY_SHA256\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(out.contains(".macro STD_MERKLE_VERIFY_SHA256 "), "{out}");
        assert!(out.contains(".macro STD_MEMCPY32 "), "{out}");
        assert!(out.contains(".macro STD_REQUIRE_MEM_EQ32 "), "{out}");
        assert!(!out.contains(".macro STD_BLAKE3 "), "{out}");

        let out = expand(
            ".use std.sysvar : STD_SYSVAR_RENT, STD_RENT_MIN_BALANCE\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(out.contains(".macro STD_SYSVAR_RENT "), "{out}");
        assert!(out.contains(".macro STD_RENT_MIN_BALANCE "), "{out}");
        assert!(out.contains(".equ RENT_STORAGE_OVERHEAD,"), "{out}");
        assert!(!out.contains(".macro STD_SYSVAR_CLOCK "), "{out}");
    }

    #[test]
    fn str_exports_def_str() {
        let source = builtin("std.str").unwrap();
        assert_eq!(exports(source), BTreeSet::from(["DEF_STR".to_string()]));
        assert!(source.contains("\\name\\()_end:"), "{source}");
    }

    /// Selecting the allocator brings the stack base it counts from.
    #[test]
    fn stack_alloc_brings_its_base() {
        let out = expand(
            ".use std.stack : STD_STACK_ALLOC\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        for name in [
            ".macro STD_STACK_ALLOC ",
            ".equ STD_STACK_BASE, 1120",
            ".equ STD_STACK_TOP, STD_STACK_BASE",
        ] {
            assert!(out.contains(name), "missing {name}\n{out}");
        }
        assert!(!out.contains(".macro STD_STACK_RESET"), "{out}");
    }

    /// The CPI builder reaches into std.stack for its regions and uses the
    /// fused STD_CPI_META_INFO builder for each pushed account.
    #[test]
    fn cpi_builder_brings_stack_and_info() {
        let out = expand(
            ".use std.cpi : STD_CPI_BEGIN, STD_CPI_PUSH, STD_CPI_INVOKE\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        for name in [
            ".macro STD_STACK_ALLOC ",
            ".macro STD_CPI_META_INFO ",
            ".equ ACCT_DATA_LEN,",
            ".equ CPI_INFO_SIZE,",
        ] {
            assert!(out.contains(name), "missing {name}\n{out}");
        }
        assert!(!out.contains(".macro STD_SYS_TRANSFER "), "{out}");
    }

    #[test]
    fn config_keys_become_uppercase_defines() {
        let config = parse_config(
            "# unprotected-std.toml\n[program]\nsbpf_version = \"v3\"\nabi = 0\nmask = 0x10\n",
        )
        .unwrap();
        assert_eq!(config["SBPF_VERSION"], 3);
        assert_eq!(config["ABI"], 0);
        assert_eq!(config["MASK"], 16);
        assert!(parse_config("sbpf_version = latest\n").is_err());
        assert!(parse_config("no equals sign\n").is_err());
    }

    #[test]
    fn exports_reads_macros_equs_and_labels() {
        let names =
            exports(".macro foo a, b\n.endm\n.equ BAR, 1\nbaz:\n  mov64 r0, 0\n# note: x\n");
        assert_eq!(
            names.iter().map(String::as_str).collect::<Vec<_>>(),
            ["BAR", "baz", "foo"]
        );
    }

    #[test]
    fn substitute_preserves_macro_parameter_names() {
        let defines = BTreeMap::from([("ABI".to_string(), 1)]);
        let src = ".macro m ABI\n.if \\ABI == 1\n.if ABI == 1\n# ABI stays in comment\n.endif\n.endif\n.endm\n";
        let out = expand(src, &modules(&[]), &defines).unwrap();
        assert!(out.contains(".if \\ABI == 1"), "{out}");
        assert!(out.contains(".if 1 == 1"), "{out}");
        assert!(out.contains("# ABI stays in comment"), "{out}");
    }

    #[test]
    fn selective_import_keeps_if_guards_on_repeat() {
        let load = modules(&[(
            "m",
            ".equ Y, 9\n.if SBPF_VERSION == 3\n.equ X, 3\n.else\n.equ X, 0\n.endif\n",
        )]);
        let defines = BTreeMap::from([("SBPF_VERSION".to_string(), 3)]);
        let out = expand(".use m : Y\n.use m : X\n", &load, &defines).unwrap();
        assert!(out.contains(".if 3 == 3"), "{out}");
        assert!(out.contains(".else"), "{out}");
        assert!(out.contains(".endif"), "{out}");
        assert!(out.contains(".equ X, 3"), "{out}");
    }

    #[test]
    fn selective_import_keeps_function_fallthrough_labels() {
        let load = modules(&[(
            "m",
            ".text\n.globl helper\nhelper:\n  mov64 r0, 0\nhelper_loop:\n  add64 r0, 1\n  jlt r0, 5, helper_loop\n  exit\n.globl other\nother:\n  mov64 r0, 1\n  exit\n",
        )]);
        let out = expand(".use m : helper\n", &load, &BTreeMap::new()).unwrap();
        assert!(out.contains("helper:"), "{out}");
        assert!(out.contains("helper_loop:"), "{out}");
        assert!(out.contains("jlt r0, 5, helper_loop"), "{out}");
        assert!(!out.contains("other:"), "{out}");
    }

    #[test]
    fn selective_import_preserves_text_section_after_rodata() {
        let load = modules(&[(
            "m",
            ".rodata\nmsg:\n  .ascii \"hi\"\n.text\n.globl fn_a\nfn_a:\n  mov64 r0, 0\n  exit\n",
        )]);
        let out = expand(".use m : fn_a\n", &load, &BTreeMap::new()).unwrap();
        assert!(out.contains(".text"), "{out}");
        assert!(out.contains("fn_a:"), "{out}");
        assert!(!out.contains("msg:"), "{out}");
    }

    #[test]
    fn repeat_selective_import_through_passthrough_module() {
        let load = modules(&[
            ("mid", ".use leaf\n"),
            ("leaf", ".equ X, 1\n.equ Y, 2\n.equ Z, 3\n"),
        ]);
        let out = expand(".use mid : X\n.use mid : Y\n", &load, &BTreeMap::new()).unwrap();
        assert!(out.contains(".equ X, 1"), "{out}");
        assert!(out.contains(".equ Y, 2"), "{out}");
        assert!(!out.contains(".equ Z, 3"), "{out}");
    }

    #[test]
    fn selective_import_resolves_reexports_from_std_lib() {
        let out = expand(
            ".use std.lib : STD_SYS_TRANSFER\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(out.contains(".macro STD_SYS_TRANSFER "), "{out}");
        assert!(!out.contains(".macro STD_SYSVAR_CLOCK "), "{out}");
    }

    #[test]
    fn selective_import_enforces_explicit_list() {
        let out = expand(
            ".use std.error : STD_ERR_MISSING_REQUIRED_SIGNATURES\n  mov64 r0, STD_ERR_IMMUTABLE\n",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            out.contains(".equ STD_ERR_MISSING_REQUIRED_SIGNATURES,"),
            "{out}"
        );
        assert!(!out.contains(".equ STD_ERR_IMMUTABLE,"), "{out}");
    }

    #[test]
    fn cross_module_symbol_collision_errors() {
        let load = modules(&[("a", ".equ DUP, 1\n"), ("b", ".equ DUP, 2\n")]);
        let err = expand(".use a\n.use b\n", &load, &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("DUP") && err.contains("a") && err.contains("b"),
            "{err}"
        );
    }

    #[test]
    fn parsing_handles_endm_comments_and_tabbed_equ() {
        let src = ".macro foo\n  mov64 r0, 0\n.endm # done\n.equ\tBAR, 42\n";
        let names = exports(src);
        assert!(names.contains("foo"), "{names:?}");
        assert!(names.contains("BAR"), "{names:?}");
    }

    #[test]
    fn modules_surfaces_non_not_found_override_error() {
        let dir = std::env::temp_dir().join(format!(
            "unprotected-std-override-err-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("std/cpi.s")).unwrap();
        let loader = crate::modules(vec![dir.clone()]);
        let err = loader("std.cpi").unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(err.contains("cpi.s"), "{err}");
    }

    #[test]
    fn expand_with_prelude_preserves_line_numbers_1_to_1() {
        let src = "# header\n.use std.input : ACCT_KEY\n.use std.assert : STD_REQUIRE_EQ\n\n.globl entrypoint\nentrypoint:\n  mov64 r0, 0\n  exit\n";
        let defines = BTreeMap::from([("SBPF_VERSION".to_string(), 3)]);
        let exp = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &defines,
        )
        .unwrap();

        let src_lines: Vec<&str> = src.lines().collect();
        let out_lines: Vec<&str> = exp.source.lines().collect();
        assert_eq!(out_lines.len(), src_lines.len(), "{}", exp.source);
        assert_eq!(out_lines[0], "# header");
        assert_eq!(out_lines[1], ".include \"_unprotected_std_prelude.inc\"");
        assert_eq!(out_lines[2], "# .use std.assert : STD_REQUIRE_EQ");
        assert_eq!(out_lines[5], "entrypoint:");
        assert!(
            exp.prelude.contains(".equ SBPF_VERSION, 3"),
            "{}",
            exp.prelude
        );
        assert!(exp.prelude.contains(".equ ACCT_KEY,"), "{}", exp.prelude);
        assert!(
            exp.prelude.contains(".macro STD_REQUIRE_EQ "),
            "{}",
            exp.prelude
        );
    }

    #[test]
    fn expand_with_prelude_skips_prelude_when_no_use_or_define_ref() {
        let src = ".if SBPF_VERSION == 3\n.globl entrypoint\nentrypoint:\n  mov64 r0, 0\n  exit\n.endif\n";
        let defines = BTreeMap::from([("SBPF_VERSION".to_string(), 3)]);
        let exp = expand_with_prelude(src, "_unprotected_std_prelude.inc", &modules(&[]), &defines)
            .unwrap();
        assert!(exp.prelude.is_empty(), "{}", exp.prelude);
        assert_eq!(exp.source.lines().count(), src.lines().count());
        assert!(exp.source.contains(".if 3 == 3"), "{}", exp.source);
    }

    #[test]
    fn expand_with_prelude_emits_prelude_for_bare_define_ref() {
        let src = ".globl entrypoint\nentrypoint:\n  mov64 r0, SBPF_VERSION\n  exit\n";
        let defines = BTreeMap::from([("SBPF_VERSION".to_string(), 3)]);
        let exp = expand_with_prelude(src, "_unprotected_std_prelude.inc", &modules(&[]), &defines)
            .unwrap();
        assert!(
            exp.prelude.contains(".equ SBPF_VERSION, 3"),
            "{}",
            exp.prelude
        );
        assert!(
            exp.source
                .starts_with(".include \"_unprotected_std_prelude.inc\"\n")
        );
    }

    #[test]
    fn expand_with_prelude_catches_user_symbol_collision() {
        let src = ".use std.input : ACCT_KEY\n.equ ACCT_KEY, 0\n";
        let err = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(err.contains("ACCT_KEY"), "{err}");
    }

    // =========================================================================
    // Phase 1: 1-to-1 `.s` naming layer
    // =========================================================================

    #[test]
    fn dotted_namespaces_lower_and_preserve_1_to_1_lines() {
        let src = "\
.use std.lib

.accounts DepositAccts
  owner
  vault
  sysprog
.end

.proc ix_deposit, DepositAccts
  require.num_accounts r1, DepositAccts.len, err.not_enough_account_keys
  require.ix_data_len r2, 9, err.invalid_instruction_data
  acct.load accts, owner=r6, vault=r7, sysprog=r8
  require.signer owner, err.missing_required_signatures
  require.writable vault, err.invalid_argument
  require.system_program sysprog, err.incorrect_program_id, r4
  ldxdw amount=r9, [r2 + 1]
  sys.transfer owner, vault, sysprog, amount
  mov64 r0, 0
  exit
";
        let exp = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();

        assert_eq!(
            exp.source.lines().count(),
            src.lines().count(),
            "1-to-1 line count must hold:\n{}",
            exp.source
        );
        assert!(exp.source.contains(".equ DepositAccts__owner, 0"));
        assert!(exp.source.contains(".equ DepositAccts__vault, 8"));
        assert!(exp.source.contains(".equ DepositAccts__sysprog, 16"));
        assert!(exp.source.contains(".equ DepositAccts__len, 3"));
        assert!(exp.source.contains("ix_deposit:"));
        assert!(exp.source.contains(
            "STD_REQUIRE_NUM_ACCOUNTS r1, DepositAccts__len, STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS"
        ));
        assert!(exp.source.contains("STD_ACCTS_LOAD r3, r6, r7, r8"));
        assert!(
            exp.source
                .contains("STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES")
        );
        assert!(exp.source.contains("STD_SYS_TRANSFER r6, r7, r8, r9"));
    }

    #[test]
    fn unknown_dotted_name_reports_dotted_name_not_mangled() {
        let src = "\
.use std.lib
.proc ix_test
  require.singner r6, err.invalid_argument
  exit
";
        let err = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(err.contains("require.singner"), "{err}");
        assert!(!err.contains("STD_REQUIRE_SINGNER"), "{err}");
        assert!(err.contains("<input>:3"), "{err}");

        let bad_err = "\
.use std.lib
.proc ix_test
  require.signer r6, err.not_a_real_error
  exit
";
        let err = expand_with_prelude(
            bad_err,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(err.contains("err.not_a_real_error"), "{err}");
        assert!(!err.contains("STD_ERR_NOT_A_REAL_ERROR"), "{err}");
    }

    #[test]
    fn unimported_dotted_name_suggests_module() {
        let src = "\
.use std.error
.proc ix_test
  require.signer r6, err.missing_required_signatures
  exit
";
        let err = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(err.contains("require.signer"), "{err}");
        assert!(err.contains("std.assert"), "{err}");
    }

    #[test]
    fn struct_accounts_frame_and_typed_operands_lower_1_to_1() {
        let src = "\
.use std.lib

.struct Escrow
  disc:    u8
  seed:    u64
  maker:   pubkey
  extra:   [u8; 4]
  flags:   u16
  count:   u32
  bump:    u8
.end

.accounts MakeAccts
  maker
  escrow Escrow
  vault Token
.end

.proc ix_make, MakeAccts
  .frame
    tbl: MakeAccts
    amt: u64
  .end
  stxdw [sp.tbl], accts
  ldxdw maker=r6, [accts.maker]
  ldxdw escrow=r7, [accts.escrow]
  ldxdw vault=r8, [accts.vault]
  ldxdw r0, [escrow.lamports]
  ldxdw r0, [escrow.data.seed]
  ldxdw r0, [vault.data.amount]
  stxdw [sp.amt], r0
  require.data_len escrow, Escrow.size, err.invalid_account_data
  require.data_len vault, Token.size, err.invalid_account_data
  std.memcpy32 escrow.data.maker, maker.key, r4
  require.mem_eq32 escrow.data.maker, maker.key, err.illegal_owner, r4
  exit

.proc ix_other
  .frame
    tbl: u64
  .end
  stxdw [sp.tbl], r3
  exit
";
        let exp = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();

        assert_eq!(
            exp.source.lines().count(),
            src.lines().count(),
            "{}",
            exp.source
        );
        // Struct offsets: 1 + 8 + 32 + 4 + 2 + 4 + 1 = 52
        assert!(exp.source.contains(".equ Escrow__disc, 0"));
        assert!(exp.source.contains(".equ Escrow__seed, 1"));
        assert!(exp.source.contains(".equ Escrow__maker, 9"));
        assert!(exp.source.contains(".equ Escrow__extra, 41"));
        assert!(exp.source.contains(".equ Escrow__flags, 45"));
        assert!(exp.source.contains(".equ Escrow__count, 47"));
        assert!(exp.source.contains(".equ Escrow__bump, 51"));
        assert!(exp.source.contains(".equ Escrow__size, 52"));
        // Typed memory operands
        assert!(exp.source.contains("ldxdw r6, [r3 + MakeAccts__maker]"));
        assert!(exp.source.contains("ldxdw r7, [r3 + MakeAccts__escrow]"));
        assert!(exp.source.contains("ldxdw r8, [r3 + MakeAccts__vault]"));
        assert!(exp.source.contains("ldxdw r0, [r7 + ACCT_LAMPORTS]"));
        assert!(
            exp.source
                .contains("ldxdw r0, [r7 + ACCT_DATA + Escrow__seed]")
        );
        assert!(
            exp.source
                .contains("ldxdw r0, [r8 + ACCT_DATA + SPL_ACCT_AMOUNT]")
        );
        // Outside-bracket (reg, offset) pair expansion
        assert!(
            exp.source
                .contains("STD_MEMCPY32 r7, ACCT_DATA + Escrow__maker, r6, ACCT_KEY, r4")
        );
        assert!(exp.source.contains(
            "STD_REQUIRE_MEM_EQ32 r7, ACCT_DATA + Escrow__maker, r6, ACCT_KEY, STD_ERR_ILLEGAL_OWNER, r4"
        ));
        // Per-proc isolated frame symbols
        assert!(
            exp.source
                .contains("STD_STACK_ALLOC __frame_ix_make_tbl, 8")
        );
        assert!(
            exp.source
                .contains("STD_STACK_ALLOC __frame_ix_other_tbl, 8")
        );
        assert!(exp.source.contains("stxdw [r10 - __frame_ix_make_tbl], r3"));
        assert!(
            exp.source
                .contains("stxdw [r10 - __frame_ix_other_tbl], r3")
        );
    }

    #[test]
    fn ascii_string_immediates_lower_and_reject_over_8_bytes() {
        let src = "\
.use std.lib
.equ SEED_LIT, \"escrow\"
.proc ix_test
  pda.begin seeds=r1, stage=r2
  pda.stage8 stage, 0, \"escrow\", r0
  lddw r4, \"12345678\"
  exit
.rodata
  DEF_STR greeting, \"hello world from charybdis\"
";
        let exp = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(exp.source.lines().count(), src.lines().count());
        assert!(
            exp.source.contains(".equ SEED_LIT, 0x776f72637365"),
            "{}",
            exp.source
        );
        assert!(
            exp.source
                .contains("STD_PDA_STAGE8 r2, 0, 0x776f72637365, r0"),
            "{}",
            exp.source
        );
        assert!(
            exp.source.contains("lddw r4, 0x3837363534333231"),
            "{}",
            exp.source
        );
        // DEF_STR string must stay untouched!
        assert!(
            exp.source
                .contains("DEF_STR greeting, \"hello world from charybdis\""),
            "{}",
            exp.source
        );

        let too_long = ".proc ix_test\n  lddw r0, \"123456789\"\n  exit\n";
        let err = expand(too_long, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("9 bytes") && err.contains("maximum 8 bytes"),
            "{err}"
        );

        let non_ascii = ".proc ix_test\n  lddw r0, \"é\"\n  exit\n";
        let err = expand(non_ascii, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("ASCII"), "{err}");
    }

    #[test]
    fn frame_outside_proc_and_unclosed_blocks_error() {
        let src = ".use std.stack\n.frame\n  x: u64\n.end\n";
        let err = expand(src, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains(".proc"), "{err}");

        let unclosed = ".struct Foo\n  x: u64\n";
        let err = expand(unclosed, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("unclosed `.struct Foo`"), "{err}");
    }

    // =========================================================================
    // Phase 2: Static register safety & derived clobber analysis
    // =========================================================================

    #[test]
    fn inline_rebind_and_raw_write_kill_prior_alias() {
        // Inline rebinding kills prior alias on r8
        let src = "\
.use std.lib
.accounts Accts
  mint_a
  mint_b
.end
.proc ix_test, Accts
  ldxdw mint_a=r8, [accts.mint_a]
  ldxdw mint_b=r8, [accts.mint_b]
  require.writable mint_a, err.invalid_argument
  exit
";
        let err = expand(src, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("mint_a") && err.contains("r8") && err.contains("mint_b"),
            "{err}"
        );

        // Raw write to r6 kills prior alias on r6
        let raw_write = "\
.use std.lib
.proc ix_test
  .let maker = r6 : Account
  mov64 r6, 0
  require.signer maker, err.missing_required_signatures
  exit
";
        let err = expand(raw_write, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("maker") && err.contains("r6") && err.contains("mov64"),
            "{err}"
        );
    }

    #[test]
    fn derived_clobber_catches_forgotten_accts_reload_after_cpi() {
        let bad = "\
.use std.lib
.accounts Accts
  owner
  vault
  sysprog
  extra
.end
.proc ix_test, Accts
  .frame
    accts: u64
  .end
  stxdw [sp.accts], accts
  acct.load accts, owner=r6, vault=r7, sysprog=r8
  sys.transfer owner, vault, sysprog, 100
  # Forgot `ldxdw accts=r4, [sp.accts]` here!
  ldxdw extra=r9, [accts.extra]
  exit
";
        let err = expand(bad, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("accts") && err.contains("r3") && err.contains("sys.transfer"),
            "{err}"
        );

        // Reloading `ldxdw accts=r4, [sp.accts]` fixes it cleanly AND preserves type!
        let good = "\
.use std.lib
.accounts Accts
  owner
  vault
  sysprog
  extra
.end
.proc ix_test, Accts
  .frame
    accts: u64
  .end
  stxdw [sp.accts], accts
  acct.load accts, owner=r6, vault=r7, sysprog=r8
  sys.transfer owner, vault, sysprog, 100
  ldxdw accts=r4, [sp.accts]
  ldxdw extra=r9, [accts.extra]
  require.writable extra, err.invalid_argument
  exit
";
        let exp = expand_with_prelude(
            good,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            exp.source.contains("ldxdw r9, [r4 + Accts__extra]"),
            "{}",
            exp.source
        );
    }

    #[test]
    fn derived_clobber_ignores_fail_only_exit_path_and_checks_custom_macros() {
        // `require.ne` only writes r0 inside `STD_FAIL` (which exits), so an alias
        // on r0 stays live on fall-through!
        let ok = "\
.use std.lib
.proc ix_test
  ldxdw amount=r0, [r2 + 1]
  require.ne amount, 0, err.invalid_argument
  add64 r6, amount
  exit
";
        expand(ok, &crate::modules(vec![]), &BTreeMap::new()).unwrap();

        // `require.signer` writes r0 on the fall-through path, so an alias on r0 IS killed!
        let clobbered = "\
.use std.lib
.proc ix_test
  ldxdw amount=r0, [r2 + 1]
  require.signer r6, err.missing_required_signatures
  add64 r6, amount
  exit
";
        let err = expand(clobbered, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("amount") && err.contains("r0") && err.contains("require.signer"),
            "{err}"
        );

        // User-defined macro with no annotations: clobbers derived directly from body!
        let custom = "\
.macro SCRIBBLE_R4
  mov64 r4, 123
.endm
.proc ix_test
  .let saved = r4
  SCRIBBLE_R4
  add64 r0, saved
  exit
";
        let err = expand(custom, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("saved") && err.contains("r4") && err.contains("SCRIBBLE_R4"),
            "{err}"
        );
    }

    #[test]
    fn control_flow_join_escape_hatch_revives_alias_zero_overhead() {
        let src = "\
.use std.lib
.proc ix_test
  .let x = r4
  jeq r1, 0, skip_cpi
  sys.transfer r6, r7, r8, r9
  ja done
skip_cpi:
  .live x
  add64 r0, x
done:
  exit
";
        let exp = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(exp.source.lines().count(), src.lines().count());
        assert!(exp.source.contains("# .live x"), "{}", exp.source);
        assert!(exp.source.contains("add64 r0, r4"), "{}", exp.source);
    }

    #[test]
    fn macro_arg_aliasing_lint_catches_hazards_and_allows_safe_cases() {
        let cases_err = [
            // r0 passed as \tmp to STD_REQUIRE_MEM_EQ32
            (
                "STD_REQUIRE_MEM_EQ32 r6, 0, r7, 0, STD_ERR_ILLEGAL_OWNER, r0",
                "r0",
            ),
            // \tmp aliases \base1
            (
                "STD_REQUIRE_MEM_EQ32 r6, 0, r7, 0, STD_ERR_ILLEGAL_OWNER, r6",
                "r6",
            ),
            // \base1 == r0
            (
                "STD_REQUIRE_MEM_EQ32 r0, 0, r7, 0, STD_ERR_ILLEGAL_OWNER, r1",
                "r0",
            ),
            // \tmp aliases \src in STD_MEMCPY32
            ("STD_MEMCPY32 r6, 0, r7, 0, r7", "r7"),
            // \t0 == r0 in STD_REQUIRE_MEM32
            (
                "STD_REQUIRE_MEM32 r6, 0, 1, 2, 3, 4, STD_ERR_INVALID_ARGUMENT, r0",
                "r0",
            ),
            // \tmp == r0 in STD_REQUIRE_ZERO32
            (
                "STD_REQUIRE_ZERO32 r6, 0, STD_ERR_INVALID_ARGUMENT, r0",
                "r0",
            ),
            // \tmp == r0 in STD_CHECKED_MUL
            (
                "STD_CHECKED_MUL r6, r7, STD_ERR_ARITHMETIC_OVERFLOW, r0",
                "r0",
            ),
            // \dst == r0 in STD_CHECKED_MUL
            (
                "STD_CHECKED_MUL r0, r6, STD_ERR_ARITHMETIC_OVERFLOW, r1",
                "r0",
            ),
            // \tmp == \rhs in STD_CHECKED_MUL
            (
                "STD_CHECKED_MUL r6, r7, STD_ERR_ARITHMETIC_OVERFLOW, r7",
                "r7",
            ),
            // \src == r3 (internal scratch in STD_SPL_TRANSFER)
            ("STD_SPL_TRANSFER r3, r7, r8, r9, r5, 0, 0", "r3"),
            // \tbl clobbered before final load in STD_ACCTS_LOAD
            ("STD_ACCTS_LOAD r3, r3, r6", "r3"),
            // writing to read-only frame pointer r10
            ("STD_WIDENING_MUL r10, r7, r6, r7", "r10"),
        ];

        for (call_line, expected_reg) in cases_err {
            let src =
                format!(".use std.lib\n.globl entrypoint\nentrypoint:\n  {call_line}\n  exit\n");
            let err = expand(&src, &crate::modules(vec![]), &BTreeMap::new())
                .expect_err(&format!("expected aliasing error for `{call_line}`"));
            assert!(
                err.contains(expected_reg),
                "for `{call_line}` expected `{expected_reg}` in error, got: {err}"
            );
        }

        // Known-safe cases MUST pass!
        let cases_ok = [
            "STD_CHECKED_MUL r6, r6, STD_ERR_ARITHMETIC_OVERFLOW, r1",
            "STD_CHECKED_ADD r6, r6, STD_ERR_ARITHMETIC_OVERFLOW",
            "STD_CHECKED_SUB r6, r6, STD_ERR_ARITHMETIC_OVERFLOW",
            "STD_ACCTS_LOAD r3, r6, r7, r3",
            "STD_REQUIRE_MEM_EQ32 r6, 0, r6, 32, STD_ERR_INVALID_ARGUMENT, r1",
            "STD_MUL_DIV r0, r6, r7, r8, STD_ERR_ARITHMETIC_OVERFLOW",
            "STD_SPL_TRANSFER r1, r2, r8, r9, r0, r5, 0",
        ];

        for call_line in cases_ok {
            let src =
                format!(".use std.lib\n.globl entrypoint\nentrypoint:\n  {call_line}\n  exit\n");
            expand(&src, &crate::modules(vec![]), &BTreeMap::new())
                .unwrap_or_else(|e| panic!("expected safe call `{call_line}` to pass, got: {e}"));
        }

        // Hardcoded and nested macro writes to read-only frame pointer r10 are rejected,
        // while macros that only read r10 (stack loads/stores/pointer math) pass.
        for bad_macro in [
            ".macro BAD_R10\n  mov64 r10, r6\n.endm\n",
            ".macro BAD_R10\n  STD_CHECKED_ADD r10, r6, STD_ERR_ARITHMETIC_OVERFLOW\n.endm\n",
        ] {
            let src = format!(
                ".use std.lib\n{bad_macro}.globl entrypoint\nentrypoint:\n  BAD_R10\n  exit\n"
            );
            let err = expand(&src, &crate::modules(vec![]), &BTreeMap::new())
                .expect_err("expected r10 write inside macro body to fail");
            assert!(err.contains("r10"), "expected r10 in error, got: {err}");
        }
        let ok_r10_read = ".use std.lib\n.macro GOOD_R10 dst\n  mov64 \\dst, r10\n  stxdw [r10 - 1128], \\dst\n.endm\n.globl entrypoint\nentrypoint:\n  GOOD_R10 r6\n  exit\n";
        expand(ok_r10_read, &crate::modules(vec![]), &BTreeMap::new())
            .expect("reading r10 inside a macro body must be allowed");
    }

    #[test]
    fn backwards_compatible_with_raw_assembly() {
        let src = "\
.use std.lib
.globl entrypoint
entrypoint:
  STD_REQUIRE_NUM_ACCOUNTS r1, 2, STD_ERR_NOT_ENOUGH_ACCOUNT_KEYS
  STD_ACCTS_LOAD r3, r6, r7
  STD_REQUIRE_SIGNER r6, STD_ERR_MISSING_REQUIRED_SIGNATURES
  ldxdw r0, [r7 + ACCT_LAMPORTS]
  exit
";
        let exp = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(exp.source.lines().count(), src.lines().count());
        assert!(exp.source.contains("STD_ACCTS_LOAD r3, r6, r7"));
        assert!(exp.source.contains("ldxdw r0, [r7 + ACCT_LAMPORTS]"));
    }

    #[test]
    fn examples_lower_1_to_1_without_errors() {
        for (name, src) in [
            ("vault", include_str!("../examples/vault/vault.s")),
            ("escrow", include_str!("../examples/escrow/escrow.s")),
        ] {
            let exp = expand_with_prelude(
                src,
                "_unprotected_std_prelude.inc",
                &crate::modules(vec![]),
                &BTreeMap::new(),
            )
            .unwrap_or_else(|e| panic!("{name} failed to lower: {e}"));
            assert_eq!(
                exp.source.lines().count(),
                src.lines().count(),
                "{name} did not preserve 1-to-1 line count"
            );
        }
    }

    #[test]
    fn typed_pointer_mutation_invalidates_alias() {
        // Destructive loop cursor macro (`acct.snapshot_all`) mutates `accts` (r3)
        // past the end of the account table, so subsequent `[accts.owner]` must fail.
        let snap = "\
.use std.lib
.accounts Accts
  owner
  vault
.end
.proc ix_test, Accts
  acct.snapshot_all accts, r6, r4, r5
  ldxdw owner=r7, [accts.owner]
  exit
";
        let err = expand(snap, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("accts") && err.contains("acct.snapshot_all"),
            "{err}"
        );

        // Overwriting a typed `Account` alias with `pda.bump` or `add64` or `mov64 0` invalidates it.
        for bad_stmt in ["pda.bump owner", "add64 owner, 8", "mov64 owner, 0"] {
            let src = format!(
                "\
.use std.lib
.accounts Accts
  owner
.end
.proc ix_test, Accts
  acct.load accts, owner=r6
  {bad_stmt}
  ldxdw r0, [owner.lamports]
  exit
"
            );
            let err = expand(&src, &crate::modules(vec![]), &BTreeMap::new())
                .expect_err(&format!("expected error after `{bad_stmt}`"));
            assert!(err.contains("owner"), "for `{bad_stmt}` got: {err}");
        }

        // Loading a slot into `accts` itself without rebinding invalidates `accts` (`Accounts`).
        let overwrite_accts = "\
.use std.lib
.accounts Accts
  owner
  vault
.end
.proc ix_test, Accts
  acct.load accts, owner=r6, accts
  ldxdw v=r7, [accts.vault]
  exit
";
        let err = expand(overwrite_accts, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("accts"), "{err}");

        // Reloading the SAME type into a live typed alias (`ldxdw owner, [sp.owner]`) stays valid!
        let reload_same_type = "\
.use std.lib
.accounts Accts
  owner
.end
.proc ix_test, Accts
  .frame
    owner: Account
  .end
  acct.load accts, owner=r6
  stxdw [sp.owner], owner
  ldxdw owner, [sp.owner]
  ldxdw r0, [owner.lamports]
  exit
";
        expand(reload_same_type, &crate::modules(vec![]), &BTreeMap::new()).unwrap();
    }

    #[test]
    fn rhs_type_inference_only_propagates_on_ldxdw_and_mov64_and_resets_frame_slots() {
        // `add64 x=r7, owner` must NOT type `x` as `Account`
        let add_src = "\
.use std.lib
.accounts Accts
  owner
.end
.proc ix_test, Accts
  acct.load accts, owner=r6
  add64 x=r7, owner
  ldxdw r0, [x.lamports]
  exit
";
        let err = expand(add_src, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("untyped"), "{err}");

        // `ldxb tag=r7, [sp.owner]` is caught immediately by the load-width check
        let ldxb_bad_width = "\
.use std.lib
.accounts Accts
  owner
.end
.proc ix_test, Accts
  .frame
    owner: Account
  .end
  ldxb tag=r7, [sp.owner]
  exit
";
        let err = expand(ldxb_bad_width, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("does not match field") && err.contains("ldxdw"),
            "{err}"
        );

        // Explicit byte slice `ldxb tag=r7, [sp.owner + 0]` loads 1 byte, NOT an Account pointer
        let ldxb_src = "\
.use std.lib
.accounts Accts
  owner
.end
.proc ix_test, Accts
  .frame
    owner: Account
  .end
  ldxb tag=r7, [sp.owner + 0]
  ldxdw r0, [tag.lamports]
  exit
";
        let err = expand(ldxb_src, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("untyped"), "{err}");

        // Overwriting an untyped `u64` frame slot with a raw value clears its inferred `Accounts` type
        let reuse_slot = "\
.use std.lib
.accounts Accts
  owner
.end
.proc ix_test, Accts
  .frame
    scratch: u64
  .end
  stxdw [sp.scratch], accts
  stxdw [sp.scratch], r9
  ldxdw x=r4, [sp.scratch]
  ldxdw r0, [x.owner]
  exit
";
        let err = expand(reuse_slot, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("untyped"), "{err}");
    }

    #[test]
    fn accounts_load_and_at_bounds_and_duplicate_rebind_checks() {
        let too_many = "\
.use std.lib
.accounts Pair
  a
  b
.end
.proc ix_test, Pair
  acct.load accts, a=r6, b=r7, c=r8
  exit
";
        let err = expand(too_many, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("loads 3 accounts") && err.contains("only defines 2"),
            "{err}"
        );

        let oob_at = "\
.use std.lib
.accounts Pair
  a
  b
.end
.proc ix_test, Pair
  acct.at x=r6, accts, 2
  exit
";
        let err = expand(oob_at, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("out of bounds") && err.contains("Pair"),
            "{err}"
        );

        let dup_name = "\
.use std.lib
.accounts Pair
  a
  b
.end
.proc ix_test, Pair
  acct.load accts, a=r6, a=r7
  exit
";
        let err = expand(dup_name, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("duplicate inline register binding name"),
            "{err}"
        );

        // Two outputs bound to the same register in one macro call
        let dup_reg = "\
.macro TWO_OUT a, b
  mov64 \\a, 1
  stxdw [r10 - 8], \\a
  mov64 \\b, 2
.endm
.proc ix_test
  TWO_OUT x=r6, y=r6
  exit
";
        let err = expand(dup_reg, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("r6"), "{err}");
    }

    #[test]
    fn bare_and_malformed_directives_and_unbind_validation() {
        for bad in [
            ".proc\n",
            ".let\n",
            ".rebind\n",
            ".live\n",
            ".unbind\n",
            ".struct\n",
            ".accounts\n",
            ".proc p\n  .frame extra\n",
            ".proc p\n  .endproc extra\n",
            ".proc p\n  .unbind never_bound\n",
            ".proc p\n  .unbind r6\n",
            ".struct S\n  a: u64\n.end\n.struct S\n  b: u64\n.end\n",
            ".accounts A\n  x\n.end\n.accounts A\n  y\n.end\n",
        ] {
            let err = expand(bad, &modules(&[]), &BTreeMap::new())
                .expect_err(&format!("expected error for `{bad}`"));
            assert!(err.contains("<input>:"), "expected line info in: {err}");
        }

        // Valid `.unbind` kills alias and prevents subsequent use
        let unbind_ok = "\
.proc ix_test
  .let x = r6
  .unbind x
  add64 r0, x
  exit
";
        let err = expand(unbind_ok, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("x") && err.contains(".unbind"), "{err}");
    }

    #[test]
    fn safety_handles_if_branches_inline_labels_syscall_clobbers_and_v2_insns() {
        // 1. `.if` / `.else` inside a macro only follows the active branch when `defines` is known
        let if_macro = "\
.macro COND_CLOBBER
  .if SBPF_VERSION >= 3
    mov64 r4, 1
  .else
    mov64 r5, 1
  .endif
.endm
.proc ix_test
  .let keep_r5 = r5
  COND_CLOBBER
  add64 r0, keep_r5
  exit
";
        let v3 = BTreeMap::from([("SBPF_VERSION".to_string(), 3)]);
        let v1 = BTreeMap::from([("SBPF_VERSION".to_string(), 1)]);
        // Under v3, only r4 is clobbered -> keep_r5 stays live!
        expand(if_macro, &modules(&[]), &v3).unwrap();
        expand_with_prelude(if_macro, "_p.inc", &modules(&[]), &v3).unwrap();
        // Under v1, r5 IS clobbered -> keep_r5 must be rejected!
        let err = expand(if_macro, &modules(&[]), &v1).unwrap_err();
        assert!(err.contains("keep_r5") && err.contains("r5"), "{err}");
        let err2 = expand_with_prelude(if_macro, "_p.inc", &modules(&[]), &v1).unwrap_err();
        assert!(err2.contains("keep_r5") && err2.contains("r5"), "{err2}");

        // 2. Inline labels inside macros are preserved and analyzed accurately
        let inline_lbl = "\
.macro INLINE_LBL r
  jeq \\r, 0, done_\\@
  mov64 r4, 99
done_\\@: mov64 r5, 1
.endm
.proc ix_test
  .let saved = r5
  INLINE_LBL r6
  add64 r0, saved
  exit
";
        let err = expand(inline_lbl, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("saved") && err.contains("r5"), "{err}");

        // 3. Caller parameter clobbering a staged syscall argument register before `call`
        let syscall_clash = "\
.macro LOG_WITH_TMP ptr, tmp
  mov64 r1, \\ptr
  ldxdw \\tmp, [r1 + 0]
  mov64 r2, \\tmp
  call sol_log_
.endm
.proc ix_test
  LOG_WITH_TMP r6, r1
  exit
";
        let err = expand(syscall_clash, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("r1") && err.contains("syscall"), "{err}");

        // Safe when `\tmp` does not collide with staged r1/r2
        let syscall_ok = "\
.macro LOG_WITH_TMP ptr, tmp
  mov64 r1, \\ptr
  ldxdw \\tmp, [r1 + 0]
  mov64 r2, \\tmp
  call sol_log_
.endm
.proc ix_test
  LOG_WITH_TMP r6, r4
  exit
";
        expand(syscall_ok, &modules(&[]), &BTreeMap::new()).unwrap();

        // 4. `uhmul64` / `bswap64` kill aliases on destination register
        for insn in ["uhmul64 r6, r7", "shmul64 r6, r7", "bswap64 r6"] {
            let src = format!(
                "\
.proc ix_test
  .let val = r6
  {insn}
  add64 r0, val
  exit
"
            );
            let err = expand(&src, &modules(&[]), &BTreeMap::new())
                .expect_err(&format!("expected `{insn}` to kill `val`"));
            assert!(err.contains("val") && err.contains("r6"), "{err}");
        }

        // 5. `parse_reg` rejects non-canonical spellings like `r01` / `r00`, so `r01` is
        // a valid identifier and NOT confused with `r1`.
        let r01_alias = "\
.proc ix_test
  .let r01 = r6
  add64 r0, r01
  exit
";
        let out = expand(r01_alias, &modules(&[]), &BTreeMap::new()).unwrap();
        assert!(out.contains("add64 r0, r6"), "{out}");

        // 6. Monotone lattice: conditional write of unread value followed by different origin
        // overwrite at the merge point is caught!
        let merge_unread = "\
.macro COND_OVERWRITE a, b
  jeq \\a, 0, skip_\\@
  mov64 \\a, 1
skip_\\@:
  mov64 \\b, 2
.endm
.proc ix_test
  COND_OVERWRITE r6, r6
  exit
";
        let err = expand(merge_unread, &modules(&[]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("r6"), "{err}");
    }

    #[test]
    fn macro_arg_lint_covers_broad_stdlib_surface() {
        let cases_err = [
            // `STD_IS_ZERO32`: dst_flag == tmp, dst_flag == base, tmp == base
            ("STD_IS_ZERO32 r6, r7, 0, r6", "r6"),
            ("STD_IS_ZERO32 r6, r6, 0, r7", "r6"),
            ("STD_IS_ZERO32 r6, r7, 0, r7", "r7"),
            // `STD_IX_SYSVAR_AT`: dst == acct, dst == idx
            (
                "STD_IX_SYSVAR_AT r6, r6, 0, STD_ERR_INVALID_ARGUMENT, r4",
                "r6",
            ),
            (
                "STD_IX_SYSVAR_AT r6, r7, r6, STD_ERR_INVALID_ARGUMENT, r4",
                "r6",
            ),
            // `STD_PDA_CHECK`: prog in r1 clobbered by `mov64 r1, \seeds`
            ("STD_PDA_CHECK r6, 2, r1, r7, STD_ERR_INVALID_SEEDS", "r1"),
            // `STD_PDA_FIND`: prog in r2 clobbered by `mov64 r2, \n`
            (
                "STD_PDA_FIND r1, 2, r2, r7, STD_ERR_INVALID_SEEDS, STD_ERR_INVALID_SEEDS",
                "r2",
            ),
            // `STD_MEMCPY`: swapped r2, r1 clobbers src before move
            ("STD_MEMCPY r2, r1, r3", "r1"),
            // `STD_SPL_SET_AUTHORITY`: new_auth_ptr in r0 clobbered by `mov64 r0, r10`
            ("STD_SPL_SET_AUTHORITY r6, r7, r8, 0, r0, 0, 0", "r0"),
            // `STD_MERKLE_VERIFY_SHA256`: leaf_ptr in r0 clobbered by `mov64 r0, \proof_len`
            (
                "STD_MERKLE_VERIFY_SHA256 r6, r0, r8, r9, STD_ERR_INVALID_ARGUMENT",
                "r0",
            ),
            // `STD_LAMPORTS_TRANSFER`: t0 == from, t0 == r0
            (
                "STD_LAMPORTS_TRANSFER r6, r7, r8, STD_ERR_INSUFFICIENT_FUNDS, r6",
                "r6",
            ),
            (
                "STD_LAMPORTS_TRANSFER r6, r7, r8, STD_ERR_INSUFFICIENT_FUNDS, r0",
                "r0",
            ),
            // `STD_ACCT_REALLOC`: t0 == r0, t0 == acct
            ("STD_ACCT_REALLOC r6, r7, STD_ERR_INVALID_REALLOC, r0", "r0"),
            ("STD_ACCT_REALLOC r6, r7, STD_ERR_INVALID_REALLOC, r6", "r6"),
            // `STD_CHECKED_ADD`: dst == r0
            ("STD_CHECKED_ADD r0, r6, STD_ERR_ARITHMETIC_OVERFLOW", "r0"),
        ];

        for (call_line, expected_reg) in cases_err {
            let src =
                format!(".use std.lib\n.globl entrypoint\nentrypoint:\n  {call_line}\n  exit\n");
            let err = expand(&src, &crate::modules(vec![]), &BTreeMap::new())
                .expect_err(&format!("expected aliasing error for `{call_line}`"));
            assert!(
                err.contains(expected_reg),
                "for `{call_line}` expected `{expected_reg}` in error, got: {err}"
            );
        }

        let cases_ok = [
            "STD_IS_ZERO32 r6, r7, 0, r4",
            "STD_IX_SYSVAR_AT r6, r7, r4, STD_ERR_INVALID_ARGUMENT, r4",
            "STD_PDA_CHECK r1, 2, r3, r7, STD_ERR_INVALID_SEEDS",
            "STD_PDA_FIND r1, 2, r3, r7, STD_ERR_INVALID_SEEDS, STD_ERR_INVALID_SEEDS",
            "STD_MEMCPY r1, r2, r3",
            "STD_SPL_SET_AUTHORITY r6, r7, r8, 0, r9, 0, 0",
            "STD_MERKLE_VERIFY_SHA256 r6, r7, r8, r9, STD_ERR_INVALID_ARGUMENT",
            "STD_LAMPORTS_TRANSFER r6, r7, r8, STD_ERR_INSUFFICIENT_FUNDS, r4",
            "STD_ACCT_REALLOC r6, r7, STD_ERR_INVALID_REALLOC, r4",
            "STD_MUL_DIV_CEIL r6, r7, r8, r9, STD_ERR_ARITHMETIC_OVERFLOW",
            "STD_WIDENING_MUL r6, r7, r8, r9",
        ];

        for call_line in cases_ok {
            let src =
                format!(".use std.lib\n.globl entrypoint\nentrypoint:\n  {call_line}\n  exit\n");
            expand(&src, &crate::modules(vec![]), &BTreeMap::new())
                .unwrap_or_else(|e| panic!("expected safe call `{call_line}` to pass, got: {e}"));
        }
    }

    /// Exhaustive small-radix (radix B = 2^3 = 8) Rust-model verification of the
    /// R1 Knuth Algorithm D division loop (no `q >= B` guard + `r1 = 1` ceil
    /// shortcut) and carry-folded widening multiply over ALL 6-bit operands
    /// (127,232 wide triples) — runs on every `cargo test` alongside the full
    /// 64-bit Kani proofs in `src/kani_proofs.rs`.
    #[test]
    fn exhaustive_small_radix_knuth_div_and_widening_mul() {
        const HALF: u32 = 3;
        const BITS: u32 = HALF * 2; // 6-bit word
        const B: u16 = 1 << HALF; // radix 8
        const MASK: u16 = B - 1;
        const WORD_MAX: u16 = (1 << BITS) - 1; // 63

        // 1. Exhaustive carry-folded widening multiply over ALL (a, b) in 0..64 x 0..64
        for a in 0..=WORD_MAX {
            for b in 0..=WORD_MAX {
                let mut r4 = a & MASK;
                let mut r5 = b & MASK;
                let r2 = (r4 * r5) >> HALF;
                let mut r1 = a >> HALF;
                r5 = r5 * r1 + r2;
                let mut r0 = b >> HALF;
                r4 *= r0;
                r1 *= r0;
                r0 = r5 & MASK;
                r4 += r0;
                r1 += r5 >> HALF;
                r1 += r4 >> HALF;
                assert!(r4 <= WORD_MAX && r5 <= WORD_MAX && r1 <= WORD_MAX);
                let lo = a.wrapping_mul(b) & WORD_MAX;
                let got = (r1 << BITS) | lo;
                assert_eq!(got, a * b, "widening_mul({a}, {b})");
            }
        }

        // 2. Exhaustive wide 12-by-6 Knuth division over ALL (hi, lo, d) with d >= B, hi < d
        let mut saw_q_ge_b = 0usize;
        let mut saw_q_eq_b_plus_1 = 0usize;
        let mut saw_rhat_ovf_d1 = 0usize;
        let mut saw_rhat_ovf_d2 = 0usize;
        for d in B..=WORD_MAX {
            for hi in 0..d {
                for lo in 0..=WORD_MAX {
                    let s = d.leading_zeros() - (16 - BITS);
                    let v = (d << s) & WORD_MAX;
                    let un32 = if s == 0 {
                        hi
                    } else {
                        ((hi << s) | (lo >> (BITS - s))) & WORD_MAX
                    };
                    let un10 = (lo << s) & WORD_MAX;
                    let vn1 = v >> HALF;
                    let vn0 = v & MASK;

                    // Digit 1 (no q >= B guard)
                    let mut q1 = un32 / vn1;
                    let mut rhat = un32 % vn1;
                    if q1 >= B {
                        saw_q_ge_b += 1;
                    }
                    if q1 == B + 1 {
                        saw_q_eq_b_plus_1 += 1;
                    }
                    let un1 = un10 >> HALF;
                    let (mut r1, mut r0);
                    loop {
                        r1 = (rhat << HALF) | un1;
                        r0 = vn0 * q1;
                        assert!(r0 <= WORD_MAX, "q1 * vn0 overflowed");
                        if r0 <= r1 {
                            break;
                        }
                        q1 -= 1;
                        rhat += vn1;
                        if rhat >= B {
                            saw_rhat_ovf_d1 += 1;
                            r1 = ((rhat << HALF) | un1) & WORD_MAX;
                            r0 = vn0 * q1;
                            break;
                        }
                    }
                    let un21 = r1.wrapping_sub(r0) & WORD_MAX;

                    // Digit 2 (no q >= B guard + r1 = 1 shortcut)
                    let mut q0 = un21 / vn1;
                    let mut rhat = un21 % vn1;
                    let un0 = un10 & MASK;
                    let rem_flag;
                    loop {
                        r1 = (rhat << HALF) | un0;
                        r0 = vn0 * q0;
                        assert!(r0 <= WORD_MAX, "q0 * vn0 overflowed");
                        if r0 <= r1 {
                            rem_flag = r1 - r0;
                            break;
                        }
                        q0 -= 1;
                        rhat += vn1;
                        if rhat >= B {
                            saw_rhat_ovf_d2 += 1;
                            rem_flag = 1;
                            break;
                        }
                    }
                    let q = (q1 << HALF) | q0;
                    let n = (hi << BITS) | lo;
                    assert_eq!(q, n / d, "div({hi}, {lo}, {d})");
                    assert_eq!(rem_flag == 0, n.is_multiple_of(d), "rem({hi}, {lo}, {d})");
                }
            }
        }
        assert!(saw_q_ge_b > 0 && saw_q_eq_b_plus_1 > 0);
        assert!(saw_rhat_ovf_d1 > 0 && saw_rhat_ovf_d2 > 0);
    }

    #[test]
    fn named_macro_args_reorder_and_preserve_safety_checks() {
        // Out-of-order named args, mixed positional+named, and named+inline rebind
        let src = "\
.use std.lib
.accounts Accts
  owner
  vault
  sys
.end
.proc ix_test, Accts
  acct.load accts, owner=r6, vault=r7, sys=r8
  ldxdw amount=r9, [r2 + 1]
  sys.transfer lamports: amount, sysprog: sys, to: vault, from: owner
  pda.begin stage: stage=r2, seeds: seeds=r1
  spl.transfer owner, vault, auth: owner, token_prog: sys, amount: amount, signers: 0, nsigners: 0
  mov64 r0, 0
  exit
";
        let exp = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(exp.source.lines().count(), src.lines().count());
        assert!(
            exp.source.contains("STD_SYS_TRANSFER r6, r7, r8, r9"),
            "{}",
            exp.source
        );
        assert!(
            exp.source.contains("STD_PDA_BEGIN r1, r2"),
            "{}",
            exp.source
        );
        assert!(
            exp.source
                .contains("STD_SPL_TRANSFER r6, r7, r6, r8, r9, 0, 0"),
            "{}",
            exp.source
        );

        // Static aliasing lint still fires through named arguments
        let bad_alias = "\
.use std.lib
.globl entrypoint
entrypoint:
  require.mem_eq32 base1: r6, disp1: 0, base2: r7, disp2: 0, err: err.invalid_argument, tmp: r0
  exit
";
        let err = expand(bad_alias, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("r0"), "{err}");

        // Unknown parameter name lists valid params
        let bad_param = "\
.use std.lib
.globl entrypoint
entrypoint:
  sys.transfer sender: r6, to: r7, sysprog: r8, lamports: r9
  exit
";
        let err = expand(bad_param, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("no parameter `sender`") && err.contains("from"),
            "{err}"
        );

        // Duplicate parameter (positional + named)
        let dup_param = "\
.use std.lib
.globl entrypoint
entrypoint:
  sys.transfer r6, from: r6, to: r7, sysprog: r8, lamports: r9
  exit
";
        let err = expand(dup_param, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("duplicate argument for parameter `from`"),
            "{err}"
        );

        // Missing required parameter
        let missing_param = "\
.use std.lib
.globl entrypoint
entrypoint:
  sys.transfer from: r6, to: r7, sysprog: r8
  exit
";
        let err = expand(missing_param, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("missing required parameter") && err.contains("lamports"),
            "{err}"
        );

        // Positional after named
        let pos_after = "\
.use std.lib
.globl entrypoint
entrypoint:
  sys.transfer from: r6, r7, sysprog: r8, lamports: r9
  exit
";
        let err = expand(pos_after, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("cannot follow named arguments"), "{err}");

        // Named argument on raw CPU instruction rejected
        let on_insn = "\
.globl entrypoint
entrypoint:
  mov64 dst: r0, src: 0
  exit
";
        let err = expand(on_insn, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("only supported on macro calls"), "{err}");

        // Named argument on variadic macro rejected
        let on_vararg = "\
.use std.lib
.globl entrypoint
entrypoint:
  DISPATCH instruction1: ix_a
ix_a:
  exit
";
        let err = expand(on_vararg, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("variadic macro"), "{err}");

        // Two-arg pair bound to single named parameter rejected
        let pair_in_named = "\
.use std.lib
.struct S
  key: pubkey
.end
.accounts A
  acc S
.end
.proc ix_t, A
  acct.load accts, acc=r6
  std.memcpy32 dst: acc.data.key, doff: 0, src: r7, soff: 0, tmp: r3
  exit
";
        let err = expand(pair_in_named, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("two-argument"), "{err}");
    }

    #[test]
    fn pda_seeds_lowers_1_to_1_and_chunks_long_strings() {
        let src = "\
.use std.lib
.struct State
  seed: u64
  bump: u8
.end
.accounts Accts
  owner
  state State
.end
.proc ix_test, Accts
  .frame
    id: u64
  .end
  acct.load accts, owner=r6, state=r7
  ldxb bump=r8, [state.data.bump]
  pda.seeds seeds=r1, stage=r2, r0, \"charybdis_long_seed_25_bb\", owner.key, [sp.id], [state.data.seed], [r9 + 1]:4, bump:u8
  pda.check seeds, 6, r5, state, err.invalid_seeds
  mov64 r0, 0
  exit
";
        let exp = expand_with_prelude(
            src,
            "_unprotected_std_prelude.inc",
            &crate::modules(vec![]),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(exp.source.lines().count(), src.lines().count());
        assert!(
            exp.source
                .contains("__unprotected_std_pda_seeds_0 r1, r2, r0")
        );
        assert!(
            exp.prelude
                .contains(".macro __unprotected_std_pda_seeds_0 _seeds, _stage, _tmp")
        );
        // 25-byte ASCII string -> 6x4-byte stw immediates + 1-byte stb (no lddw)
        assert!(
            exp.prelude.contains("stw [\\_stage + 0],"),
            "{}",
            exp.prelude
        );
        assert!(
            exp.prelude.contains("stdw [\\_seeds + 8], 25"),
            "{}",
            exp.prelude
        );
        assert!(
            exp.prelude.contains("stdw [\\_seeds + 24], 32"),
            "{}",
            exp.prelude
        );
        assert!(
            exp.prelude.contains("stdw [\\_seeds + 40], 8"),
            "{}",
            exp.prelude
        );
        assert!(
            exp.prelude.contains("stdw [\\_seeds + 56], 8"),
            "{}",
            exp.prelude
        );
        assert!(
            exp.prelude.contains("stdw [\\_seeds + 72], 4"),
            "{}",
            exp.prelude
        );
        assert!(
            exp.prelude.contains("stdw [\\_seeds + 88], 1"),
            "{}",
            exp.prelude
        );
        let generated = exp
            .prelude
            .split(".macro __unprotected_std_pda_seeds_0")
            .nth(1)
            .unwrap();
        assert!(!generated.contains(".rodata"), "{generated}");

        // Flat expand() also injects the generated helper macro cleanly
        let flat = expand(src, &crate::modules(vec![]), &BTreeMap::new()).unwrap();
        assert!(flat.contains(".macro __unprotected_std_pda_seeds_0"));
        assert!(flat.contains("__unprotected_std_pda_seeds_0 r1, r2, r0"));

        // Error: string > 32 bytes
        let too_long = "\
.use std.lib
.globl entrypoint
entrypoint:
  pda.seeds r1, r2, r0, \"012345678901234567890123456789012\"
  exit
";
        let err = expand(too_long, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("1..=32 bytes"), "{err}");

        // Error: seed reads register overwritten by pda.seeds (r2 is stage)
        let bad_overlap = "\
.use std.lib
.accounts Accts
  owner
.end
.proc ix_t, Accts
  ldxdw owner=r2, [accts.owner]
  pda.seeds seeds=r1, stage=r2, r0, \"x\", owner.key
  exit
";
        let err = expand(bad_overlap, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("overwritten by `pda.seeds`"), "{err}");

        // Error: untyped memory operand without explicit `:len`
        let untyped_mem = "\
.use std.lib
.globl entrypoint
entrypoint:
  pda.seeds r1, r2, r0, [r9 + 8]
  exit
";
        let err = expand(untyped_mem, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("explicit byte length"), "{err}");

        // Error: missing std.pda
        let no_pda = "\
.globl entrypoint
entrypoint:
  pda.seeds r1, r2, r0, \"ok\"
  exit
";
        let err = expand(no_pda, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("requires `std.pda`"), "{err}");
    }

    #[test]
    fn load_store_width_matches_typed_fields() {
        let header = "\
.use std.lib
.struct Item
  flag: u8
  tag:  u16
  cnt:  u32
  amt:  u64
  key:  pubkey
  tiny: [u8; 3]
.end
.accounts A
  item Item
.end
.proc ix_t, A
  .frame
    slot64: u64
  .end
  acct.load accts, item=r6
";
        // Bad scalar widths must fail with a suggestion
        let bad_cases = [
            ("ldxw r0, [item.data.amt]", "ldxdw"),
            ("ldxdw r0, [item.data.flag]", "ldxb"),
            ("ldxdw r0, [item.data.tag]", "ldxh"),
            ("ldxdw r0, [item.data.cnt]", "ldxw"),
            ("stw [item.data.amt], 1", "stdw"),
            ("stxdw [item.data.cnt], r0", "stxw"),
            ("ldxw r0, [item.lamports]", "ldxdw"),
            ("ldxdw r0, [item.is_signer]", "ldxb"),
            ("ldxw r0, [sp.slot64]", "ldxdw"),
            ("ldxw r0, [item.data.tiny]", "exceeds"),
        ];
        for (stmt, want) in bad_cases {
            let src = format!("{header}  {stmt}\n  exit\n");
            let err = expand(&src, &crate::modules(vec![]), &BTreeMap::new())
                .expect_err(&format!("expected width error for `{stmt}`"));
            assert!(
                err.contains(want),
                "for `{stmt}` expected `{want}` in `{err}`"
            );
        }

        // Valid widths + multi-byte word access + explicit offset slicing must pass
        let ok_src = format!(
            "{header}\
  ldxb r0, [item.data.flag]
  ldxh r0, [item.data.tag]
  ldxw r0, [item.data.cnt]
  ldxdw r0, [item.data.amt]
  ldxdw r0, [item.data.key]
  ldxb r0, [item.data.amt + 0]
  ldxh r0, [item.data.tiny]
  stxdw [sp.slot64], r0
  exit
"
        );
        expand(&ok_src, &crate::modules(vec![]), &BTreeMap::new()).unwrap();
    }

    #[test]
    fn pda_seeds_folds_constant_offsets_and_elides_zero() {
        let src = "\
.use std.lib
.accounts A
  tok Token
.end
.proc ix_t, A
  acct.load accts, tok=r7
  pda.seeds seeds=r1, stage=r2, r0, [tok.data.owner], [tok.data.mint], [r7 + 0]:8
  exit
";
        let out = expand(src, &crate::modules(vec![]), &BTreeMap::new()).unwrap();
        // Multi-term positive offset folds into a single add64
        assert!(
            out.contains("add64 \\_tmp, ACCT_DATA + SPL_ACCT_OWNER"),
            "{out}"
        );
        // Zero-only offset skips mov64/add64 and stores base register directly
        assert!(out.contains("stxdw [\\_seeds + 32], r7"), "{out}");
    }

    #[test]
    fn optimized_stdlib_macros_lower_and_resolve() {
        let src = "\
.use std.lib
.accounts A
  a
  b
.end
.globl entrypoint
entrypoint:
  std.dispatch_from 1, ix_one
.proc ix_one, A
  .frame
    rent_out: u64
  .end
  acct.load accts, a=r6, b=r7
  require.ptr_neq a, b, err.invalid_argument
  sysvar.rent RENT_SLOT
  sysvar.rent_min_balance_fast r8, 128, RENT_SLOT, err.arithmetic_overflow
  stxdw [sp.rent_out], r8
  std.fail32 42
";
        let out = expand(src, &crate::modules(vec![]), &BTreeMap::new()).unwrap();
        assert!(out.contains("DISPATCH_FROM 1, ix_one"), "{out}");
        assert!(
            out.contains("STD_REQUIRE_PTR_NEQ r6, r7, STD_ERR_INVALID_ARGUMENT"),
            "{out}"
        );
        assert!(
            out.contains(
                "STD_RENT_MIN_BALANCE_FAST r8, 128, RENT_SLOT, STD_ERR_ARITHMETIC_OVERFLOW"
            ),
            "{out}"
        );
        assert!(out.contains("STD_FAIL32 42"), "{out}");
    }

    #[test]
    fn std_fail_auto_narrows_small_constants_and_acct_close_zero_resolves() {
        let src = "\
.use std.assert
.use std.account
.use std.error
.equ ERR_CUSTOM, 7
.accounts Pair
  a
  b
.end
.proc ix, Pair
  acct.load accts, a=r6, b=r7
  acct.close_zero a, b, ERR_CUSTOM
  std.fail ERR_CUSTOM
  std.fail 99
  std.fail err.invalid_argument
";
        let out = expand(src, &crate::modules(vec![]), &BTreeMap::new()).unwrap();
        assert!(
            out.contains("STD_ACCT_CLOSE_ZERO r6, r7, ERR_CUSTOM"),
            "{out}"
        );
        assert!(out.contains("STD_FAIL32 ERR_CUSTOM"), "{out}");
        assert!(out.contains("STD_FAIL32 99"), "{out}");
        assert!(out.contains("STD_FAIL STD_ERR_INVALID_ARGUMENT"), "{out}");
    }

    #[test]
    fn immediates_wider_than_32_bits_are_rejected_outside_lddw() {
        let expand_err = |body: &str| {
            let src = format!(".use std.lib\n.proc ix\n{body}  exit\n");
            expand(&src, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err()
        };
        // Primitive instruction: builtin error codes are `n << 32`.
        let err = expand_err("  mov64 r0, err.invalid_argument\n");
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        // String immediate longer than 4 bytes.
        let err = expand_err("  jeq r2, \"escrow\", done\ndone:\n");
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        // Literal passed through a macro into a 32-bit slot.
        let err = expand_err("  math.min r6, 3000000000\n");
        assert!(err.contains("math.min"), "{err}");
        let err = expand_err("  std.fail32 err.invalid_argument\n");
        assert!(err.contains("std.fail32"), "{err}");

        let err = expand_err("  ldxdw r0, [r7 + 40000]\n");
        assert!(err.contains("16-bit displacement"), "{err}");

        // `lddw`, 32-bit patterns on 32-bit ops, and negatives stay legal.
        let ok = "\
.use std.lib
.proc ix
  lddw r1, \"escrow\"
  lddw r0, err.invalid_argument
  and32 r1, 0xffffffff
  and64 r3, -8
  math.min r6, 2000000000
  exit
";
        expand(ok, &crate::modules(vec![]), &BTreeMap::new()).unwrap();
    }

    #[test]
    fn std_fail_is_not_narrowed_for_redefined_or_conditional_symbols() {
        let src = "\
.use std.assert
.equ ERR_A, 0x300000000
.if ABI == 1
.equ ERR_B, 0x300000000
.else
.equ ERR_B, 3
.endif
.proc ix
  std.fail ERR_A
  std.fail ERR_B
.equ ERR_A, 3
";
        let defines = BTreeMap::from([("ABI".to_string(), 1)]);
        let out = expand(src, &crate::modules(vec![]), &defines).unwrap();
        assert!(out.contains("STD_FAIL ERR_A"), "{out}");
        assert!(out.contains("STD_FAIL ERR_B"), "{out}");
    }

    #[test]
    fn struct_field_beyond_i16_displacement_is_rejected() {
        let src = "\
.use std.lib
.struct Big
  disc: u8
  buf: [u8; 40000]
  authority: pubkey
.end
.accounts Accts
  state Big
.end
.proc ix, Accts
  acct.load accts, state=r7
  ldxb r0, [state.data.disc]
  ldxdw r0, [state.data.authority]
  exit
";
        let err = expand(src, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("Big__authority") && err.contains("16-bit displacement"),
            "{err}"
        );
    }

    #[test]
    fn frame_placement_and_pda_seed_offset_expressions() {
        let two_frames = "\
.use std.lib
.proc ix
  .frame
    a: u64
  .end
  .frame
    b: u64
  .end
  exit
";
        let err = expand(two_frames, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("already has a `.frame`"), "{err}");

        let late_frame = "\
.use std.lib
.proc ix
  sysvar.clock CLK
  .frame
    a: u64
  .end
  exit
";
        let err = expand(late_frame, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
        assert!(err.contains("earlier stack allocation"), "{err}");

        // Parenthesized and doubly-signed offsets are passed directly to the
        // assembler as `add64 \_tmp, 0 <tail>` so signs are preserved.
        for tail in ["- (40 - 8)", "- -8", "+ -8"] {
            let seeds = format!(
                ".use std.lib\n.proc ix\n  pda.seeds seeds=r1, stage=r2, r0, [r10 {tail}]:8\n  exit\n"
            );
            let out = expand(&seeds, &crate::modules(vec![]), &BTreeMap::new()).unwrap();
            assert!(out.contains(&format!("add64 \\_tmp, 0 {tail}")), "{out}");
        }
    }

    #[test]
    fn out_of_range_immediate_in_imported_module_code_is_rejected() {
        let load = modules(&[("helpers", "helper_fn:\n  mov64 r0, 0x200000000\n  exit\n")]);
        let src = ".use helpers\nentrypoint:\n  call helper_fn\n  exit\n";
        let err = expand_with_prelude(src, "p.inc", &load, &BTreeMap::new()).unwrap_err();
        assert!(
            err.contains("imported module") && err.contains("does not fit the 32-bit operand"),
            "{err}"
        );
    }

    #[test]
    fn post_lowering_checks_via_expand_with_prelude() {
        let std_defs = || BTreeMap::from([("SBPF_VERSION".to_string(), 3), ("ABI".to_string(), 1)]);
        let run = |pre: &str, body: &str, extra_defs: &[(&str, i64)]| {
            let mut defs = std_defs();
            for &(k, v) in extra_defs {
                defs.insert(k.to_string(), v);
            }
            let src = format!(
                ".use std.lib\n{pre}.globl entrypoint\nentrypoint:\n.proc ix\n{body}  exit\n"
            );
            expand_with_prelude(&src, "_prelude.inc", &crate::modules(vec![]), &defs)
        };

        // Finding 1 & 13: STD_FAIL32 has no global guard symbol, accepts registers,
        // and still rejects >32-bit constants.
        let exp = run(
            ".equ STD_FAIL32_CHK, 42\n",
            "  std.fail32 1\n  std.fail32 r6\n  mov64 r0, STD_FAIL32_CHK\n",
            &[],
        )
        .unwrap();
        assert!(!exp.prelude.contains("STD_FAIL32_CHK"), "{}", exp.prelude);
        let err = run("", "  std.fail32 err.invalid_argument\n", &[]).unwrap_err();
        assert!(err.contains("std.fail32"), "{err}");

        // Finding 2 & 14a: single load at 32760 / 32748 is valid; 32-byte pair
        // compare at 32760 overflows on its +8 load.
        for pad in [32672, 32660] {
            let pre = format!(
                ".struct St\n  pad: [u8; {pad}]\n  key: pubkey\n.end\n.accounts Accts\n  st St\n.end\n"
            );
            run(
                &pre,
                "  .let st = r7 : Account<St>\n  ldxdw r1, [st.data.key]\n",
                &[],
            )
            .unwrap();
        }
        let pre_near =
            ".struct St\n  pad: [u8; 32672]\n  key: pubkey\n.end\n.accounts Accts\n  st St\n.end\n";
        let err = run(
            pre_near,
            "  .let st = r7 : Account<St>\n  require.mem_eq32 st.data.key, st.key, 9, r1\n",
            &[],
        )
        .unwrap_err();
        assert!(err.contains("16-bit displacement"), "{err}");

        // Finding 3: inactive `.if 0` arm is skipped.
        run(
            ".equ BIGC, 0x100000000\n",
            "  .if 0\n  mov64 r0, BIGC\n  .endif\n  mov64 r0, 7\n",
            &[],
        )
        .unwrap();

        // Decision 4: 0xffffffff on mov64 stays rejected and mentions -1.
        let err = run("", "  mov64 r0, 0xffffffff\n", &[]).unwrap_err();
        assert!(
            err.contains("does not fit the 32-bit operand") && err.contains("-1"),
            "{err}"
        );

        // Finding 5, 14c & Decision 15: non-allocating insn before `.frame`,
        // `.if`/`.else` `.frame`s, and slot allocated before `.proc` are allowed.
        run(
            "",
            "  mov64 r6, 42\n  .frame\n    saved: u64\n  .end\n  stxdw [sp.saved], r6\n",
            &[],
        )
        .unwrap();
        run(
            "",
            "  .if ABI == 1\n  .frame\n    a: u64\n  .end\n  .else\n  .frame\n    b: u64\n  .end\n  .endif\n  mov64 r0, 3\n",
            &[],
        )
        .unwrap();
        let before_proc = "\
.use std.lib
.globl entrypoint
entrypoint:
  sysvar.clock PRE_CLK
.proc ix
  .frame
    a: u64
  .end
  stxdw [sp.a], r6
  exit
";
        expand_with_prelude(
            before_proc,
            "_prelude.inc",
            &crate::modules(vec![]),
            &std_defs(),
        )
        .unwrap();

        // Finding 6: `.equ` aliasing `err.*` and string immediates.
        let err = run(
            ".equ MY_ERR, err.invalid_argument\n",
            "  mov64 r0, MY_ERR\n",
            &[],
        )
        .unwrap_err();
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        let err = run(".equ TAG, \"escrow\"\n", "  jeq r2, TAG, d\nd:\n", &[]).unwrap_err();
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        let exp = run(
            ".equ MY_ERR, err.invalid_argument\n",
            "  std.fail MY_ERR\n",
            &[],
        )
        .unwrap();
        assert!(exp.source.contains("STD_FAIL MY_ERR"), "{}", exp.source);

        // Finding 7: hex literals >= 2^63 reinterpreted as i64.
        run("", "  and64 r3, 0xfffffffffffffff8\n", &[]).unwrap();
        let err = run("", "  jeq r4, 0xafaf6d1f0d989bed, d\nd:\n", &[]).unwrap_err();
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        let err = run("", "  require.eq r4, 0xafaf6d1f0d989bed, 9\n", &[]).unwrap_err();
        assert!(err.contains("require.eq"), "{err}");
        let err = run("", "  ldxdw r0, [r7 + 0xffffffffffff0008]\n", &[]).unwrap_err();
        assert!(err.contains("16-bit displacement"), "{err}");

        // Finding 8: config defines on the CLI `expand_with_prelude` path are not
        // marked ambiguous — wide defines are rejected and small ones narrow `std.fail`.
        let err = run("", "  mov64 r0, BIG\n", &[("BIG", 0x2_0000_0000)]).unwrap_err();
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        let err = run("", "  math.min r6, BIG\n", &[("BIG", 0x2_0000_0000)]).unwrap_err();
        assert!(err.contains("math.min"), "{err}");
        let err = run("", "  ldxdw r0, [r7 + OFF]\n", &[("OFF", 40000)]).unwrap_err();
        assert!(err.contains("16-bit displacement"), "{err}");
        let exp = run("", "  std.fail MYERR\n", &[("MYERR", 42)]).unwrap();
        assert!(exp.source.contains("STD_FAIL32 MYERR"), "{}", exp.source);

        // Finding 9: struct offsets in all forms.
        let big = ".struct Big\n  buf: [u8; 40000]\n  authority: pubkey\n  n: u64\n.end\n";
        for (extra_pre, body) in [
            ("", "  .let s = r7 : Big\n  stxdw [s.n], r1\n"),
            ("", "  ldxdw r0, [r7 + Big.authority]\n"),
            ("", "  ldxdw r0, [r7 + Big.size]\n"),
            (".equ OFF, Big.size\n", "  ldxdw r0, [r7 + OFF]\n"),
            ("", "  std.memcpy32 r8, 0, r7, Big.authority, r0\n"),
        ] {
            let err = run(&format!("{big}{extra_pre}"), body, &[]).unwrap_err();
            assert!(err.contains("16-bit displacement"), "for `{body}`: {err}");
        }
        run(big, "  add64 r7, Big.size\n", &[]).unwrap();

        // Finding 10 & 11: `pda.seeds` 32-bit pointer arithmetic checks vs far fields.
        let err = run(
            "",
            "  pda.seeds seeds=r1, stage=r2, r0, [r7 + 3000000000]:8\n",
            &[],
        )
        .unwrap_err();
        assert!(err.contains("pda.seeds"), "{err}");
        let err = run(
            "",
            "  pda.seeds seeds=r1, stage=r2, r0, [r7 + 2000000000 + 2000000000]:8\n",
            &[],
        )
        .unwrap_err();
        assert!(err.contains("pda.seeds"), "{err}");
        let acb = format!("{big}.accounts Accts\n  st Big\n.end\n");
        run(
            &acb,
            "  .let st = r7 : Account<Big>\n  pda.seeds seeds=r1, stage=r2, r0, st.data.authority\n",
            &[],
        )
        .unwrap();
        run(
            &acb,
            "  .let st = r7 : Account<Big>\n  pda.seeds seeds=r1, stage=r2, r0, [st.data.authority]\n",
            &[],
        )
        .unwrap();

        // Finding 12: conditional, redefined, in-macro `.equ`, and unknown `.if`.
        let err = run(
            ".if ABI == 1\n.equ BIGC, 0x200000000\n.endif\n",
            "  mov64 r0, BIGC\n",
            &[],
        )
        .unwrap_err();
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        let err = run(
            ".equ BIGC, 0x200000000\n.equ BIGC, 0x300000000\n",
            "  mov64 r0, BIGC\n",
            &[],
        )
        .unwrap_err();
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        let err = run(
            ".macro M v\n.equ TMPV, \\v\nmov64 r0, TMPV\n.endm\n",
            "  M 0x200000000\n",
            &[],
        )
        .unwrap_err();
        assert!(err.contains("in macro `M`"), "{err}");
        run(
            ".equ LIM, 3000000000\n.macro SETLIM\n.equ LIM, 5\n.endm\n",
            "  SETLIM\n  mov64 r0, LIM\n",
            &[],
        )
        .unwrap();
        // Unknown `.if` condition: neither arm errors and assigned symbols become unknown.
        run(
            ".equ X, 0x200000000\n.if UNKNOWN_COND\n.equ X, 5\nmov64 r0, 0x200000000\n.endif\n",
            "  mov64 r0, X\n",
            &[],
        )
        .unwrap();

        // Finding 14b & 14d: `hor64` accepts full 32-bit patterns; `[r10 + -8]:8` works.
        run("", "  hor64 r1, 0xdeadbeef\n", &[]).unwrap();
        let err = run("", "  hor64 r1, 0x100000000\n", &[]).unwrap_err();
        assert!(err.contains("does not fit the 32-bit operand"), "{err}");
        run(
            "",
            "  pda.seeds seeds=r1, stage=r2, r0, [r10 + -8]:8\n",
            &[],
        )
        .unwrap();
    }

    #[test]
    fn trailing_slash_and_semicolon_comments_do_not_hide_aliasing() {
        assert_eq!(strip_comment("mov64 r0, 1 // x"), "mov64 r0, 1 ");
        assert_eq!(strip_comment("mov64 r0, 1 ; x"), "mov64 r0, 1 ");
        assert_eq!(strip_comment("  buf: [u8; 4] # x"), "  buf: [u8; 4] ");
        assert_eq!(strip_comment(".ascii \"a;//b\""), ".ascii \"a;//b\"");

        for comment in ["// tmp", "; tmp"] {
            let src = format!(
                ".use std.lib\n.proc ix\n  require.owner r6, r5, err.illegal_owner, r0 {comment}\n  exit\n"
            );
            let plain =
                ".use std.lib\n.proc ix\n  require.owner r6, r5, err.illegal_owner, r0\n  exit\n";
            let want = expand(plain, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
            let got = expand(&src, &crate::modules(vec![]), &BTreeMap::new()).unwrap_err();
            assert_eq!(got, want);
        }
    }
}
