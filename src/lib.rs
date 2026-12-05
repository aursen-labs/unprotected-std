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
//! Config symbols (`SBPF_VERSION`, `ABI`) come from `charybdis.toml` or the
//! command line and are emitted as `.equ` and substituted into `.if`
//! conditions, because the upstream `.if` evaluator takes number literals only.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

/// ponytail: errors are strings — the only consumer prints them. Swap for a
/// typed enum when something needs to match on the variant.
pub type Result<T> = std::result::Result<T, String>;

/// Expand every `.use` in `src`.
///
/// `load` maps a module path (`"std.cpi"`) to its source. `defines` are
/// emitted as `.equ` and substituted into `.if` conditions.
pub fn expand(
    src: &str,
    load: &dyn Fn(&str) -> Result<String>,
    defines: &BTreeMap<String, i64>,
) -> Result<String> {
    let mut out = String::new();
    for (name, value) in defines {
        out.push_str(&format!(".equ {name}, {value}\n"));
    }
    let mut expander = Expander {
        load,
        defines,
        emitted: BTreeMap::new(),
        out,
    };
    expander.module(src, "<input>", "<input>", None, &BTreeSet::new())?;
    Ok(expander.out)
}

/// Module loader: the filesystem first, then the compiled-in `std/`, so a
/// project vendors nothing but can still override `std/cpi.s` locally.
pub fn modules(paths: Vec<PathBuf>) -> impl Fn(&str) -> Result<String> {
    let files = fs_modules(paths);
    move |module: &str| files(module).or_else(|e| builtin(module).map(str::to_string).ok_or(e))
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
        let relative = format!("{}.s", module.replace('.', "/"));
        paths
            .iter()
            .map(|dir| dir.join(&relative))
            .find_map(|path| fs::read_to_string(path).ok())
            .ok_or_else(|| {
                let tried: Vec<String> = paths
                    .iter()
                    .map(|dir| dir.join(&relative).display().to_string())
                    .collect();
                if tried.is_empty() {
                    format!("module `{module}` not found")
                } else {
                    format!("module `{module}` not found (tried {})", tried.join(", "))
                }
            })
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
    match text.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16),
        None => text.parse(),
    }
    .map_err(|_| format!("`{text}` is not an integer"))
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

struct Expander<'a> {
    load: &'a dyn Fn(&str) -> Result<String>,
    defines: &'a BTreeMap<String, i64>,
    /// Module -> the definitions already written out. A repeat `.use` emits
    /// only what it adds, which doubles as the include guard.
    emitted: BTreeMap<String, BTreeSet<String>>,
    out: String,
}

impl Expander<'_> {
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
        let items = split_items(src);
        let keep: BTreeSet<String> = match want {
            Some(want) => needed(&items, want),
            None => items.iter().filter_map(|item| item.name.clone()).collect(),
        };
        let first = !self.emitted.contains_key(module);
        let done = self.emitted.entry(module.to_string()).or_default();
        let fresh: BTreeSet<String> = keep.difference(done).cloned().collect();
        done.extend(keep);
        if !first && fresh.is_empty() {
            return Ok(());
        }
        let keeps = |item: &Item| match &item.name {
            Some(name) => fresh.contains(name),
            None => first,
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
            for (n, line) in item.text.lines().enumerate() {
                let trimmed = line.trim();
                if !is_use(trimmed) {
                    if emit {
                        self.out.push_str(&substitute(line, self.defines));
                        self.out.push('\n');
                    }
                    continue;
                }
                // A `.use` inside a dropped definition is dropped with it. One
                // in the preamble runs even on a repeat visit, because this
                // visit may need more from the child than the last one did.
                if !emit && item.name.is_some() {
                    continue;
                }

                let at = format!("{origin}:{}", item.start + n);
                let (child, imports) =
                    parse_use(trimmed).ok_or_else(|| format!("{at}: malformed `.use`"))?;
                let path =
                    module_path(child).ok_or_else(|| format!("{at}: bad module name `{child}`"))?;
                let source = (self.load)(child).map_err(|e| format!("{at}: {e}"))?;
                if let Some(names) = &imports {
                    let exported = exports(&source);
                    for name in names {
                        if !exported.contains(*name) {
                            return Err(format!(
                                "{at}: `{child}` does not define `{name}` ({path})"
                            ));
                        }
                    }
                }

                // No import list and nothing pruned above: take the module
                // whole. Otherwise keep the listed names plus the unresolved
                // ones inherited from here up.
                let child_want = (imports.is_some() || want.is_some()).then(|| {
                    let mut want = extra.clone();
                    want.extend(imports.iter().flatten().map(ToString::to_string));
                    want
                });
                if emit {
                    self.out.push_str(&format!("# --- .use {child} ({path})\n"));
                }
                self.module(&source, &path, child, child_want.as_ref(), &extra)?;
            }
        }
        Ok(())
    }
}

/// A definition with the comment block above it, or — when `name` is `None` —
/// lines that belong to no definition (file header, `.use`, loose directives)
/// and so go to every importer.
struct Item {
    name: Option<String>,
    text: String,
    /// 1-based line of `text`'s first line in the source, for error messages.
    start: usize,
}

enum Def {
    Macro,
    Equ,
    Label,
}

/// The definition a line opens, if it opens one.
fn def(trimmed: &str) -> Option<(String, Def)> {
    let (name, kind) = if let Some(rest) = trimmed.strip_prefix(".macro ") {
        (rest.split_whitespace().next()?, Def::Macro)
    } else if let Some(rest) = trimmed.strip_prefix(".equ ") {
        (rest.split(',').next()?.trim(), Def::Equ)
    } else {
        (trimmed.split_once(':')?.0, Def::Label)
    };
    is_ident(name).then(|| (name.to_string(), kind))
}

/// Cut a module into individually droppable pieces. A `.macro` runs to
/// `.endm`, an `.equ` is one line, a label runs to the next definition.
fn split_items(src: &str) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    let mut pending = String::new();
    let mut pending_start = 1;
    let mut open: Option<Item> = None;
    let mut in_macro = false;

    for (n, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if in_macro {
            let item = open.as_mut().expect("a macro is open");
            item.text.push_str(line);
            item.text.push('\n');
            if trimmed == ".endm" {
                items.extend(open.take());
                in_macro = false;
            }
            continue;
        }
        match def(trimmed) {
            Some((name, kind)) => {
                items.extend(open.take());
                let start = if pending.is_empty() {
                    n + 1
                } else {
                    pending_start
                };
                let mut text = std::mem::take(&mut pending);
                text.push_str(line);
                text.push('\n');
                let item = Item {
                    name: Some(name),
                    text,
                    start,
                };
                match kind {
                    Def::Equ => items.push(item),
                    Def::Macro => {
                        open = Some(item);
                        in_macro = true;
                    }
                    Def::Label => open = Some(item),
                }
            }
            // Inside a label body, or a comment waiting for the definition it
            // documents — except a `.use` or other directive, which stands
            // alone and is never dropped.
            None => match open.as_mut() {
                Some(item) => {
                    item.text.push_str(line);
                    item.text.push('\n');
                }
                None => {
                    if pending.is_empty() {
                        pending_start = n + 1;
                    }
                    pending.push_str(line);
                    pending.push('\n');
                    if !trimmed.is_empty() && !trimmed.starts_with('#') {
                        items.push(Item {
                            name: None,
                            text: std::mem::take(&mut pending),
                            start: pending_start,
                        });
                    }
                }
            },
        }
    }
    items.extend(open);
    if !pending.is_empty() {
        items.push(Item {
            name: None,
            text: pending,
            start: pending_start,
        });
    }
    items
}

/// Identifiers a definition's *code* mentions. Comments are skipped, so a doc
/// line naming a macro does not drag it in.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter_map(|line| line.split('#').next())
        .flat_map(|code| code.split(|c: char| !(c.is_alphanumeric() || c == '_')))
        .filter(|word| is_ident(word))
}

/// `want` plus every definition in the same module it reaches — a macro is
/// dead weight without the `.equ`s and macros its body names.
///
/// ponytail: fixpoint over a Vec, O(items² · words). Modules are ~100 lines;
/// index by name if one ever isn't.
fn needed(items: &[Item], want: &BTreeSet<String>) -> BTreeSet<String> {
    let names: BTreeSet<&str> = items.iter().filter_map(|i| i.name.as_deref()).collect();
    let mut keep: BTreeSet<String> = want
        .iter()
        .filter(|want| names.contains(want.as_str()))
        .cloned()
        .collect();
    loop {
        let grown: BTreeSet<String> = items
            .iter()
            .filter(|item| item.name.as_deref().is_some_and(|n| keep.contains(n)))
            .flat_map(|item| words(&item.text))
            .filter(|word| names.contains(word) && !keep.contains(*word))
            .map(str::to_string)
            .collect();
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

/// `.use a.b : x, y` -> `("a.b", Some(["x", "y"]))`.
fn parse_use(trimmed: &str) -> Option<(&str, Option<Vec<&str>>)> {
    let rest = trimmed.strip_prefix(".use")?;
    let rest = rest.split('#').next()?;
    let (module, imports) = match rest.split_once(':') {
        Some((module, names)) => {
            let names: Vec<&str> = names
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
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
    split_items(src)
        .into_iter()
        .filter_map(|i| i.name)
        .collect()
}

/// Replace define names with their values, on `.if` lines only — upstream
/// `.if` evaluates number literals and nothing else. Narrow on purpose:
/// rewriting every line would clobber labels that share a name.
fn substitute<'a>(line: &'a str, defines: &BTreeMap<String, i64>) -> Cow<'a, str> {
    if defines.is_empty() || !line.trim_start().starts_with(".if") {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while !rest.is_empty() {
        let end = match rest.find(|c: char| !(c.is_alphanumeric() || c == '_')) {
            Some(0) => rest.chars().next().map_or(1, char::len_utf8),
            Some(end) => end,
            None => rest.len(),
        };
        let (word, tail) = rest.split_at(end);
        match defines.get(word) {
            Some(value) => out.push_str(&value.to_string()),
            None => out.push_str(word),
        }
        rest = tail;
    }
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
            ".macro STD_ACCT_NEXT ",
            ".macro STD_PROGRAM_ID ",
            ".macro STD_REQUIRE_SIGNER ",
            ".macro STD_REQUIRE_NOT_DUP ",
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
            ".macro STD_ACCT_NTH ",
            ".macro STD_IX_DATA ",
        ] {
            assert!(!out.contains(name), "kept unused {name}\n{out}");
        }
    }

    /// A named import from std.pda reaches across modules: the compare it
    /// invokes in std.assert, the exit it invokes there, and the input-layout
    /// offset it names — and nothing else from those modules.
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
            ".macro STD_PDA_STAGE8 ",
            ".macro STD_REQUIRE_MEM_EQ32 ",
            ".macro STD_FAIL ",
            ".equ STD_PDA_MARKER,",
            ".equ STD_PDA_ADDR,",
            ".equ ACCT_KEY,",
        ] {
            assert!(out.contains(name), "missing {name}\n{out}");
        }
        for name in [
            ".macro STD_PDA_FIND ",
            ".macro STD_REQUIRE_SIGNER ",
            ".macro STD_REQUIRE_MEM32 ",
            ".macro STD_ACCT_NEXT ",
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
                "DISPATCH8_BEGIN".to_string(),
                "DISPATCH8_CASE".to_string(),
                "DISPATCH8_END".to_string(),
                "DISPATCH_WITH_R2".to_string(),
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

    /// The CPI builder reaches into std.stack for its regions and reuses
    /// STD_CPI_INFO and the account cursor for each pushed account.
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
            ".macro STD_CPI_INFO ",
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
            "# charybdis.toml\n[program]\nsbpf_version = \"v3\"\nabi = 0\nmask = 0x10\n",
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
}
