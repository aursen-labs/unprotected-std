//! `charybdis` — `sbpf`'s CLI with `.use` expansion in front of it.
//!
//! Arguments are forwarded to `sbpf` verbatim, so every subcommand and flag is
//! whatever the installed `sbpf` accepts. The commands that assemble (`build`,
//! `test`, `e2e`) first expand `src/<name>/<name>.s` into
//! `.charybdis/src/<name>/<name>.s` and run the assembler from there.
//!
//! ponytail: a wrapper process, not a fork of the toolchain — `sbpf` stays the
//! only thing that knows how to assemble, deploy and test.

use {
    charybdis::{Result, expand, modules, parse_config},
    std::{
        collections::BTreeMap,
        env, fs,
        path::{Path, PathBuf},
        process::{Command, ExitCode},
    },
};

/// Where expanded sources go. Mirrors the project's `src/` layout, because
/// that is the layout `sbpf build` walks.
const WORK: &str = ".charybdis";

/// Applied when `charybdis.toml` is silent.
const DEFAULTS: [(&str, i64); 2] = [("SBPF_VERSION", 3), ("ABI", 1)];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<bool> {
    match args.first().map(String::as_str) {
        Some("build") => build(&args[1..]),
        // `sbpf test` builds when `deploy/` is empty and `sbpf e2e` always
        // does — either way it would assemble the unexpanded source.
        Some("test") => Ok(build(&[])? && sbpf(args, Path::new("."))?),
        Some("e2e") => {
            let mut deploy = vec!["deploy".to_string()];
            deploy.extend_from_slice(&args[1..]);
            Ok(build(&[])?
                && sbpf(&deploy, Path::new("."))?
                && sbpf(&["test".to_string()], Path::new("."))?)
        }
        // `sbpf clean` knows about `.sbpf`, not about the work tree.
        Some("clean") => {
            let _ = fs::remove_dir_all(WORK);
            sbpf(args, Path::new("."))
        }
        _ => sbpf(args, Path::new(".")),
    }
}

/// Expand every program under `src/`, then hand the work tree to `sbpf build`.
fn build(args: &[String]) -> Result<bool> {
    let defines = config()?;
    // `sbpf build` names the keypair after its cwd, so the work tree carries
    // the project's own directory name: `.charybdis/<project>/src/...`.
    let cwd = env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let project = cwd.file_name().unwrap_or("program".as_ref());
    let work = Path::new(WORK).join(project);
    let work = work.as_path();

    let entries = fs::read_dir("src").map_err(|e| {
        format!(
            "src: {e}. Run this from the root of an sbpf project, or create one with `charybdis \
             init`."
        )
    })?;
    for entry in entries {
        let dir = entry.map_err(|e| format!("src: {e}"))?.path();
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let input = dir.join(format!("{name}.s"));
        if !input.is_file() {
            continue;
        }
        let source = fs::read_to_string(&input).map_err(|e| format!("{}: {e}", input.display()))?;
        let load = modules(vec![dir.clone(), PathBuf::from(".")]);
        let expanded = expand(&source, &load, &defines)?;

        let output = work.join(&dir).join(format!("{name}.s"));
        let parent = output.parent().expect("joined path has a parent");
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        fs::write(&output, expanded).map_err(|e| format!("{}: {e}", output.display()))?;
    }

    let mut args = args.to_vec();
    if !args.iter().any(|a| a == "-a" || a.starts_with("--arch")) {
        args.push("-a".into());
        args.push(format!("v{}", defines["SBPF_VERSION"]));
    }
    absolute_deploy_dir(&mut args)?;
    args.insert(0, "build".into());
    sbpf(&args, work)
}

/// `charybdis.toml` beside the project root. Absent is fine — the defaults are
/// the answer then.
fn config() -> Result<BTreeMap<String, i64>> {
    let mut defines: BTreeMap<String, i64> = DEFAULTS
        .iter()
        .map(|(name, value)| (name.to_string(), *value))
        .collect();
    let path = Path::new("charybdis.toml");
    if path.is_file() {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        defines.extend(parse_config(&text).map_err(|e| format!("{}: {e}", path.display()))?);
    }
    Ok(defines)
}

/// `sbpf build` runs with the work tree as its cwd, so its deploy directory has
/// to be absolute or the `.so` and the keypair land inside `.charybdis`.
fn absolute_deploy_dir(args: &mut Vec<String>) -> Result<()> {
    let cwd = env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let absolute = |dir: &str| cwd.join(dir).display().to_string();

    for i in 0..args.len() {
        if let Some(dir) = args[i].strip_prefix("--deploy-dir=") {
            args[i] = format!("--deploy-dir={}", absolute(dir));
            return Ok(());
        }
        if (args[i] == "-d" || args[i] == "--deploy-dir") && i + 1 < args.len() {
            args[i + 1] = absolute(&args[i + 1].clone());
            return Ok(());
        }
    }
    args.push("-d".into());
    args.push(absolute("deploy"));
    Ok(())
}

fn sbpf(args: &[String], dir: &Path) -> Result<bool> {
    Command::new("sbpf")
        .args(args)
        .current_dir(dir)
        .status()
        .map(|status| status.success())
        .map_err(|e| format!("running `sbpf`: {e} — install it with `cargo install sbpf`"))
}
