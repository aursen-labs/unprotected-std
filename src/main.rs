//! `unprotected-std` — `sbpf`'s CLI with `.use` expansion in front of it.
//!
//! Arguments are forwarded to `sbpf` verbatim, so every subcommand and flag is
//! whatever the installed `sbpf` accepts. The commands that assemble (`build`,
//! `test`, `e2e`) first expand `src/<name>/<name>.s` into
//! `.unprotected-std/<project>/src/<name>/<name>.s` and run the assembler from there.
//!
//! ponytail: a wrapper process, not a fork of the toolchain — `sbpf` stays the
//! only thing that knows how to assemble, deploy and test.

use {
    std::{
        collections::BTreeMap,
        env, fs,
        path::{Path, PathBuf},
        process::{Command, ExitCode},
    },
    unprotected_std::{Result, expand_with_prelude, modules, parse_config, parse_value},
};

/// Where expanded sources go. Mirrors the project's `src/` layout, because
/// that is the layout `sbpf build` walks.
const WORK: &str = ".unprotected-std";

/// Generated per-program prelude containing config defines and expanded `.use`
/// modules. Using `.inc` keeps `sbpf build` from treating it as a program.
const PRELUDE: &str = "_unprotected_std_prelude.inc";

/// Applied when `unprotected-std.toml` is silent.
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
    let mut defines = config()?;
    if let Some(arch) = extract_arch(args)? {
        defines.insert("SBPF_VERSION".to_string(), arch);
    }

    // `sbpf build` names the keypair after its cwd, so the work tree carries
    // the project's own directory name: `.unprotected-std/<project>/src/...`.
    let cwd = env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let project = cwd.file_name().unwrap_or("program".as_ref());
    let work = Path::new(WORK).join(project);

    // Clear stale expanded programs so deleted or renamed sources don't linger
    // and get re-emitted into `deploy/`.
    let work_src = work.join("src");
    if work_src.exists() {
        fs::remove_dir_all(&work_src).map_err(|e| format!("{}: {e}", work_src.display()))?;
    }

    let entries = fs::read_dir("src").map_err(|e| {
        format!(
            "src: {e}. Run this from the root of an sbpf project, or create one with `unprotected-std \
             init`."
        )
    })?;
    let mut count = 0usize;
    for entry in entries {
        let dir = entry.map_err(|e| format!("src: {e}"))?.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let input = dir.join(format!("{name}.s"));
        if !input.is_file() {
            continue;
        }
        let source = fs::read_to_string(&input).map_err(|e| format!("{}: {e}", input.display()))?;
        let load = modules(vec![dir.clone(), PathBuf::from(".")]);
        let expanded = expand_with_prelude(&source, PRELUDE, &load, &defines)?;

        let out_dir = work.join(&dir);
        fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
        // Copy sibling files (e.g. `.include` targets) before writing the expanded entrypoint.
        copy_siblings(&dir, &out_dir, &input)?;
        if !expanded.prelude.is_empty() {
            let prelude = out_dir.join(PRELUDE);
            fs::write(&prelude, expanded.prelude)
                .map_err(|e| format!("{}: {e}", prelude.display()))?;
        }
        let output = out_dir.join(format!("{name}.s"));
        fs::write(&output, expanded.source).map_err(|e| format!("{}: {e}", output.display()))?;
        count += 1;
    }

    if count == 0 {
        return Err(
            "no programs found under `src/<name>/<name>.s` — run from an sbpf project root".into(),
        );
    }

    let mut args = args.to_vec();
    if !has_arch_flag(&args) {
        args.push("-a".into());
        args.push(format!("v{}", defines["SBPF_VERSION"]));
    }
    absolute_deploy_dir(&mut args)?;
    args.insert(0, "build".into());
    sbpf(&args, &work)
}

/// Copy non-entrypoint files in `src_dir` into `dst_dir` so `.include` works.
fn copy_siblings(src_dir: &Path, dst_dir: &Path, entry: &Path) -> Result<()> {
    for item in fs::read_dir(src_dir).map_err(|e| format!("{}: {e}", src_dir.display()))? {
        let path = item
            .map_err(|e| format!("{}: {e}", src_dir.display()))?
            .path();
        if path == entry {
            continue;
        }
        let Some(file_name) = path.file_name() else {
            continue;
        };
        let target = dst_dir.join(file_name);
        if path.is_dir() {
            fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
            copy_siblings(&path, &target, entry)?;
        } else if path.is_file() {
            fs::copy(&path, &target)
                .map_err(|e| format!("copy {} -> {}: {e}", path.display(), target.display()))?;
        }
    }
    Ok(())
}

fn has_arch_flag(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "-a"
            || a.starts_with("--arch")
            || (a.starts_with("-a") && !a.starts_with("--") && a.len() > 2)
    })
}

/// Extract `-a v0`, `-av0`, `--arch v0`, or `--arch=v0` as an integer version.
fn extract_arch(args: &[String]) -> Result<Option<i64>> {
    for i in 0..args.len() {
        let a = args[i].as_str();
        if let Some(val) = a.strip_prefix("--arch=") {
            return parse_value(val)
                .map(Some)
                .map_err(|e| format!("--arch: {e}"));
        }
        if (a == "-a" || a == "--arch") && i + 1 < args.len() {
            return parse_value(&args[i + 1])
                .map(Some)
                .map_err(|e| format!("{a}: {e}"));
        }
        if let Some(val) = a.strip_prefix("-a")
            && !a.starts_with("--")
            && !val.is_empty()
        {
            return parse_value(val).map(Some).map_err(|e| format!("-a: {e}"));
        }
    }
    Ok(None)
}

/// `unprotected-std.toml` beside the project root. Absent is fine — the defaults are
/// the answer then.
fn config() -> Result<BTreeMap<String, i64>> {
    let mut defines: BTreeMap<String, i64> = DEFAULTS
        .iter()
        .map(|(name, value)| (name.to_string(), *value))
        .collect();
    let path = Path::new("unprotected-std.toml");
    if path.is_file() {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        defines.extend(parse_config(&text).map_err(|e| format!("{}: {e}", path.display()))?);
    } else if Path::new("charybdis.toml").is_file() {
        // The project's former name: defaulting here would silently change the
        // target version and ABI.
        return Err("charybdis.toml is no longer read; rename it to unprotected-std.toml".into());
    }
    Ok(defines)
}

/// `sbpf build` runs with the work tree as its cwd, so its deploy directory has
/// to be absolute or the `.so` and the keypair land inside `.unprotected-std`.
fn absolute_deploy_dir(args: &mut Vec<String>) -> Result<()> {
    let cwd = env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let absolute = |dir: &str| cwd.join(dir).display().to_string();

    for i in 0..args.len() {
        if let Some(dir) = args[i].strip_prefix("--deploy-dir=") {
            args[i] = format!("--deploy-dir={}", absolute(dir));
            return Ok(());
        }
        if (args[i] == "-d" || args[i] == "--deploy-dir") && i + 1 < args.len() {
            args[i + 1] = absolute(&args[i + 1]);
            return Ok(());
        }
        if let Some(dir) = args[i].strip_prefix("-d")
            && !args[i].starts_with("--")
            && !dir.is_empty()
        {
            args[i] = format!("-d{}", absolute(dir));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_arch_parses_all_flag_forms() {
        let s = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(extract_arch(&s(&[])).unwrap(), None);
        assert_eq!(extract_arch(&s(&["-a", "v0"])).unwrap(), Some(0));
        assert_eq!(extract_arch(&s(&["-av2"])).unwrap(), Some(2));
        assert_eq!(extract_arch(&s(&["--arch", "v1"])).unwrap(), Some(1));
        assert_eq!(extract_arch(&s(&["--arch=v3"])).unwrap(), Some(3));
        assert!(extract_arch(&s(&["-a", "bad"])).is_err());
    }

    #[test]
    fn absolute_deploy_dir_rewrites_attached_and_separate_flags() {
        let mut args: Vec<String> = vec!["-dout".into()];
        absolute_deploy_dir(&mut args).unwrap();
        assert_eq!(args.len(), 1);
        assert!(
            args[0].starts_with("-d") && args[0].ends_with("/out"),
            "{args:?}"
        );

        let mut args: Vec<String> = vec!["-d".into(), "out".into()];
        absolute_deploy_dir(&mut args).unwrap();
        assert_eq!(args.len(), 2);
        assert!(args[1].ends_with("/out"), "{args:?}");

        let mut args: Vec<String> = vec!["--deploy-dir=out".into()];
        absolute_deploy_dir(&mut args).unwrap();
        assert_eq!(args.len(), 1);
        assert!(
            args[0].starts_with("--deploy-dir=") && args[0].ends_with("/out"),
            "{args:?}"
        );

        let mut args: Vec<String> = vec![];
        absolute_deploy_dir(&mut args).unwrap();
        assert_eq!(args.len(), 2);
        assert_eq!(args[0], "-d");
        assert!(args[1].ends_with("/deploy"), "{args:?}");
    }
}
