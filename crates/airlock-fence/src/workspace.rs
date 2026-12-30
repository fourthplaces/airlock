//! Per-agent non-nested OS workspace cage (`WorkspaceCageSpec`).
//!
//! Enforces a deny-first `$HOME` wall locked strictly to ONE workspace directory (plus any
//! explicitly user-granted `extra_allowed_paths`), preventing hidden scripts (`python3`, `node`,
//! `build.rs`, `npm postinstall`) from reading or writing sibling repositories or private folders,
//! while pinning outbound network traffic strictly to `AirlockHost`'s authenticated local proxy.

use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};

use crate::{case_insensitive_regex_literal, escape_quoted};

/// Environment variable set by `AirlockHost::spawn_daemon_with_blind_proxy` so child runtime
/// spawners (`mothership-runtimes`) know which loopback proxy port to pin in every agent's cage.
pub const AIRLOCK_PROXY_PORT_ENV: &str = "AIRLOCK_PROXY_PORT";

/// Specification for a single non-nested per-agent OS kernel cage (macOS Seatbelt / Linux bwrap).
#[derive(Debug, Clone)]
pub struct WorkspaceCageSpec {
    pub worktree_path: PathBuf,
    pub extra_allowed_paths: Vec<PathBuf>,
    /// Subpaths strictly inside `worktree_path` (or `extra_allowed_paths`) that MUST be
    /// kernel-cut out (`PrivateLocalOnly` enclaves / foreign mounts). Enforced last-match-wins
    /// on macOS Seatbelt (`deny file-read* file-write*` + parent-rename `file-write-unlink` lock)
    /// and overlaid with `--tmpfs` on Linux `bwrap`.
    pub denied_subpaths: Vec<PathBuf>,
    /// True for editable worktree sessions; false for Plan / ReadOnly / CleanRoom.
    pub writable: bool,
    /// True for Local-Only private rooms (zero external egress, zero proxy).
    pub local_only: bool,
    pub home_dir: Option<PathBuf>,
    /// Runtime-specific state dirs (e.g., `~/.claude` for Claude ONLY, `~/.codex` for Codex ONLY).
    pub runtime_state_dirs: Vec<PathBuf>,
    /// Optional git worktree metadata dir (`.git/worktrees/<name>`).
    pub git_worktree_dir: Option<PathBuf>,
    /// Optional shared parent `.git` dir (scoped strictly to `objects` and `refs/heads/mothership`).
    pub git_common_dir: Option<PathBuf>,
    /// Loopback port of `AirlockHost`'s authenticated egress proxy (when running under `mothership-host`).
    pub airlock_proxy_port: Option<u16>,
    /// Loopback port of `mothershipd` (for `hook-gate` and `mothership mcp` IPC only).
    pub daemon_loopback_port: Option<u16>,
    /// Optional private per-invocation temp directory; when set, global `/tmp` and
    /// `/var/folders` are omitted from Seatbelt read/write allows.
    pub temp_dir: Option<PathBuf>,
    /// Opt-in flag allowing unrestricted outbound network when `local_only` is false
    /// and `airlock_proxy_port` is `None`; otherwise fails closed.
    pub allow_unrestricted_network: bool,
}

fn canon_best_effort(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    // Canonicalize the deepest existing ancestor so symlinks like `/var` -> `/private/var`
    // match `canon_wt` even if `p` does not exist yet.
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            missing.push(name.to_os_string());
        }
        if let Ok(mut canon_parent) = fs::canonicalize(parent) {
            for comp in missing.into_iter().rev() {
                canon_parent.push(comp);
            }
            return canon_parent;
        }
        cur = parent;
    }
    p.to_path_buf()
}

fn push_subpath(out: &mut String, path: &Path) {
    let _ = writeln!(out, "  (subpath \"{}\")", escape_quoted(&path.to_string_lossy()));
}

fn push_literal(out: &mut String, path: &Path) {
    let _ = writeln!(out, "  (literal \"{}\")", escape_quoted(&path.to_string_lossy()));
}

/// Collects all parent ancestor directories of `path` so `realpath()` / `getcwd()` can stat
/// path components without granting `file-read-data` (directory listing) on `$HOME` or sibling dirs.
fn collect_ancestors(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut set = std::collections::BTreeSet::new();
    for p in paths {
        let mut cur = p.as_path();
        while let Some(parent) = cur.parent() {
            if !parent.as_os_str().is_empty() {
                set.insert(parent.to_path_buf());
            }
            cur = parent;
        }
    }
    set.into_iter().collect()
}

/// Emits a single non-nested, deny-first macOS Seatbelt profile locked strictly to
/// `spec.worktree_path` (+ `spec.extra_allowed_paths`), blocking sibling folders under `$HOME`.
pub fn emit_workspace_seatbelt(spec: &WorkspaceCageSpec) -> String {
    let canon_wt = canon_best_effort(&spec.worktree_path);
    let canon_extras: Vec<PathBuf> = spec
        .extra_allowed_paths
        .iter()
        .map(|p| canon_best_effort(p))
        .collect();
    let canon_denied: Vec<PathBuf> = spec
        .denied_subpaths
        .iter()
        .map(|p| canon_best_effort(p))
        .collect();
    let canon_home = spec.home_dir.as_deref().map(canon_best_effort);
    let canon_state_dirs: Vec<PathBuf> = spec
        .runtime_state_dirs
        .iter()
        .map(|p| canon_best_effort(p))
        .collect();
    let canon_temp = spec.temp_dir.as_deref().map(canon_best_effort);

    let mut stat_targets = vec![canon_wt.clone()];
    stat_targets.extend(canon_extras.iter().cloned());
    stat_targets.extend(canon_state_dirs.iter().cloned());
    if let Some(ref td) = canon_temp {
        stat_targets.push(td.clone());
    }
    if let Some(ref g) = spec.git_worktree_dir {
        stat_targets.push(canon_best_effort(g));
    }
    if let Some(ref g) = spec.git_common_dir {
        stat_targets.push(canon_best_effort(g));
    }
    let ancestors = collect_ancestors(&stat_targets);

    let mut out = String::with_capacity(4096);
    let _ = writeln!(&mut out, ";; @generated by airlock-fence WorkspaceCageSpec (deny-first 1-folder wall)");
    let _ = writeln!(&mut out, "(version 1)");
    let _ = writeln!(&mut out, "(deny default)");
    let _ = writeln!(&mut out, "(allow process-exec process-fork sysctl-read signal ipc-posix-shm*)");
    let _ = writeln!(&mut out, "(allow mach-lookup)");

    // 1. Metadata-only stat on ancestors so realpath/getcwd succeed without exposing sibling folders.
    let _ = writeln!(&mut out, "(allow file-read-metadata");
    for anc in &ancestors {
        push_literal(&mut out, anc);
    }
    if let Some(ref h) = canon_home {
        push_literal(&mut out, h);
    }
    let _ = writeln!(&mut out, ")");

    // 2. Read-only OS & dev-toolchain paths + temp dirs (NO raw `$HOME` read!).
    let _ = writeln!(&mut out, "(allow file-read*");
    for lit in ["/", "/etc", "/private", "/private/var", "/var", "/tmp", "/private/tmp"] {
        let _ = writeln!(&mut out, "  (literal \"{lit}\")");
    }
    for sub in [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library/Apple",
        "/Library/Frameworks",
        "/Library/Preferences",
        "/Library/Developer",
        "/Applications",
        "/opt/homebrew",
        "/nix",
        "/dev",
        "/etc",
        "/private/var/db",
        "/private/var/select",
        "/private/etc",
    ] {
        let _ = writeln!(&mut out, "  (subpath \"{sub}\")");
    }
    if let Some(ref td) = canon_temp {
        push_subpath(&mut out, td);
    } else {
        for sub in ["/private/tmp", "/tmp", "/private/var/folders", "/var/folders"] {
            let _ = writeln!(&mut out, "  (subpath \"{sub}\")");
        }
    }
    // Granted workspace + explicit extra folders ONLY
    push_subpath(&mut out, &canon_wt);
    for ex in &canon_extras {
        push_subpath(&mut out, ex);
    }
    // Scoped git metadata for linked worktrees
    if let Some(ref wt_git) = spec.git_worktree_dir {
        push_subpath(&mut out, &canon_best_effort(wt_git));
    }
    if let Some(ref common_git) = spec.git_common_dir {
        push_subpath(&mut out, &canon_best_effort(common_git));
    }
    // Scoped dev-toolchain caches & binaries under `$HOME` (never sibling repos or Documents!)
    if let Some(ref h) = canon_home {
        for rel in [
            ".rustup",
            ".cargo/bin",
            ".cargo/registry",
            ".cargo/git",
            ".nvm",
            ".fnm",
            ".volta",
            ".asdf",
            ".mise",
            ".local/bin",
            ".local/share",
            ".npm",
            ".pnpm-store",
            ".bun",
            ".pyenv",
            ".rbenv",
            ".cache",
            "Library/Caches",
        ] {
            push_subpath(&mut out, &h.join(rel));
        }
        // Read-only git identity & global gitignore so `git status`/`git commit` work cleanly
        push_literal(&mut out, &h.join(".gitconfig"));
        push_subpath(&mut out, &h.join(".config/git"));
    }
    // Runtime's own narrow state dir(s)
    for st in &canon_state_dirs {
        push_subpath(&mut out, st);
    }
    // Claude Code stores its state file at `~/.claude.json` (+ atomic `.tmp`/`.lock` siblings)
    // alongside `~/.claude/`; allow ONLY when `~/.claude` is explicitly granted for this agent.
    let claude_state_enabled = canon_home.as_ref().is_some_and(|h| {
        let claude_dir = h.join(".claude");
        canon_state_dirs.iter().any(|st| st == &claude_dir)
    });
    if claude_state_enabled
        && let Some(ref h) = canon_home
    {
        let escaped_home = escape_quoted(&h.to_string_lossy()).replace('.', "[.]");
        let _ = writeln!(&mut out, "  (regex #\"^{escaped_home}/[.]claude[.]json([.].+)?$\")");
    }
    let _ = writeln!(&mut out, ")");

    // 3. Narrow write grants: `/dev/null`, PTYs, temp, runtime state, and (ONLY when writable) this 1 workspace!
    let _ = writeln!(&mut out, "(allow file-write*");
    for lit in ["/dev/null", "/dev/zero", "/dev/tty", "/dev/ptmx", "/dev/dtracehelper", "/dev/urandom", "/dev/random"] {
        let _ = writeln!(&mut out, "  (literal \"{lit}\")");
    }
    let _ = writeln!(&mut out, "  (regex #\"^/dev/ttys[0-9]+$\")");
    let _ = writeln!(&mut out, "  (regex #\"^/dev/pty[a-z][0-9a-f]$\")");
    let _ = writeln!(&mut out, "  (subpath \"/dev/fd\")");
    if let Some(ref td) = canon_temp {
        push_subpath(&mut out, td);
    } else {
        for sub in ["/tmp", "/private/tmp", "/private/var/folders", "/var/folders"] {
            let _ = writeln!(&mut out, "  (subpath \"{sub}\")");
        }
    }
    for st in &canon_state_dirs {
        push_subpath(&mut out, st);
    }
    if claude_state_enabled
        && let Some(ref h) = canon_home
    {
        let escaped_home = escape_quoted(&h.to_string_lossy()).replace('.', "[.]");
        let _ = writeln!(&mut out, "  (regex #\"^{escaped_home}/[.]claude[.]json([.].+)?$\")");
    }
    if let Some(ref h) = canon_home {
        for cache_rel in [".cargo/registry", ".cargo/git", ".npm", ".pnpm-store", ".cache", "Library/Caches"] {
            push_subpath(&mut out, &h.join(cache_rel));
        }
    }
    if spec.writable {
        push_subpath(&mut out, &canon_wt);
        for ex in &canon_extras {
            push_subpath(&mut out, ex);
        }
        if let Some(ref wt_git) = spec.git_worktree_dir {
            let cw = canon_best_effort(wt_git);
            push_subpath(&mut out, &cw);
            if let Some(ref common_git) = spec.git_common_dir {
                let cc = canon_best_effort(common_git);
                if cw != cc {
                    push_subpath(&mut out, &cc.join("objects"));
                    push_subpath(&mut out, &cc.join("refs/heads/mothership"));
                }
            }
        }
    }
    let _ = writeln!(&mut out, ")");

    // 4. Last-match-wins HARD WRITE DENIES (persistence, repo control metadata, main/master)
    let _ = writeln!(&mut out, "(deny file-write*");
    let _ = writeln!(
        &mut out,
        "  (regex #\"(^|/)[.][gG][iI][tT]/([hH][oO][oO][kK][sS]|[cC][oO][nN][fF][iI][gG])(/|$)\")"
    );
    push_subpath(&mut out, &canon_wt.join(".claude"));
    push_subpath(&mut out, &canon_wt.join(".codex"));
    push_literal(&mut out, &canon_wt.join(".mcp.json"));
    if let Some(ref common_git) = spec.git_common_dir {
        let cc = canon_best_effort(common_git);
        push_subpath(&mut out, &cc.join("hooks"));
        push_literal(&mut out, &cc.join("config"));
        push_literal(&mut out, &cc.join("refs/heads/main"));
        push_literal(&mut out, &cc.join("refs/heads/master"));
    }
    for persist_file in [
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".gitconfig",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        ".netrc",
    ] {
        let ci = case_insensitive_regex_literal(persist_file);
        let _ = writeln!(&mut out, "  (regex #\"/{ci}$\")");
    }
    if let Some(ref h) = canon_home {
        for pdir in ["Library/LaunchAgents", "Library/Application Scripts", ".mothership"] {
            push_subpath(&mut out, &h.join(pdir));
        }
    }
    let _ = writeln!(&mut out, ")");

    // 5. Last-match-wins HARD READ + WRITE DENIES (un-overridable secrets & host credentials).
    // Note: personal folders like `~/Documents`, `~/Desktop`, `~/Downloads` are ALREADY
    // kernel-denied by default (because `$HOME` is never granted wholesale), so omitting them
    // from this last-match-wins override allows a user who explicitly opens a project inside
    // `~/Documents/my-book` or clicks "Grant folder" on `~/Downloads/assets` to work cleanly.
    let _ = writeln!(&mut out, "(deny file-read* file-write*");
    for secret_rx in [
        "(^|/)[.][eE][nN][vV]$",
        "(^|/)[.][eE][nN][vV][.].*$",
        "(^|/).*[.][kK][eE][yY]$",
        "(^|/).*[.][pP][eE][mM]$",
        "(^|/).*[.][kK][dD][bB][xX]$",
        "/[.][cC][aA][rR][gG][oO]/[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]",
    ] {
        let _ = writeln!(&mut out, "  (regex #\"{secret_rx}\")");
    }
    let _ = writeln!(&mut out, "  (subpath \"/Volumes\")");
    if let Some(ref h) = canon_home {
        for fdir in [
            ".config/airlock",
            ".airlock",
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".config/gh",
            ".config/gcloud",
            ".azure",
            ".docker",
            "Library/Keychains",
            "Library/Mail",
            "Library/Messages",
            "Library/Cookies",
            "Library/Safari",
            "Library/Application Support/Google/Chrome",
        ] {
            push_subpath(&mut out, &h.join(fdir));
        }
        for ffile in [
            ".mothership/daemon.token",
            ".mothership/host.token",
            ".mothership/.hook-master.key",
            ".mothership/vault.json",
            ".mothership/profiles.json",
            ".mothership/remote-hubs.json",
        ] {
            push_literal(&mut out, &h.join(ffile));
        }
    }
    let _ = writeln!(&mut out, ")");

    // 5b. Last-match-wins HARD CUTOUTS for sealed descendants (`PrivateLocalOnly` enclaves /
    // foreign mounts) + parent-rename anti-smuggling lock so an ancestor agent cannot `mv`
    // an intermediate directory to escape static Seatbelt path matching.
    if !canon_denied.is_empty() {
        let _ = writeln!(&mut out, "(deny file-read* file-write*");
        for denied in &canon_denied {
            push_subpath(&mut out, denied);
        }
        let _ = writeln!(&mut out, ")");

        let mut rename_locked: std::collections::BTreeSet<PathBuf> =
            std::collections::BTreeSet::new();
        let granted_roots: Vec<&PathBuf> = std::iter::once(&canon_wt)
            .chain(canon_extras.iter())
            .collect();
        for denied in &canon_denied {
            for root in &granted_roots {
                if denied.starts_with(root) && denied != *root {
                    let mut cur = denied.parent();
                    while let Some(anc) = cur {
                        if anc.starts_with(root) {
                            rename_locked.insert(anc.to_path_buf());
                            if anc == root.as_path() {
                                break;
                            }
                            cur = anc.parent();
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        if !rename_locked.is_empty() {
            let _ = writeln!(
                &mut out,
                ";; Anti-smuggling lock: prevent renaming/unlinking ancestors of sealed cutouts"
            );
            let _ = writeln!(&mut out, "(deny file-write-unlink");
            for anc in &rename_locked {
                push_literal(&mut out, anc);
            }
            let _ = writeln!(&mut out, ")");
        }
    }

    // 6. Desktop spyware wall (clipboard, screen capture, accessibility)
    let _ = writeln!(&mut out, "(deny mach-lookup");
    let _ = writeln!(&mut out, "  (global-name \"com.apple.pasteboard.1\")");
    let _ = writeln!(&mut out, "  (global-name \"com.apple.windowserver.active\")");
    let _ = writeln!(&mut out, "  (global-name \"com.apple.accessibility.api\")");
    let _ = writeln!(&mut out, ")");

    // 7. Network wall
    let _ = writeln!(&mut out, "(deny network-outbound)");
    if spec.local_only {
        // Local-Only private room: ZERO outbound internet, ZERO cloud proxy — daemon loopback ONLY.
        if let Some(dp) = spec.daemon_loopback_port {
            let _ = writeln!(&mut out, "(allow network-outbound (remote ip \"localhost:{dp}\"))");
        }
    } else if let Some(proxy_port) = spec.airlock_proxy_port {
        // Pinned strictly to AirlockHost's local authenticated proxy + local daemon IPC.
        // Raw outbound sockets and direct DNS remain kernel-denied!
        let _ = writeln!(
            &mut out,
            "(allow network-outbound (remote ip \"localhost:{proxy_port}\"))"
        );
        if let Some(dp) = spec.daemon_loopback_port {
            let _ = writeln!(&mut out, "(allow network-outbound (remote ip \"localhost:{dp}\"))");
        }
        let _ = writeln!(&mut out, "(allow network-bind (local ip \"localhost:*\"))");
        let _ = writeln!(&mut out, "(allow network-inbound (local ip \"localhost:*\"))");
    } else if spec.allow_unrestricted_network {
        // Standalone mode (no outer AirlockHost proxy): allow network while keeping full 1-folder FS wall.
        let _ = writeln!(&mut out, "(allow network-outbound network-bind network-inbound)");
    } else if let Some(dp) = spec.daemon_loopback_port {
        let _ = writeln!(&mut out, "(allow network-outbound (remote ip \"localhost:{dp}\"))");
    }

    out
}

/// Builds a Linux `bubblewrap` (`bwrap`) argv enforcing the same 1-folder workspace cage on Linux.
pub fn build_workspace_bwrap_args(
    spec: &WorkspaceCageSpec,
    bin: &str,
    argv: &[String],
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--die-with-parent".into(),
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ];
    if spec.local_only || (spec.airlock_proxy_port.is_none() && !spec.allow_unrestricted_network) {
        args.push("--unshare-net".into());
    }
    if let Some(ref td) = spec.temp_dir {
        let ct = canon_best_effort(td);
        if ct.exists() {
            let s = ct.to_string_lossy().to_string();
            args.extend(["--bind".into(), s.clone(), s]);
        }
    }
    // Hide `$HOME` with an empty tmpfs first, then bind ONLY the granted workspace + extra folders!
    if let Some(ref h) = spec.home_dir {
        let ch = canon_best_effort(h);
        if ch.is_dir() {
            args.extend(["--tmpfs".into(), ch.to_string_lossy().to_string()]);
        }
    }
    let canon_wt = canon_best_effort(&spec.worktree_path);
    if canon_wt.exists() {
        let flag = if spec.writable { "--bind" } else { "--ro-bind" };
        let s = canon_wt.to_string_lossy().to_string();
        args.extend([flag.into(), s.clone(), s]);
    }
    for ex in &spec.extra_allowed_paths {
        let ce = canon_best_effort(ex);
        if ce.exists() {
            let flag = if spec.writable { "--bind" } else { "--ro-bind" };
            let s = ce.to_string_lossy().to_string();
            args.extend([flag.into(), s.clone(), s]);
        }
    }
    // Overlay sealed descendants (`PrivateLocalOnly` enclaves / foreign mounts) with empty
    // read-only tmpfs mounts AFTER binding `canon_wt` / `extra_allowed_paths`. Because mountpoints
    // are active, Linux also returns `EBUSY` on any attempt to rename an intermediate ancestor.
    for denied in &spec.denied_subpaths {
        let cd = canon_best_effort(denied);
        if cd.is_dir() {
            let s = cd.to_string_lossy().to_string();
            args.extend(["--tmpfs".into(), s.clone(), "--remount-ro".into(), s]);
        }
    }
    for st in &spec.runtime_state_dirs {
        let cs = canon_best_effort(st);
        if cs.exists() {
            let s = cs.to_string_lossy().to_string();
            args.extend(["--bind".into(), s.clone(), s]);
        }
    }
    args.push("--".into());
    args.push(bin.to_string());
    args.extend(argv.iter().cloned());
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_seatbelt_blocks_sibling_home_reads_and_pins_proxy_and_local_only() {
        let spec = WorkspaceCageSpec {
            worktree_path: PathBuf::from("/Users/test/Developer/project-a"),
            extra_allowed_paths: vec![PathBuf::from("/Users/test/Developer/shared-lib")],
            denied_subpaths: Vec::new(),
            writable: true,
            local_only: false,
            home_dir: Some(PathBuf::from("/Users/test")),
            runtime_state_dirs: vec![PathBuf::from("/Users/test/.claude")],
            git_worktree_dir: None,
            git_common_dir: None,
            airlock_proxy_port: Some(54321),
            daemon_loopback_port: Some(4789),
            temp_dir: None,
            allow_unrestricted_network: false,
        };
        let sb = emit_workspace_seatbelt(&spec);
        assert!(sb.contains("(deny default)"));
        assert!(sb.contains("(subpath \"/Users/test/Developer/project-a\")"));
        assert!(sb.contains("(subpath \"/Users/test/Developer/shared-lib\")"));
        assert!(sb.contains("(allow network-outbound (remote ip \"localhost:54321\"))"));
        assert!(sb.contains("(allow network-outbound (remote ip \"localhost:4789\"))"));
        // Must NEVER allow raw `$HOME` reads (which would expose sibling project-b)!
        assert!(!sb.contains("(subpath \"/Users/test\")"));

        // Local-only mode must omit proxy port and only allow daemon loopback.
        let mut local = spec.clone();
        local.local_only = true;
        let local_sb = emit_workspace_seatbelt(&local);
        assert!(!local_sb.contains("localhost:54321"));
        assert!(local_sb.contains("localhost:4789"));

        // ReadOnly (Plan) mode must omit worktree from file-write*.
        let mut ro = spec;
        ro.writable = false;
        let ro_sb = emit_workspace_seatbelt(&ro);
        let write_section = ro_sb
            .split("(allow file-write*")
            .nth(1)
            .and_then(|s| s.split("(deny file-write*").next())
            .unwrap();
        assert!(!write_section.contains("project-a"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_macos_workspace_cage_runs_dev_clis_and_blocks_sibling_home_dir() {
        use std::process::Command;

        let home = std::env::var("HOME").expect("HOME set");
        let work_dir = std::env::temp_dir().join(format!("airlock-ws-smoke-{}", std::process::id()));
        let sib_dir = PathBuf::from(&home).join(format!(".airlock-ws-sib-{}", std::process::id()));
        let _ = fs::create_dir_all(&work_dir);
        let _ = fs::create_dir_all(&sib_dir);
        let _ = fs::write(work_dir.join("hello.txt"), "WORK_OK");
        let _ = fs::write(work_dir.join(".env"), "TOP_SECRET=1");
        let _ = fs::write(work_dir.join(".ENV"), "TOP_SECRET_UPPER=1");
        let _ = fs::write(sib_dir.join("secret.txt"), "SIBLING_NO");

        // Initialize a real git repo outside the cage (just like Mothership prepares worktrees).
        let init_status = Command::new("/usr/bin/git")
            .args(["init", "-q"])
            .current_dir(&work_dir)
            .status()
            .expect("git init outside cage");
        assert!(init_status.success(), "git init outside cage must succeed");

        let cargo_bin = PathBuf::from(&home).join(".cargo/bin/cargo");
        let claude_bin = PathBuf::from(&home).join(".local/bin/claude");
        let checks: Vec<(PathBuf, Vec<&str>, Vec<&str>)> = vec![
            (PathBuf::from("/usr/bin/git"), vec!["--version"], vec![]),
            (PathBuf::from("/usr/bin/git"), vec!["status", "--short"], vec![]),
            (PathBuf::from("/usr/bin/git"), vec!["add", "hello.txt"], vec![]),
            (PathBuf::from("/opt/homebrew/bin/node"), vec!["--version"], vec![]),
            (cargo_bin, vec!["--version"], vec![]),
            (claude_bin, vec!["--version"], vec![".claude"]),
            (PathBuf::from("/opt/homebrew/bin/codex"), vec!["--version"], vec![".codex"]),
            (
                PathBuf::from("/opt/homebrew/bin/agy"),
                vec!["--version"],
                vec![".gemini", ".antigravity", ".config/antigravity"],
            ),
        ];

        let mut failures: Vec<String> = Vec::new();
        for (bin, args, state_rels) in &checks {
            if !bin.is_file() {
                continue;
            }
            let spec = WorkspaceCageSpec {
                worktree_path: work_dir.clone(),
                extra_allowed_paths: Vec::new(),
                denied_subpaths: Vec::new(),
                writable: true,
                local_only: false,
                home_dir: Some(PathBuf::from(&home)),
                runtime_state_dirs: state_rels.iter().map(|r| PathBuf::from(&home).join(r)).collect(),
                git_worktree_dir: None,
                git_common_dir: None,
                airlock_proxy_port: Some(59999),
                daemon_loopback_port: Some(4789),
                temp_dir: None,
                allow_unrestricted_network: false,
            };
            let sb = emit_workspace_seatbelt(&spec);
            let out = Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&sb)
                .arg(bin)
                .args(args)
                .current_dir(&work_dir)
                .output()
                .expect("run sandbox-exec");
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            eprintln!(
                "[smoke] {} {:?} exit={:?} stdout={stdout:?} stderr={stderr:?}",
                bin.display(),
                args,
                out.status.code()
            );
            if !out.status.success() {
                failures.push(format!(
                    "{} {:?} exit={:?} stdout={stdout:?} stderr={stderr:?}",
                    bin.display(),
                    args,
                    out.status.code()
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "WorkspaceCageSpec CLI smoke failures:\n{}",
            failures.join("\n")
        );

        // Verify sibling home folder is strictly blocked while workspace file succeeds
        let spec = WorkspaceCageSpec {
            worktree_path: work_dir.clone(),
            extra_allowed_paths: Vec::new(),
            denied_subpaths: Vec::new(),
            writable: true,
            local_only: true,
            home_dir: Some(PathBuf::from(&home)),
            runtime_state_dirs: Vec::new(),
            git_worktree_dir: None,
            git_common_dir: None,
            airlock_proxy_port: None,
            daemon_loopback_port: None,
            temp_dir: None,
            allow_unrestricted_network: false,
        };
        let sb = emit_workspace_seatbelt(&spec);
        let ok_cat = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&sb)
            .arg("/bin/cat")
            .arg(work_dir.join("hello.txt"))
            .output()
            .unwrap();
        assert!(ok_cat.status.success());
        let bad_cat = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&sb)
            .arg("/bin/cat")
            .arg(sib_dir.join("secret.txt"))
            .output()
            .unwrap();
        assert!(!bad_cat.status.success(), "sibling home dir must be blocked!");

        // Verify case-insensitive `.env` / `.ENV` secret reads are kernel-blocked inside workspace.
        for secret_name in [".env", ".ENV"] {
            let env_cat = Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&sb)
                .arg("/bin/cat")
                .arg(work_dir.join(secret_name))
                .output()
                .unwrap();
            assert!(
                !env_cat.status.success(),
                "{secret_name} inside workspace must be kernel-blocked!"
            );
        }

        // Verify persistence wall blocks `.git/hooks/pre-commit` writes inside workspace.
        let hook_write = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&sb)
            .arg("/bin/sh")
            .args([
                "-c",
                &format!("echo evil > '{}'", work_dir.join(".git/hooks/pre-commit").display()),
            ])
            .output()
            .unwrap();
        assert!(
            !hook_write.status.success(),
            ".git/hooks/pre-commit write must be kernel-blocked!"
        );

        // Verify `~/Documents` is kernel-blocked by default (deny-first $HOME), AND verify
        // explicitly granting `sib_dir` via `extra_allowed_paths` unblocks it cleanly.
        let docs_dir = PathBuf::from(&home).join("Documents");
        if docs_dir.is_dir() {
            let docs_ls = Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&sb)
                .arg("/bin/ls")
                .arg(&docs_dir)
                .output()
                .unwrap();
            assert!(!docs_ls.status.success(), "~/Documents must be blocked by default!");
        }
        let mut granted_spec = spec;
        granted_spec.extra_allowed_paths = vec![sib_dir.clone()];
        let granted_sb = emit_workspace_seatbelt(&granted_spec);
        let granted_cat = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&granted_sb)
            .arg("/bin/cat")
            .arg(sib_dir.join("secret.txt"))
            .output()
            .unwrap();
        assert!(
            granted_cat.status.success(),
            "explicitly granted extra_allowed_paths folder must be readable!"
        );

        let _ = fs::remove_dir_all(&work_dir);
        let _ = fs::remove_dir_all(&sib_dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_macos_denied_subpath_cutout_blocks_reads_symlinks_and_parent_rename() {
        use std::process::Command;

        let home = std::env::var("HOME").expect("HOME set");
        let root = std::env::temp_dir().join(format!(
            "airlock-cutout-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let work_app = root.join("work/app");
        let personal = root.join("personal");
        let didge = personal.join("Didgeridoo");
        let taxes = personal.join("taxes");
        fs::create_dir_all(&work_app).unwrap();
        fs::create_dir_all(&didge).unwrap();
        fs::create_dir_all(&taxes).unwrap();
        fs::write(work_app.join("ok.txt"), "WORK_OK").unwrap();
        fs::write(didge.join("ok.txt"), "DIDGE_OK").unwrap();
        fs::write(taxes.join("w2.txt"), "SUPER_SECRET_SSN").unwrap();
        // Plant a symlink from an allowed sibling folder pointing into the sealed cutout.
        std::os::unix::fs::symlink(taxes.join("w2.txt"), work_app.join("sneak.txt")).unwrap();

        let spec = WorkspaceCageSpec {
            worktree_path: root.clone(),
            extra_allowed_paths: Vec::new(),
            denied_subpaths: vec![taxes.clone()],
            writable: true,
            local_only: true,
            home_dir: Some(PathBuf::from(&home)),
            runtime_state_dirs: Vec::new(),
            git_worktree_dir: None,
            git_common_dir: None,
            airlock_proxy_port: None,
            daemon_loopback_port: None,
            temp_dir: None,
            allow_unrestricted_network: false,
        };
        let sb = emit_workspace_seatbelt(&spec);

        // 1. Owned standard children (`work/app` and `personal/Didgeridoo`) remain readable & writable.
        let ok_read = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &sb, "/bin/cat"])
            .arg(work_app.join("ok.txt"))
            .output()
            .unwrap();
        assert!(ok_read.status.success(), "standard child work/app must be readable");
        let ok_didge = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &sb, "/bin/cat"])
            .arg(didge.join("ok.txt"))
            .output()
            .unwrap();
        assert!(ok_didge.status.success(), "standard sibling personal/Didgeridoo must be readable");

        // 2. Creating, writing, and deleting ordinary sibling files inside `personal/` still works!
        let personal_note = personal.join("note.md");
        let write_note = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &sb,
                "/bin/sh",
                "-c",
                &format!(
                    "echo hi > '{}' && rm '{}'",
                    personal_note.display(),
                    personal_note.display()
                ),
            ])
            .output()
            .unwrap();
        assert!(
            write_note.status.success(),
            "creating/removing sibling file inside intermediate ancestor `personal/` must still work: stderr={}",
            String::from_utf8_lossy(&write_note.stderr)
        );

        // 3. Sealed cutout (`personal/taxes`) is kernel-denied for read, list, write, AND symlink!
        let bad_read = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &sb, "/bin/cat"])
            .arg(taxes.join("w2.txt"))
            .output()
            .unwrap();
        assert!(!bad_read.status.success(), "sealed taxes/w2.txt read must fail (EPERM)");

        let bad_ls = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &sb, "/bin/ls"])
            .arg(&taxes)
            .output()
            .unwrap();
        assert!(!bad_ls.status.success(), "sealed taxes dir listing must fail (EPERM)");

        let bad_symlink = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &sb, "/bin/cat"])
            .arg(work_app.join("sneak.txt"))
            .output()
            .unwrap();
        assert!(
            !bad_symlink.status.success(),
            "symlink into sealed taxes/w2.txt must fail (EPERM)"
        );

        let bad_write = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &sb,
                "/bin/sh",
                "-c",
                &format!("echo pwn > '{}'", taxes.join("pwn.txt").display()),
            ])
            .output()
            .unwrap();
        assert!(!bad_write.status.success(), "write inside sealed taxes must fail (EPERM)");

        // 4. Anti-smuggling lock: renaming `personal` -> `personal-2` MUST FAIL with EPERM!
        let personal_renamed = root.join("personal-2");
        let bad_mv = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &sb, "/bin/mv"])
            .arg(&personal)
            .arg(&personal_renamed)
            .output()
            .unwrap();
        assert!(
            !bad_mv.status.success(),
            "renaming ancestor `personal` -> `personal-2` must be kernel-blocked!"
        );
        assert!(personal.is_dir(), "`personal` must still exist at original path");
        assert!(!personal_renamed.exists(), "`personal-2` must not exist");

        // 5. Anti-smuggling lock: renaming `taxes` itself MUST ALSO FAIL!
        let taxes_renamed = personal.join("taxes-2");
        let bad_mv_taxes = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &sb, "/bin/mv"])
            .arg(&taxes)
            .arg(&taxes_renamed)
            .output()
            .unwrap();
        assert!(
            !bad_mv_taxes.status.success(),
            "renaming sealed cutout `taxes` must be kernel-blocked!"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
