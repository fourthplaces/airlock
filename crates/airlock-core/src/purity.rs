#![forbid(unsafe_code)]
//! Static Purity Fence for `handlers.rs` AND Unified Crate/Module Boundary Wall Checker
//! (replaces separate `scripts/check-walls.mjs`, `blocks.toml`, and `docs/lint/misuse.md`).

use std::fs;
use std::path::Path;
use crate::ast::BoundaryWall;

const FORBIDDEN_HANDLER_TOKENS: &[&str] = &[
    "std::fs", "std::net", "std::time", "SystemTime", "Instant",
    "std::env", "std::process", "thread_rng", "unsafe", "static mut", "std::thread",
];

pub fn check_rust_purity(src: &str, file: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        for &tok in FORBIDDEN_HANDLER_TOKENS {
            if code.contains(tok) {
                errors.push(format!(
                    "PURITY_VIOLATION ({}:{}): Forbidden non-deterministic/I/O construct '{}' in pure handler",
                    file, idx + 1, tok
                ));
            }
        }
    }
    errors
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return; };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "target" || name == "node_modules" || name == ".git" { continue; }
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Checks every declared `boundary <name> { path, reaches, forbids }` against real source files.
pub fn check_boundary_walls(project_root: &Path, walls: &[BoundaryWall]) -> Vec<String> {
    let mut violations = Vec::new();
    for w in walls {
        let target_dir = project_root.join(&w.path);
        if !target_dir.exists() { continue; }
        let mut files = Vec::new();
        if target_dir.is_file() { files.push(target_dir); }
        else { collect_rs_files(&target_dir, &mut files); }

        for file in files {
            let Ok(src) = fs::read_to_string(&file) else { continue; };
            let rel = file.strip_prefix(project_root).unwrap_or(&file).display().to_string();
            for (idx, line) in src.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                for forb in &w.forbids {
                    if code.contains(forb.as_str()) {
                        violations.push(format!(
                            "WALL_FORBIDDEN [boundary {}] ({}:{}): Forbidden token '{}' found",
                            w.name, rel, idx + 1, forb
                        ));
                    }
                }
            }
        }
    }
    violations
}
