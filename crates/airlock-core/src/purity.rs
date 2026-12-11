#![forbid(unsafe_code)]
//! Real Rust Tokenizer for Static Purity Fence (`handlers.rs`) AND Crate/Module Boundary Walls.
//! Soundness guarantees:
//!   1. Strips `//` comments, nested `/* ... */` block comments, `"..."` strings, raw strings `r#"..."#`,
//!      and char literals WITHOUT being fooled by `"https://..."` inside string literals.
//!   2. Expands grouped `use` trees (`use std::{fs, net::TcpStream};`, `use crate::{a, b};`) into full paths.
//!   3. Defeats U1–U5 bypasses: blocks `use std as s`, `extern crate`, `include!`/`include_str!`/`#[path = ...]`,
//!      external `mod foo;`, `macro_rules!`, `use crate::*`/`use super::*`, atomics/OnceLock/thread_local,
//!      chrono/rand/uuid/tokio/std::io.
//!   4. Enforces BOTH `forbids` AND `reaches` on `boundary` walls, and FAILS HARD if a declared path does not exist.
//!
//! NOTE: For defense-in-depth against an adversarial coding agent, place pure handlers in a separate
//! `#![no_std]` + `alloc` crate depending ONLY on the generated Airlock crate so `rustc` enforces isolation.

use std::fs;
use std::path::{Path, PathBuf};
use crate::ast::BoundaryWall;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    ColonColon,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Other(char),
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line: usize,
}

fn tokenize_rust(src: &str) -> Vec<Tok> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];
        if b == b'\n' { line += 1; i += 1; continue; }
        if b.is_ascii_whitespace() { i += 1; continue; }

        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' { i += 1; }
            continue;
        }

        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' { line += 1; i += 1; }
                else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' { depth += 1; i += 2; }
                else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' { depth -= 1; i += 2; }
                else { i += 1; }
            }
            continue;
        }

        let raw_start = if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
            Some(i + 2)
        } else if b == b'r' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' { hashes += 1; j += 1; }
            if j < len && bytes[j] == b'"' {
                j += 1;
                while j < len {
                    if bytes[j] == b'\n' { line += 1; j += 1; }
                    else if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0usize;
                        while matched < hashes && k < len && bytes[k] == b'#' { matched += 1; k += 1; }
                        if matched == hashes { j = k; break; }
                        j += 1;
                    } else { j += 1; }
                }
                i = j;
                continue;
            }
        }

        if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"' {
            i += 2;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len { if bytes[i + 1] == b'\n' { line += 1; } i += 2; }
                else if bytes[i] == b'"' { i += 1; break; }
                else { if bytes[i] == b'\n' { line += 1; } i += 1; }
            }
            continue;
        }

        if b == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len { if bytes[i + 1] == b'\n' { line += 1; } i += 2; }
                else if bytes[i] == b'"' { i += 1; break; }
                else { if bytes[i] == b'\n' { line += 1; } i += 1; }
            }
            continue;
        }

        if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
            let mut j = i + 2;
            if j < len && bytes[j] == b'\\' { j += 2; } else if j < len { j += 1; }
            while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' { j += 1; }
            if j < len && bytes[j] == b'\'' { i = j + 1; continue; }
        }

        if b == b'\'' {
            if i + 2 < len && bytes[i + 1] == b'\\' {
                let mut j = i + 3;
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' { j += 1; }
                if j < len && bytes[j] == b'\'' { i = j + 1; continue; }
            } else if let Some(ch) = src[i + 1..].chars().next() {
                let after = i + 1 + ch.len_utf8();
                if after < len && bytes[after] == b'\'' && ch != '\n' { i = after + 1; continue; }
            }
            out.push(Tok { kind: TokKind::Other('\''), line });
            i += 1;
            continue;
        }

        if b == b':' && i + 1 < len && bytes[i + 1] == b':' {
            out.push(Tok { kind: TokKind::ColonColon, line });
            i += 2;
            continue;
        }

        if b == b'r' && i + 1 < len && bytes[i + 1] == b'#' && i + 2 < len && (bytes[i + 2].is_ascii_alphabetic() || bytes[i + 2] == b'_') {
            i += 2;
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            out.push(Tok { kind: TokKind::Ident(src[start..i].to_string()), line });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            out.push(Tok { kind: TokKind::Ident(src[start..i].to_string()), line });
            continue;
        }

        let kind = match b {
            b'{' => TokKind::LBrace,
            b'}' => TokKind::RBrace,
            b',' => TokKind::Comma,
            b';' => TokKind::Semi,
            other => TokKind::Other(other as char),
        };
        out.push(Tok { kind, line });
        i += 1;
    }

    out
}

fn parse_use_tree(toks: &[Tok], pos: &mut usize, prefix: &[String], out: &mut Vec<(String, usize)>) {
    let mut cur = prefix.to_vec();
    let start_line = toks.get(*pos).map(|t| t.line).unwrap_or(1);

    if matches!(toks.get(*pos).map(|t| &t.kind), Some(TokKind::ColonColon)) {
        *pos += 1;
    }

    loop {
        match toks.get(*pos).map(|t| &t.kind) {
            Some(TokKind::Ident(id)) => {
                let line = toks[*pos].line;
                if id == "self" {
                    *pos += 1;
                    if !cur.is_empty() { out.push((cur.join("::"), line)); }
                } else {
                    cur.push(id.clone());
                    *pos += 1;
                }
                if matches!(toks.get(*pos).map(|t| &t.kind), Some(TokKind::ColonColon)) {
                    *pos += 1;
                    continue;
                }
                if matches!(toks.get(*pos).map(|t| &t.kind), Some(TokKind::Ident(k)) if k == "as") {
                    *pos += 1;
                    if matches!(toks.get(*pos).map(|t| &t.kind), Some(TokKind::Ident(_))) { *pos += 1; }
                }
                if !cur.is_empty() { out.push((cur.join("::"), line)); }
                break;
            }
            Some(TokKind::LBrace) => {
                *pos += 1;
                while *pos < toks.len() && !matches!(toks[*pos].kind, TokKind::RBrace | TokKind::Semi) {
                    parse_use_tree(toks, pos, &cur, out);
                    if matches!(toks.get(*pos).map(|t| &t.kind), Some(TokKind::Comma)) { *pos += 1; }
                    else { break; }
                }
                if matches!(toks.get(*pos).map(|t| &t.kind), Some(TokKind::RBrace)) { *pos += 1; }
                break;
            }
            Some(TokKind::Other('*')) => {
                *pos += 1;
                if !cur.is_empty() {
                    out.push((format!("{}::*", cur.join("::")), start_line));
                }
                break;
            }
            _ => break,
        }
    }
}

struct AnalyzedRust {
    paths: Vec<(String, usize)>,
    idents: Vec<(String, usize)>,
    static_muts: Vec<usize>,
    extern_crates: Vec<usize>,
    external_mods: Vec<(String, usize)>,
    path_attrs: Vec<usize>,
    macro_defs: Vec<usize>,
    std_root_uses: Vec<usize>,
}

fn analyze_rust(src: &str) -> AnalyzedRust {
    let toks = tokenize_rust(src);
    let mut paths = Vec::new();
    let mut idents = Vec::new();
    let mut static_muts = Vec::new();
    let mut extern_crates = Vec::new();
    let mut external_mods = Vec::new();
    let mut path_attrs = Vec::new();
    let mut macro_defs = Vec::new();
    let mut std_root_uses = Vec::new();

    let mut i = 0usize;
    while i < toks.len() {
        // `#[path = ...]` attribute (U2 bypass!)
        if matches!(&toks[i].kind, TokKind::Other('#'))
            && matches!(toks.get(i + 1).map(|t| &t.kind), Some(TokKind::Other('[')))
            && matches!(toks.get(i + 2).map(|t| &t.kind), Some(TokKind::Ident(s)) if s == "path")
        {
            path_attrs.push(toks[i].line);
        }

        // `static mut`
        if matches!(&toks[i].kind, TokKind::Ident(s) if s == "static")
            && matches!(toks.get(i + 1).map(|t| &t.kind), Some(TokKind::Ident(m)) if m == "mut")
        {
            static_muts.push(toks[i].line);
        }

        // `extern crate ...` (U1 bypass!)
        if matches!(&toks[i].kind, TokKind::Ident(s) if s == "extern")
            && matches!(toks.get(i + 1).map(|t| &t.kind), Some(TokKind::Ident(c)) if c == "crate")
        {
            extern_crates.push(toks[i].line);
        }

        // `mod foo;` (external file inclusion — U2 bypass!)
        if matches!(&toks[i].kind, TokKind::Ident(s) if s == "mod") {
            if let (Some(Tok { kind: TokKind::Ident(mname), line }), Some(Tok { kind: TokKind::Semi, .. })) =
                (toks.get(i + 1), toks.get(i + 2))
            {
                external_mods.push((mname.clone(), *line));
            }
        }

        // `macro_rules!` (U3 token-splicing bypass!)
        if matches!(&toks[i].kind, TokKind::Ident(s) if s == "macro_rules") {
            macro_defs.push(toks[i].line);
        }

        // Expand `use ...;` statements completely
        if matches!(&toks[i].kind, TokKind::Ident(s) if s == "use") {
            let use_line = toks[i].line;
            let start_paths = paths.len();
            i += 1;
            parse_use_tree(&toks, &mut i, &[], &mut paths);
            for (p, _) in &paths[start_paths..] {
                // Bare `use std;` or `use std as s;` (U1 bypass!)
                if p == "std" || p == "std::*" {
                    std_root_uses.push(use_line);
                }
            }
            while i < toks.len() && !matches!(toks[i].kind, TokKind::Semi) { i += 1; }
            if i < toks.len() { i += 1; }
            continue;
        }

        // Inline qualified path: `[::] ident (:: ident)+`
        let leading_cc = matches!(&toks[i].kind, TokKind::ColonColon);
        let ident_start = if leading_cc { i + 1 } else { i };
        if let Some(Tok { kind: TokKind::Ident(first), line }) = toks.get(ident_start) {
            let line = *line;
            idents.push((first.clone(), line));
            if matches!(toks.get(ident_start + 1).map(|t| &t.kind), Some(TokKind::ColonColon)) {
                let mut segs = vec![first.clone()];
                let mut j = ident_start + 1;
                while matches!(toks.get(j).map(|t| &t.kind), Some(TokKind::ColonColon)) {
                    if let Some(Tok { kind: TokKind::Ident(seg), .. }) = toks.get(j + 1) {
                        segs.push(seg.clone());
                        idents.push((seg.clone(), toks[j + 1].line));
                        j += 2;
                    } else {
                        break;
                    }
                }
                if segs.len() >= 2 {
                    paths.push((segs.join("::"), line));
                    i = j;
                    continue;
                }
            }
            i = ident_start + 1;
            continue;
        }

        i += 1;
    }

    AnalyzedRust { paths, idents, static_muts, extern_crates, external_mods, path_attrs, macro_defs, std_root_uses }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_segs: Vec<&str> = path.split("::").collect();
    let f_segs: Vec<&str> = prefix.split("::").collect();
    if p_segs.len() < f_segs.len() { return false; }
    p_segs.iter().zip(f_segs.iter()).all(|(a, b)| a == b)
}

const FORBIDDEN_PURITY_PATHS: &[&str] = &[
    "std::fs", "std::net", "std::time", "std::env", "std::process", "std::thread", "std::os", "std::ffi", "std::io",
    "std::sync::atomic", "std::sync::OnceLock", "std::sync::LazyLock",
    "tokio", "async_std", "reqwest", "ureq", "hyper", "sqlx", "diesel", "postgres", "rusqlite", "libc",
    "chrono", "rand", "uuid",
];

const FORBIDDEN_PURITY_IDENTS: &[&str] = &[
    "SystemTime", "Instant", "thread_rng", "unsafe",
    "include", "include_str", "include_bytes",
    "OnceLock", "LazyLock", "thread_local",
    "AtomicBool", "AtomicU8", "AtomicU16", "AtomicU32", "AtomicU64", "AtomicUsize",
    "AtomicI8", "AtomicI16", "AtomicI32", "AtomicI64", "AtomicIsize", "AtomicPtr",
];

/// Static purity gate for `handlers.rs` using a real Rust tokenizer (defeats `split("//")`, grouped `use`,
/// `use std as s`, `extern crate`, `include!`, `#[path]`, `mod foo;`, and `macro_rules!` bypasses).
pub fn check_rust_purity(src: &str, file: &str) -> Vec<String> {
    let analyzed = analyze_rust(src);
    let mut errors = Vec::new();

    for line in &analyzed.std_root_uses {
        errors.push(format!("PURITY_VIOLATION ({}:{}): Bare/aliased `use std` is forbidden in pure handler", file, line));
    }
    for line in &analyzed.extern_crates {
        errors.push(format!("PURITY_VIOLATION ({}:{}): `extern crate` is forbidden in pure handler", file, line));
    }
    for (mname, line) in &analyzed.external_mods {
        errors.push(format!("PURITY_VIOLATION ({}:{}): External file module `mod {};` is forbidden in pure handler", file, line, mname));
    }
    for line in &analyzed.path_attrs {
        errors.push(format!("PURITY_VIOLATION ({}:{}): `#[path = ...]` attribute is forbidden in pure handler", file, line));
    }
    for line in &analyzed.macro_defs {
        errors.push(format!("PURITY_VIOLATION ({}:{}): `macro_rules!` definitions are forbidden in pure handler", file, line));
    }
    for (path, line) in &analyzed.paths {
        for &forb in FORBIDDEN_PURITY_PATHS {
            if path_matches_prefix(path, forb) {
                errors.push(format!(
                    "PURITY_VIOLATION ({}:{}): Forbidden non-deterministic/I/O path '{}' (matches '{}') in pure handler",
                    file, line, path, forb
                ));
            }
        }
    }
    for (id, line) in &analyzed.idents {
        if FORBIDDEN_PURITY_IDENTS.contains(&id.as_str()) {
            errors.push(format!("PURITY_VIOLATION ({}:{}): Forbidden construct '{}' in pure handler", file, line, id));
        }
    }
    for line in &analyzed.static_muts {
        errors.push(format!("PURITY_VIOLATION ({}:{}): Forbidden 'static mut' in pure handler", file, line));
    }

    errors
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return; };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "target" || name == "node_modules" || name == ".git" { continue; }
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

pub fn list_boundary_rs_files(project_root: &Path, walls: &[BoundaryWall]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for w in walls {
        let target = project_root.join(&w.path);
        if target.is_file() {
            out.push(target);
        } else if target.is_dir() {
            out.push(target.clone());
            collect_rs_files(&target, &mut out);
        }
    }
    out
}

/// Checks every declared `boundary <name> { path, reaches, forbids }` against real source files.
/// Fails hard if `path` does not exist, enforces tokenizer-level `forbids` + `reaches` (including wildcard `crate::*`/`super::*`).
pub fn check_boundary_walls(project_root: &Path, walls: &[BoundaryWall]) -> Vec<String> {
    let mut violations = Vec::new();
    for w in walls {
        let target_dir = project_root.join(&w.path);
        if !target_dir.exists() {
            violations.push(format!(
                "WALL_MISSING_PATH [boundary {}]: Declared path '{}' does not exist (refusing to silently skip wall!)",
                w.name, w.path
            ));
            continue;
        }
        let is_single_file = target_dir.is_file();
        let mut files = Vec::new();
        if is_single_file { files.push(target_dir); }
        else { collect_rs_files(&target_dir, &mut files); }
        if files.is_empty() {
            violations.push(format!("WALL_EMPTY_PATH [boundary {}]: Declared path '{}' contains zero .rs files", w.name, w.path));
            continue;
        }

        for file in files {
            let src = match fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    violations.push(format!("WALL_READ_ERROR [boundary {}] ({}): {}", w.name, file.display(), e));
                    continue;
                }
            };
            let rel = file.strip_prefix(project_root).unwrap_or(&file).display().to_string();
            let analyzed = analyze_rust(&src);

            // Block module-inclusion / alias escapes inside bounded files
            for line in &analyzed.std_root_uses {
                if w.forbids.iter().any(|f| f.starts_with("std::")) {
                    violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): Bare/aliased `use std` forbidden when std::* rules are active", w.name, rel, line));
                }
            }
            for line in &analyzed.extern_crates {
                violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): `extern crate` escapes boundary wall", w.name, rel, line));
            }
            for line in &analyzed.path_attrs {
                violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): `#[path = ...]` escapes boundary wall", w.name, rel, line));
            }
            for (mname, line) in &analyzed.external_mods {
                if is_single_file {
                    violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): External `mod {};` escapes single-file boundary wall", w.name, rel, line, mname));
                }
            }
            for line in &analyzed.macro_defs {
                violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): `macro_rules!` forbidden inside bounded file", w.name, rel, line));
            }

            // 1. Enforce `forbids`
            for forb in &w.forbids {
                if forb == "static mut" {
                    for line in &analyzed.static_muts {
                        violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): Forbidden 'static mut' found", w.name, rel, line));
                    }
                } else if forb.contains("::") {
                    for (path, line) in &analyzed.paths {
                        if path_matches_prefix(path, forb) {
                            violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): Forbidden path '{}' (matches '{}')", w.name, rel, line, path, forb));
                        }
                    }
                } else {
                    for (path, line) in &analyzed.paths {
                        if path_matches_prefix(path, forb) {
                            violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): Forbidden path '{}' (matches '{}')", w.name, rel, line, path, forb));
                        }
                    }
                    for (id, line) in &analyzed.idents {
                        if id == forb {
                            violations.push(format!("WALL_FORBIDDEN [boundary {}] ({}:{}): Forbidden identifier '{}' found", w.name, rel, line, forb));
                        }
                    }
                }
            }

            // 2. Enforce `reaches` (including blocking wildcard `use crate::*;` and `use super::*;` — closes U5!)
            if !w.reaches.is_empty() {
                for (path, line) in &analyzed.paths {
                    if path == "crate" || path == "crate::*" {
                        violations.push(format!(
                            "WALL_REACHES_VIOLATION [boundary {}] ({}:{}): Wildcard/root import '{}' bypasses explicit reaches [{}]",
                            w.name, rel, line, path, w.reaches.join(", ")
                        ));
                    } else if let Some(rest) = path.strip_prefix("crate::") {
                        let first_mod = rest.split("::").next().unwrap_or("");
                        if first_mod.is_empty() || first_mod == "*" || !w.reaches.iter().any(|r| r == first_mod) {
                            violations.push(format!(
                                "WALL_REACHES_VIOLATION [boundary {}] ({}:{}): Import 'crate::{}' reaches undeclared module '{}' (allowed: [{}])",
                                w.name, rel, line, rest, first_mod, w.reaches.join(", ")
                            ));
                        }
                    } else if path == "super" || path.starts_with("super::") {
                        violations.push(format!(
                            "WALL_REACHES_VIOLATION [boundary {}] ({}:{}): Relative 'super' import '{}' escapes explicit reaches [{}]",
                            w.name, rel, line, path, w.reaches.join(", ")
                        ));
                    }
                }
            }
        }
    }
    violations
}
