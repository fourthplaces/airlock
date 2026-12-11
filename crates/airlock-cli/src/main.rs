#![forbid(unsafe_code)]
//! Native zero-dependency `airlock` CLI + PR Security Diff Gate (`airlock diff`) + MCP server (`airlock mcp`).

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use airlock_core::{anti_cheat, compile_all, lockfile::Lockfile, parser, purity};

fn app_name_from(dir: &Path) -> String {
    dir.file_name().and_then(|s| s.to_str()).unwrap_or("app").to_string()
}

fn do_build(dir: &Path) -> Result<(String, usize), String> {
    let app = app_name_from(dir);
    let src = fs::read_to_string(dir.join("app.airlock")).map_err(|e| format!("read app.airlock: {}", e))?;
    let ast = parser::parse_topology(&src, "app.airlock")?;
    let art = compile_all(&ast, &app)?;

    fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("frontend")).map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("airtight")).map_err(|e| e.to_string())?;

    fs::write(dir.join("src/generated.rs"), &art.generated_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/wire.rs"), &art.wire_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/protocols.rs"), &art.protocols_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/wasm_abi.rs"), &art.wasm_abi_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("frontend/client_sdk.ts"), &art.client_sdk_ts).map_err(|e| e.to_string())?;
    fs::write(dir.join("airtight/schema_rls.sql"), &art.schema_rls_sql).map_err(|e| e.to_string())?;
    fs::write(dir.join("airtight/policy_proofs.smt2"), &art.airtight.smt2).map_err(|e| e.to_string())?;
    fs::write(dir.join("airtight/sandbox.wit"), &art.airtight.wit).map_err(|e| e.to_string())?;
    fs::write(dir.join("airtight/SAFETY_CERTIFICATE.txt"), &art.airtight.certificate).map_err(|e| e.to_string())?;

    Ok((art.schema_hash, art.airtight.findings.len()))
}

fn do_approve(dir: &Path, force: bool) -> Result<(), String> {
    let app = app_name_from(dir);
    let src = fs::read_to_string(dir.join("app.airlock")).map_err(|e| format!("read app.airlock: {}", e))?;
    let ast = parser::parse_topology(&src, "app.airlock")?;
    let art = compile_all(&ast, &app)?;
    println!("{}", art.airtight.certificate);
    if !art.airtight.findings.is_empty() && !force {
        return Err(format!("Cannot approve: {} unresolved Red-Team findings", art.airtight.findings.len()));
    }
    let lf = Lockfile::create(&app, &ast, &src);
    fs::write(dir.join("airlock.lock"), lf.to_toml_text()).map_err(|e| e.to_string())?;
    println!("\n✅ APPROVED & LOCKED -> {}/airlock.lock (schema={}, digest={}...)", dir.display(), lf.schema_hash, &lf.lock_digest[..16]);
    println!("   Tip: protect `airlock.lock` with GitHub CODEOWNERS and run `airlock diff --git-base origin/main:<spec> <spec>` in CI.");
    Ok(())
}

/// Reads strictly from `git show <ref:path>` — NEVER falls back to local filesystem (closes G1 filename spoofing!).
fn read_git_ref_strict(git_spec: &str) -> Result<String, String> {
    if !git_spec.contains(':') {
        return Err(format!("invalid git refspec '{}' (expected '<ref>:<path>', e.g. 'origin/main:app.airlock')", git_spec));
    }
    let out = Command::new("git").args(["show", git_spec]).output()
        .map_err(|e| format!("git show {}: {}", git_spec, e))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(format!("git show {} failed: {}", git_spec, String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// CI / PR Semantic Security Diff Gate: compares `<base>` vs `<head>` and fails non-zero on any security regression!
fn do_diff(base_spec: &str, head_spec: &str, force_git_base: bool, force_file_base: bool) -> Result<(), String> {
    let base_src = if force_git_base || (!force_file_base && base_spec.contains(':')) {
        // Always resolve colon refspecs through git, NEVER local filesystem (closes G1!).
        read_git_ref_strict(base_spec)?
    } else {
        fs::read_to_string(base_spec).map_err(|e| format!("read {}: {}", base_spec, e))?
    };
    let head_src = fs::read_to_string(head_spec).map_err(|e| format!("read {}: {}", head_spec, e))?;
    let base_ast = parser::parse_topology(&base_src, base_spec)?;
    let head_ast = parser::parse_topology(&head_src, head_spec)?;

    let viols = anti_cheat::check_topology_anti_cheat(&base_ast, &head_ast);
    println!("🛡️  AIRLOCK PR SECURITY DIFF: {} -> {}", base_spec, head_spec);
    if viols.is_empty() {
        println!("✅ ZERO SECURITY REGRESSIONS (all policies, invariants, secrets, zones, and boundaries preserved or tightened)");
        Ok(())
    } else {
        println!("🚨 {} SECURITY REGRESSION(S) DETECTED:", viols.len());
        for (i, v) in viols.iter().enumerate() {
            println!("  {}. {}", i + 1, v);
        }
        Err(format!("PR Security Diff failed with {} regression(s)", viols.len()))
    }
}

fn do_check(dir: &Path, require_lock: bool) -> Result<(), String> {
    let app = app_name_from(dir);
    let src = fs::read_to_string(dir.join("app.airlock")).map_err(|e| format!("read app.airlock: {}", e))?;
    let ast = parser::parse_topology(&src, "app.airlock")?;
    let art = compile_all(&ast, &app)?;

    let mut errors = Vec::new();
    println!("  ✔ parse & compile: OK (schema={})", art.schema_hash);

    if art.airtight.findings.is_empty() {
        println!("  ✔ red-team: 0 findings");
    } else {
        for f in &art.airtight.findings {
            errors.push(format!("RED_TEAM [{}] {} ({}): {}", f.severity, f.code, f.target, f.message));
        }
    }

    // Lockfile semantic security ratchet
    let lock_path = dir.join("airlock.lock");
    if require_lock {
        match fs::read_to_string(&lock_path) {
            Err(_) => errors.push("LOCK_MISSING: Run `airlock approve <dir>` first".into()),
            Ok(txt) => match Lockfile::parse(&txt) {
                Err(e) => errors.push(e),
                Ok(lf) => {
                    let before = parser::parse_topology(&lf.topology_source, "airlock.lock")?;
                    let viols = anti_cheat::check_topology_anti_cheat(&before, &ast);
                    if viols.is_empty() { println!("  ✔ airlock.lock: OK (semantic ratchet verified)"); }
                    else { errors.extend(viols); }
                }
            }
        }
    }

    // Tokenizer Purity gate on src/handlers.rs
    let h_path = dir.join("src/handlers.rs");
    if h_path.exists() {
        let h_src = fs::read_to_string(&h_path).unwrap_or_default();
        let pur = purity::check_rust_purity(&h_src, "src/handlers.rs");
        if pur.is_empty() { println!("  ✔ purity: OK"); } else { errors.extend(pur); }
    }

    // Unified Crate Boundary Walls
    let walls = purity::check_boundary_walls(dir, &ast.boundaries);
    if walls.is_empty() {
        println!("  ✔ boundary-walls: OK ({} walls checked)", ast.boundaries.len());
    } else {
        errors.extend(walls);
    }

    // Fresh in-memory Z3 SMT verification (pipes freshly compiled SMT2 via stdin, verifies exit=0 & exact UNSAT count!)
    if art.airtight.smt_theorem_count > 0 {
        match Command::new("z3").arg("-in").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(art.airtight.smt2.as_bytes());
                }
                match child.wait_with_output() {
                    Ok(out) => {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let sat_count = stdout.lines().filter(|l| l.trim() == "sat").count();
                        let unsat_count = stdout.lines().filter(|l| l.trim() == "unsat").count();
                        let has_err = !out.status.success()
                            || stdout.contains("(error")
                            || !stderr.trim().is_empty();
                        if has_err {
                            errors.push(format!("Z3_ERROR: z3 failed (exit={:?}): {} {}", out.status.code(), stdout.trim(), stderr.trim()));
                        } else if sat_count > 0 {
                            errors.push(format!("Z3_COUNTEREXAMPLE: {} policy theorem(s) returned SAT!", sat_count));
                        } else if unsat_count != art.airtight.smt_theorem_count {
                            errors.push(format!("Z3_INCOMPLETE: expected {} UNSAT theorems, got {}", art.airtight.smt_theorem_count, unsat_count));
                        } else {
                            println!("  ✔ z3-smt: OK ({}/{} theorems UNSAT)", unsat_count, art.airtight.smt_theorem_count);
                        }
                    }
                    Err(e) => errors.push(format!("Z3_EXEC_ERROR: {}", e)),
                }
            }
            Err(_) => {
                println!(
                    "  • z3-smt: skipped (`z3` binary not on PATH; finite-domain table checked {} policies)",
                    art.airtight.policy_proofs.len()
                );
            }
        }
    }

    if errors.is_empty() {
        println!("\n✅ AIRLOCK CHECK PASSED [{}] (schema={})", app, art.schema_hash);
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

fn json_esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "")
}

fn run_mcp() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines().flatten() {
        let t = line.trim();
        if t.is_empty() { continue; }
        let id = t.split("\"id\":").nth(1)
            .map(|r| r.trim_start().chars().take_while(|c| c.is_ascii_digit() || *c == '"').collect::<String>())
            .unwrap_or_else(|| "1".into());
        if t.contains("\"method\":\"initialize\"") || t.contains("\"method\": \"initialize\"") {
            let _ = writeln!(stdout, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"airlock-mcp-rust\",\"version\":\"1.2.0\"}}}}}}", id);
        } else if t.contains("\"method\":\"tools/list\"") || t.contains("\"method\": \"tools/list\"") {
            let _ = writeln!(stdout, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{{\"name\":\"airlock_spec_guide\",\"description\":\"Airlock verifiable security grammar & boundary guide\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{}}}}}},{{\"name\":\"airlock_check\",\"description\":\"Run full Airlock security verification gate (including lockfile ratchet) on a project dir\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"dir\":{{\"type\":\"string\"}}}},\"required\":[\"dir\"]}}}}]}}}}", id);
        } else if t.contains("\"airlock_spec_guide\"") {
            let guide = "Airlock Verifiable Security DSL: network { zone ... }, boundary <name> { path, reaches, forbids }, component/entity, policy command, policy read, machine (with scoped reads:[...] & Reject/RejectCommit), protocol, invariant.";
            let _ = writeln!(stdout, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}", id, json_esc(guide));
        } else if t.contains("\"airlock_check\"") {
            let dir = t.split("\"dir\"").nth(1)
                .and_then(|r| r.split('"').nth(1))
                .unwrap_or(".");
            // Enforce airlock.lock in MCP too (closes G2!)
            let msg = match do_check(Path::new(dir), true) {
                Ok(()) => format!("AIRLOCK CHECK PASSED for {}", dir),
                Err(e) => format!("AIRLOCK CHECK FAILED: {}", e),
            };
            let _ = writeln!(stdout, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}", id, json_esc(&msg));
        }
        let _ = stdout.flush();
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let res = match cmd {
        "build" => {
            let dir = PathBuf::from(args.get(2).map(|s| s.as_str()).unwrap_or("."));
            do_build(&dir).map(|(h, f)| println!("AIRLOCK RUST BUILD OK [{}] schema={} red_team_findings={}", app_name_from(&dir), h, f))
        }
        "approve" => {
            let dir = PathBuf::from(args.get(2).map(|s| s.as_str()).unwrap_or("."));
            let force = args.iter().any(|a| a == "--force-red-team");
            do_approve(&dir, force)
        }
        "check" => {
            let dir = PathBuf::from(args.get(2).map(|s| s.as_str()).unwrap_or("."));
            let require_lock = !args.iter().any(|a| a == "--no-lock");
            do_check(&dir, require_lock)
        }
        "diff" => {
            let force_git = args.iter().any(|a| a == "--git-base");
            let force_file = args.iter().any(|a| a == "--files");
            let positional: Vec<&str> = args[2..].iter().map(|s| s.as_str()).filter(|a| !a.starts_with("--")).collect();
            match (positional.first(), positional.get(1)) {
                (Some(&base), Some(&head)) => do_diff(base, head, force_git, force_file),
                _ => Err("Usage: airlock diff [--git-base|--files] <base> <head>".into()),
            }
        }
        "mcp" => { run_mcp(); Ok(()) }
        _ => {
            println!("Airlock — Pure-Rust Verifiable Security Compiler\n\nUsage:\n  airlock build <dir>\n  airlock approve <dir>\n  airlock check <dir> [--no-lock]\n  airlock diff --git-base <origin/main:app.airlock> <app.airlock>\n  airlock diff --files <base.airlock> <head.airlock>\n  airlock mcp");
            Ok(())
        }
    };
    if let Err(e) = res {
        eprintln!("❌ {}", e);
        std::process::exit(1);
    }
}
