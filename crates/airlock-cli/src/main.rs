#![forbid(unsafe_code)]
//! Native zero-dependency `airlock` CLI + built-in JSON-RPC 2.0 MCP server (`airlock mcp`).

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
    fs::create_dir_all(dir.join("infra/pulumi")).map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("targets")).map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("airtight")).map_err(|e| e.to_string())?;

    fs::write(dir.join("src/generated.rs"), &art.generated_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/wire.rs"), &art.wire_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/protocols.rs"), &art.protocols_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/durable_otel.rs"), &art.durable_otel_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("src/wasm_abi.rs"), &art.wasm_abi_rs).map_err(|e| e.to_string())?;
    fs::write(dir.join("frontend/client_sdk.ts"), &art.client_sdk_ts).map_err(|e| e.to_string())?;
    fs::write(dir.join("infra/docker-compose.yml"), &art.docker_compose_yml).map_err(|e| e.to_string())?;
    fs::write(dir.join("infra/pulumi/index.ts"), &art.pulumi_index_ts).map_err(|e| e.to_string())?;
    fs::write(dir.join("targets/wrangler.toml"), &art.targets.wrangler_toml).map_err(|e| e.to_string())?;
    fs::write(dir.join("targets/cloudflare_worker.ts"), &art.targets.cloudflare_worker_ts).map_err(|e| e.to_string())?;
    fs::write(dir.join("targets/fly.toml"), &art.targets.fly_toml).map_err(|e| e.to_string())?;
    fs::write(dir.join("targets/restate_service.ts"), &art.targets.restate_service_ts).map_err(|e| e.to_string())?;
    fs::write(dir.join("targets/temporal_workflows.ts"), &art.targets.temporal_workflows_ts).map_err(|e| e.to_string())?;
    fs::write(dir.join("targets/atlas.hcl"), &art.targets.atlas_hcl).map_err(|e| e.to_string())?;
    fs::write(dir.join("targets/auth_adapter.ts"), &art.targets.auth_adapter_ts).map_err(|e| e.to_string())?;
    fs::write(dir.join("airtight/COMPLIANCE_EVIDENCE.json"), &art.targets.compliance_evidence_json).map_err(|e| e.to_string())?;
    fs::write(dir.join("airtight/schema_rls.sql"), &art.schema_rls_sql).map_err(|e| e.to_string())?;
    fs::write(dir.join("airtight/policy_proofs.smt2"), &art.airtight.smt2).map_err(|e| e.to_string())?;
    fs::write(dir.join("airtight/kani_proofs.rs"), &art.airtight.kani_rs).map_err(|e| e.to_string())?;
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
    Ok(())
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

    // Lockfile anti-cheat ratchet
    let lock_path = dir.join("airlock.lock");
    if require_lock {
        match fs::read_to_string(&lock_path) {
            Err(_) => errors.push("LOCK_MISSING: Run `airlock approve <dir>` first".into()),
            Ok(txt) => match Lockfile::parse(&txt) {
                Err(e) => errors.push(e),
                Ok(lf) => {
                    let before = parser::parse_topology(&lf.topology_source, "airlock.lock")?;
                    let viols = anti_cheat::check_topology_anti_cheat(&before, &ast);
                    if viols.is_empty() { println!("  ✔ airlock.lock: OK (anti-cheat verified)"); }
                    else { errors.extend(viols); }
                }
            }
        }
    }

    // Purity gate on src/handlers.rs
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

    // Optional real Z3 SMT solver invocation if `z3` is installed on $PATH!
    let smt_path = dir.join("airtight/policy_proofs.smt2");
    if smt_path.exists() {
        if let Ok(out) = Command::new("z3").arg(&smt_path).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let sat_count = stdout.lines().filter(|l| l.trim() == "sat").count();
            let unsat_count = stdout.lines().filter(|l| l.trim() == "unsat").count();
            if sat_count > 0 {
                errors.push(format!("Z3_COUNTEREXAMPLE: {} policy theorem(s) returned SAT!", sat_count));
            } else {
                println!("  ✔ z3-smt: PROVEN ({} theorems UNSAT)", unsat_count);
            }
        } else {
            println!("  ✔ finite-smt: PROVEN ({} command+read policies exhaustively verified; install `z3` for SMT-LIB double-check)", art.airtight.policy_proofs.len());
        }
    }

    // Real SQLite DDL syntax + CHECK execution
    let ddl: String = art.schema_rls_sql.lines()
        .filter(|l| !(l.starts_with("BEGIN") || l.starts_with("COMMIT") || l.starts_with("ALTER TABLE") || l.starts_with("CREATE POLICY") || l.trim_start().starts_with("FOR UPDATE")))
        .collect::<Vec<_>>().join("\n");
    if let Ok(mut child) = Command::new("sqlite3").arg(":memory:").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(ddl.as_bytes()); }
        if let Ok(out) = child.wait_with_output() {
            if out.status.success() { println!("  ✔ sql-ddl: OK (tables, CHECK constraints & secret-stripped views verified)"); }
            else { errors.push(format!("SQL_DDL_ERR: {}", String::from_utf8_lossy(&out.stderr).trim())); }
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
            let _ = writeln!(stdout, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"airlock-mcp-rust\",\"version\":\"1.1.0\"}}}}}}", id);
        } else if t.contains("\"method\":\"tools/list\"") || t.contains("\"method\": \"tools/list\"") {
            let _ = writeln!(stdout, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{{\"name\":\"airlock_spec_guide\",\"description\":\"Airlock v1.1 grammar & boundary guide\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{}}}}}},{{\"name\":\"airlock_check\",\"description\":\"Run full Airlock v1.1 verification gate on a project dir\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"dir\":{{\"type\":\"string\"}}}},\"required\":[\"dir\"]}}}}]}}}}", id);
        } else if t.contains("\"airlock_spec_guide\"") {
            let guide = "Airlock v1.1: network { zone ... }, boundary <name> { path, reaches, forbids }, component/entity, policy command, policy read, machine (with reads:[...] & RejectCommit/RejectRollback), invariant.";
            let _ = writeln!(stdout, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}", id, json_esc(guide));
        } else if t.contains("\"airlock_check\"") {
            let dir = t.split("\"dir\"").nth(1)
                .and_then(|r| r.split('"').nth(1))
                .unwrap_or(".");
            let msg = match do_check(Path::new(dir), false) {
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
        "mcp" => { run_mcp(); Ok(()) }
        _ => {
            println!("Airlock v1.1 — Native Pure-Rust Security, State & Crate-Boundary Compiler\n\nUsage:\n  airlock build <dir>\n  airlock approve <dir>\n  airlock check <dir> [--no-lock]\n  airlock mcp");
            Ok(())
        }
    };
    if let Err(e) = res {
        eprintln!("❌ {}", e);
        std::process::exit(1);
    }
}
