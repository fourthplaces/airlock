#![forbid(unsafe_code)]
//! Drop-in `build.rs` integration for any Rust crate (`omono`, `rootsignal`, `mothership`, `dotwork`):
//! ```rust,no_run
//! fn main() {
//!     airlock_build::compile("app.airlock");
//! }
//! ```
//! Then inside `src/lib.rs`:
//! ```rust,ignore
//! pub mod generated { include!(concat!(env!("OUT_DIR"), "/airlock/generated.rs")); }
//! pub mod wire      { include!(concat!(env!("OUT_DIR"), "/airlock/wire.rs")); }
//! pub mod protocols { include!(concat!(env!("OUT_DIR"), "/airlock/protocols.rs")); }
//! ```
//!
//! Security policy: NO environment variables can disable the Red-Team Gate, Lockfile Ratchet,
//! Purity Gate, or Boundary Walls (prevents `.cargo/config.toml` `[env]` subversion).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use airlock_core::{anti_cheat, compile_all, lockfile::Lockfile, parser, purity};

pub fn compile(spec_rel_path: impl AsRef<Path>) {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set")).join("airlock");
    let spec_path = manifest_dir.join(spec_rel_path.as_ref());
    let lock_path = manifest_dir.join("airlock.lock");

    println!("cargo:rerun-if-changed={}", spec_path.display());
    println!("cargo:rerun-if-changed={}", lock_path.display());
    println!("cargo:rerun-if-changed={}", manifest_dir.join("src/handlers.rs").display());

    let src = fs::read_to_string(&spec_path)
        .unwrap_or_else(|e| panic!("airlock-build: failed to read {}: {}", spec_path.display(), e));
    let ast = parser::parse_topology(&src, &spec_path.display().to_string())
        .unwrap_or_else(|e| panic!("airlock-build: parse error: {}", e));

    // Emit rerun-if-changed for every file & directory covered by declared `boundary` walls!
    for p in purity::list_boundary_rs_files(&manifest_dir, &ast.boundaries) {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    let app_name = manifest_dir.file_name().and_then(|s| s.to_str()).unwrap_or("app");
    let compiled = compile_all(&ast, app_name)
        .unwrap_or_else(|e| panic!("airlock-build: compile error: {}", e));

    // 1. Unconditionally enforce Red-Team Gate (no env-var bypass!)
    if !compiled.airtight.findings.is_empty() {
        let msgs: Vec<String> = compiled.airtight.findings.iter()
            .map(|f| format!("[{}] {} on {}: {}", f.severity, f.code, f.target, f.message))
            .collect();
        panic!("airlock-build: Red-Team Gate blocked build:\n{}", msgs.join("\n"));
    }

    // 2. Unconditionally enforce `airlock.lock` Semantic Security Ratchet (missing lockfile FAILS build!)
    let lock_text = fs::read_to_string(&lock_path)
        .unwrap_or_else(|_| panic!(
            "airlock-build: LOCK_MISSING — {} is required. Run `airlock approve <dir>` (and protect airlock.lock via CODEOWNERS).",
            lock_path.display()
        ));
    let lf = Lockfile::parse(&lock_text)
        .unwrap_or_else(|e| panic!("airlock-build: {}", e));
    let before = parser::parse_topology(&lf.topology_source, "airlock.lock")
        .unwrap_or_else(|e| panic!("airlock-build: locked topology invalid: {}", e));
    let viols = anti_cheat::check_topology_anti_cheat(&before, &ast);
    if !viols.is_empty() {
        panic!("airlock-build: Security Ratchet blocked build:\n{}", viols.join("\n"));
    }

    // 3. Enforce Tokenizer Purity Gate on `src/handlers.rs` (or any boundary named `handlers`)
    //    AND scan all `.rs` files in `src/` to verify `impl Handlers` ONLY exists in purity-checked files (closes U6!).
    let mut checked_purity_files: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    let handlers_path = manifest_dir.join("src/handlers.rs");
    if handlers_path.exists() {
        let h_src = fs::read_to_string(&handlers_path).expect("read src/handlers.rs");
        let pur_errs = purity::check_rust_purity(&h_src, "src/handlers.rs");
        if !pur_errs.is_empty() {
            panic!("airlock-build: Purity Gate blocked build:\n{}", pur_errs.join("\n"));
        }
        if let Ok(c) = fs::canonicalize(&handlers_path) { checked_purity_files.insert(c); }
    }
    for b in &ast.boundaries {
        if b.name == "handlers" {
            for file in purity::list_boundary_rs_files(&manifest_dir, std::slice::from_ref(b)) {
                if file.is_file() {
                    let s = fs::read_to_string(&file).expect("read handlers boundary file");
                    let rel = file.strip_prefix(&manifest_dir).unwrap_or(&file).display().to_string();
                    let pur_errs = purity::check_rust_purity(&s, &rel);
                    if !pur_errs.is_empty() {
                        panic!("airlock-build: Purity Gate blocked build:\n{}", pur_errs.join("\n"));
                    }
                    if let Ok(c) = fs::canonicalize(&file) { checked_purity_files.insert(c); }
                }
            }
        }
    }
    if !ast.machines.is_empty() && checked_purity_files.is_empty() {
        panic!("airlock-build: PURITY_MISSING — no src/handlers.rs or `boundary handlers` found for declared machines!");
    }
    // Verify no unchecked file under `src/` sneaks in an `impl ... Handlers for ...`!
    fn scan_src_rs(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else { return; };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() { scan_src_rs(&p, out); }
            else if p.extension().and_then(|s| s.to_str()) == Some("rs") { out.push(p); }
        }
    }
    let src_dir = manifest_dir.join("src");
    if src_dir.is_dir() {
        let mut all_src = Vec::new();
        scan_src_rs(&src_dir, &mut all_src);
        for file in all_src {
            println!("cargo:rerun-if-changed={}", file.display());
            let Ok(canon) = fs::canonicalize(&file) else { continue; };
            if checked_purity_files.contains(&canon) { continue; }
            if let Ok(content) = fs::read_to_string(&file) {
                if content.contains("Handlers for ") {
                    panic!(
                        "airlock-build: PURITY_ESCAPE — `{}` implements `Handlers` outside purity-checked handler files!",
                        file.strip_prefix(&manifest_dir).unwrap_or(&file).display()
                    );
                }
            }
        }
    }

    // 4. Enforce declared Crate Boundary Walls (`boundary ...`) — forbids, reaches, and path existence
    let wall_errs = purity::check_boundary_walls(&manifest_dir, &ast.boundaries);
    if !wall_errs.is_empty() {
        panic!("airlock-build: Crate Boundary Wall violation:\n{}", wall_errs.join("\n"));
    }

    // 5. Write generated Verifiable Security artifacts into OUT_DIR/airlock
    fs::create_dir_all(&out_dir).expect("create OUT_DIR/airlock");
    fs::write(out_dir.join("generated.rs"), &compiled.generated_rs).expect("write generated.rs");
    fs::write(out_dir.join("wire.rs"), &compiled.wire_rs).expect("write wire.rs");
    fs::write(out_dir.join("protocols.rs"), &compiled.protocols_rs).expect("write protocols.rs");
    fs::write(out_dir.join("wasm_abi.rs"), &compiled.wasm_abi_rs).expect("write wasm_abi.rs");
    fs::write(out_dir.join("client_sdk.ts"), &compiled.client_sdk_ts).expect("write client_sdk.ts");
    fs::write(out_dir.join("schema_rls.sql"), &compiled.schema_rls_sql).expect("write schema_rls.sql");
    fs::write(out_dir.join("policy_proofs.smt2"), &compiled.airtight.smt2).expect("write policy_proofs.smt2");
    fs::write(out_dir.join("sandbox.wit"), &compiled.airtight.wit).expect("write sandbox.wit");
    fs::write(out_dir.join("SAFETY_CERTIFICATE.txt"), &compiled.airtight.certificate).expect("write SAFETY_CERTIFICATE.txt");
}
