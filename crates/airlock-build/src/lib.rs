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
//! ```

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use airlock_core::{anti_cheat, compile_all, lockfile::Lockfile, parser, purity};

pub fn compile(spec_rel_path: impl AsRef<Path>) {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set")).join("airlock");
    let spec_path = manifest_dir.join(spec_rel_path.as_ref());

    println!("cargo:rerun-if-changed={}", spec_path.display());
    println!("cargo:rerun-if-changed={}", manifest_dir.join("airlock.lock").display());
    println!("cargo:rerun-if-changed={}", manifest_dir.join("src/handlers.rs").display());

    let src = fs::read_to_string(&spec_path)
        .unwrap_or_else(|e| panic!("airlock-build: failed to read {}: {}", spec_path.display(), e));
    let ast = parser::parse_topology(&src, &spec_path.display().to_string())
        .unwrap_or_else(|e| panic!("airlock-build: parse error: {}", e));

    let app_name = manifest_dir.file_name().and_then(|s| s.to_str()).unwrap_or("app");
    let compiled = compile_all(&ast, app_name)
        .unwrap_or_else(|e| panic!("airlock-build: compile error: {}", e));

    // 1. Enforce Red-Team Gate (unless explicitly bypassed in local prototyping)
    if !compiled.airtight.findings.is_empty() && env::var("AIRLOCK_ALLOW_FINDINGS").ok().as_deref() != Some("1") {
        let msgs: Vec<String> = compiled.airtight.findings.iter()
            .map(|f| format!("[{}] {} on {}: {}", f.severity, f.code, f.target, f.message))
            .collect();
        panic!("airlock-build: Red-Team Gate blocked build:\n{}", msgs.join("\n"));
    }

    // 2. Enforce signed `airlock.lock` Anti-Cheat Ratchet when lockfile exists!
    let lock_path = manifest_dir.join("airlock.lock");
    if lock_path.exists() {
        let lock_text = fs::read_to_string(&lock_path).expect("read airlock.lock");
        let lf = Lockfile::parse(&lock_text)
            .unwrap_or_else(|e| panic!("airlock-build: {}", e));
        let before = parser::parse_topology(&lf.topology_source, "airlock.lock")
            .unwrap_or_else(|e| panic!("airlock-build: locked topology invalid: {}", e));
        let viols = anti_cheat::check_topology_anti_cheat(&before, &ast);
        if !viols.is_empty() {
            panic!("airlock-build: Prompt #14 Anti-Cheat Ratchet blocked build:\n{}", viols.join("\n"));
        }
    }

    // 3. Enforce Purity Gate on `src/handlers.rs`
    let handlers_path = manifest_dir.join("src/handlers.rs");
    if handlers_path.exists() {
        let h_src = fs::read_to_string(&handlers_path).expect("read handlers.rs");
        let pur_errs = purity::check_rust_purity(&h_src, "src/handlers.rs");
        if !pur_errs.is_empty() {
            panic!("airlock-build: Purity Gate blocked build:\n{}", pur_errs.join("\n"));
        }
    }

    // 4. Enforce declared Crate Boundary Walls (`boundary ...`)
    let wall_errs = purity::check_boundary_walls(&manifest_dir, &ast.boundaries);
    if !wall_errs.is_empty() {
        panic!("airlock-build: Crate Boundary Wall violation:\n{}", wall_errs.join("\n"));
    }

    // 5. Write generated Rust/WASM/SQL/TS/Proof artifacts into OUT_DIR/airlock
    fs::create_dir_all(&out_dir).expect("create OUT_DIR/airlock");
    fs::write(out_dir.join("generated.rs"), &compiled.generated_rs).expect("write generated.rs");
    fs::write(out_dir.join("wire.rs"), &compiled.wire_rs).expect("write wire.rs");
    fs::write(out_dir.join("protocols.rs"), &compiled.protocols_rs).expect("write protocols.rs");
    fs::write(out_dir.join("durable_otel.rs"), &compiled.durable_otel_rs).expect("write durable_otel.rs");
    fs::write(out_dir.join("wasm_abi.rs"), &compiled.wasm_abi_rs).expect("write wasm_abi.rs");
    fs::write(out_dir.join("client_sdk.ts"), &compiled.client_sdk_ts).expect("write client_sdk.ts");
    fs::write(out_dir.join("schema_rls.sql"), &compiled.schema_rls_sql).expect("write schema_rls.sql");
    fs::write(out_dir.join("docker-compose.yml"), &compiled.docker_compose_yml).expect("write docker-compose.yml");
    fs::write(out_dir.join("pulumi_index.ts"), &compiled.pulumi_index_ts).expect("write pulumi_index.ts");
    fs::write(out_dir.join("wrangler.toml"), &compiled.targets.wrangler_toml).expect("write wrangler.toml");
    fs::write(out_dir.join("cloudflare_worker.ts"), &compiled.targets.cloudflare_worker_ts).expect("write cloudflare_worker.ts");
    fs::write(out_dir.join("fly.toml"), &compiled.targets.fly_toml).expect("write fly.toml");
    fs::write(out_dir.join("restate_service.ts"), &compiled.targets.restate_service_ts).expect("write restate_service.ts");
    fs::write(out_dir.join("temporal_workflows.ts"), &compiled.targets.temporal_workflows_ts).expect("write temporal_workflows.ts");
    fs::write(out_dir.join("atlas.hcl"), &compiled.targets.atlas_hcl).expect("write atlas.hcl");
    fs::write(out_dir.join("auth_adapter.ts"), &compiled.targets.auth_adapter_ts).expect("write auth_adapter.ts");
    fs::write(out_dir.join("COMPLIANCE_EVIDENCE.json"), &compiled.targets.compliance_evidence_json).expect("write COMPLIANCE_EVIDENCE.json");
    fs::write(out_dir.join("policy_proofs.smt2"), &compiled.airtight.smt2).expect("write policy_proofs.smt2");
    fs::write(out_dir.join("SAFETY_CERTIFICATE.txt"), &compiled.airtight.certificate).expect("write SAFETY_CERTIFICATE.txt");
}
