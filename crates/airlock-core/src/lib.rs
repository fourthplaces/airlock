#![forbid(unsafe_code)]
//! `airlock-core` — Zero-dependency pure-Rust Verifiable Security Compiler.
//! Single Responsibility: Verifiable Security Boundaries (IFC secrets, default-deny authz & Postgres RLS,
//! pure state/wire topology, SSRF/mTLS/replay/budget walls, tokenizer purity & crate walls, and PR security ratchet).

pub mod ast;
pub mod parser;
pub mod purity;
pub mod anti_cheat;
pub mod lockfile;
pub mod emit_rust;
pub mod emit_wire;
pub mod emit_protocol;
pub mod emit_sql;
pub mod emit_frontend;
pub mod emit_airtight;

use ast::TopologyAst;
use emit_airtight::AirtightBundle;

#[derive(Debug, Clone)]
pub struct CompiledArtifacts {
    pub schema_hash: String,
    pub generated_rs: String,
    pub wire_rs: String,
    pub protocols_rs: String,
    pub wasm_abi_rs: String,
    pub client_sdk_ts: String,
    pub schema_rls_sql: String,
    pub airtight: AirtightBundle,
}

pub fn compile_all(ast: &TopologyAst, app_name: &str) -> Result<CompiledArtifacts, String> {
    let schema_hash = lockfile::compute_schema_hash(ast);
    let generated_rs = emit_rust::compile_airlock_to_rust(ast)?;
    let wire_rs = emit_wire::compile_wire_rust(ast);
    let protocols_rs = emit_protocol::compile_protocols_rust(ast)?;
    let wasm_abi_rs = emit_frontend::compile_wasm_abi_rs(ast);
    let client_sdk_ts = emit_frontend::compile_frontend_ts(ast, app_name);
    let schema_rls_sql = emit_sql::compile_postgres_sql(ast, app_name)?;
    let airtight = emit_airtight::compile_airtight(ast, app_name);
    Ok(CompiledArtifacts {
        schema_hash,
        generated_rs,
        wire_rs,
        protocols_rs,
        wasm_abi_rs,
        client_sdk_ts,
        schema_rls_sql,
        airtight,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_HARDENED: &str = r#"
network {
  zone browser   { trust: untrusted,     auth: session, replay_window_s: 300 }
  zone peer_sync { trust: internal_peer, auth: mtls,    replay_window_s: 60 }
  zone twilio    { trust: external,      auth: none,    egress: "https://api.twilio.com", replay_window_s: 60 }
}

boundary handlers {
  path: "src/handlers.rs",
  reaches: ["generated"],
  forbids: ["std::net", "std::fs", "unsafe"]
}

type Role = enum { Admin, Member }
type Err  = enum { InvalidOtp, NotHolder }
actor { id: string, role: Role }

@consistency(authoritative)
component AccountAuth {
  owner_id: string,
  @visibility(owner) phone_last4: string,
  @visibility(secret) otp_hash: string,
  failed_attempts: u8
}

@consistency(authoritative)
component SpaceMeta { owner_id: string, is_private: bool }

@consistency(authoritative)
component LeaseMeta { holder_id: string, active: bool }

entity Account { required: [AccountAuth], optional: [] }
entity Space   { required: [SpaceMeta], optional: [] }
entity Lease   { required: [LeaseMeta], optional: [] }

@zone(browser)
command VerifyOtp(account_id: Id<Account>, space_id: Id<Space>, code: string) -> Result<bool, Err>

@zone(peer_sync)
command SyncSpace(space_id: Id<Space>, lease_id: Id<Lease>) -> Result<bool, Err>

policy command VerifyOtp { authority: server, allow(actor, cmd) => get(Account, cmd.account_id) != null && (actor.role == Role.Admin || actor.id == get(Account, cmd.account_id).AccountAuth.owner_id) }
policy command SyncSpace { authority: server, allow(actor, cmd) => get(Space, cmd.space_id) != null && (actor.role == Role.Admin || actor.id == get(Space, cmd.space_id).SpaceMeta.owner_id) }
policy read Space { allow(actor, s) => actor.role == Role.Admin || !s.SpaceMeta.is_private || actor.id == s.SpaceMeta.owner_id }

machine AccountAuthFlow on Account {
  initial: ChallengeSent
  state ChallengeSent {
    on command VerifyOtp -> Verified | same reads [Space]
  }
  terminal state Verified {}
}

machine SpaceFlow on Space {
  initial: Open
  state Open {
    on command SyncSpace -> same reads [Lease]
  }
}

invariant BoundedOtp { forall a in Account { a.AccountAuth.failed_attempts <= 5 } }
"#;

    #[test]
    fn hardened_rust_sql_and_wire_soundness_guarantees() {
        let ast = parser::parse_topology(SAMPLE_HARDENED, "sample.airlock").unwrap();
        let art = compile_all(&ast, "sample").unwrap();
        assert_eq!(art.airtight.findings.len(), 0);

        // 1. Hardened Rust (R1, N1, R2, R3):
        //    - `<Comp>Mut<'a>` gives `&'a str` for owner_id/holder_id and `&'a Secret<T>` for secrets (un-reassignable!)
        //    - Per-edge `Read_SpaceFlow_Open_SyncSpace<'a>` exposes ONLY `get_lease`, NOT `get_account`!
        //    - `spawn_*` returns Result (invariant-checked), ZERO `.unwrap()` in `authorize_*`!
        assert!(art.generated_rs.contains("pub struct AccountAuthMut<'a> {\n    pub owner_id: &'a str,\n    pub phone_last4: &'a mut String,\n    pub otp_hash: &'a Secret<String>,\n    pub failed_attempts: &'a mut u8,\n}"));
        assert!(art.generated_rs.contains("pub struct LeaseMetaMut<'a> {\n    pub holder_id: &'a str,"));
        assert!(art.generated_rs.contains("pub struct Read_SpaceFlow_Open_SyncSpace<'a> {\n    leases: &'a BTreeMap<LeaseId, Lease>,\n}"));
        assert!(!art.generated_rs.contains("pub struct WorldRead"));
        assert!(art.generated_rs.contains("pub fn spawn_account(&mut self, account_auth: AccountAuth) -> Result<AccountId, DispatchErr>"));
        assert!(!art.generated_rs.contains(".unwrap()."), "generated policies must never call .unwrap()!");
        assert!(!art.generated_rs.contains("pub fn expose_for_auth"));
        assert!(!art.generated_rs.contains("pub accounts:"));

        // 2. Hardened Postgres SQL (search_path + pg_temp, schema-qualified, REVOKE EXECUTE, security_invoker view, NO FOR UPDATE):
        assert!(art.schema_rls_sql.contains("CREATE VIEW public.account_safe_api WITH (security_invoker = true) AS"));
        assert!(art.schema_rls_sql.contains("ALTER TABLE public.lease FORCE ROW LEVEL SECURITY;"));
        assert!(!art.schema_rls_sql.contains("FOR UPDATE"));
        assert!(art.schema_rls_sql.contains("SET search_path = pg_catalog, pg_temp AS $$"));
        assert!(art.schema_rls_sql.contains("DECLARE r public.space%ROWTYPE;"));
        assert!(art.schema_rls_sql.contains("REVOKE ALL ON FUNCTION public.airlock_authorize_sync_space(BIGINT) FROM PUBLIC;"));
        assert!(!art.schema_rls_sql.contains("DECLARE r public.lease%ROWTYPE;"));

        // 3. Hardened Wire: default-deny reads for Lease, per-zone nonces, DNS SSRF, strict `?`/`#` authority parser
        assert!(art.wire_rs.contains("extract_https_authority"));
        assert!(art.wire_rs.contains("MAX_TRACKED_NONCES_PER_ZONE"));
        assert!(art.wire_rs.contains("env.timestamp_s.saturating_add(win)"));
        assert!(art.wire_rs.contains("pub fn project_lease_for_actor(world: &World, actor: &Actor, e: &Lease) -> Result<LeaseClientView, WireErr> {\n    Err(WireErr::Forbidden)"));
        assert!(!art.client_sdk_ts.contains("otp_hash"));
        assert!(!art.client_sdk_ts.contains("SyncSpace"));
    }

    #[test]
    fn rejects_w3_unknown_auth_w7_code_injection_r5_struct_secret_and_sql_cross_entity_or_multi_id() {
        // W3: Capitalized `auth: MTLS` must fail loudly (never silently become None!)
        let bad_auth = SAMPLE_HARDENED.replace("auth: mtls", "auth: MTLS");
        let err = compile_all(&parser::parse_topology(&bad_auth, "w3.airlock").unwrap(), "w3").unwrap_err();
        assert!(err.contains("G0_INVALID_ZONE_AUTH"), "got: {}", err);

        // W7: Code injection inside @zone("...") must fail loudly!
        let bad_zone = SAMPLE_HARDENED.replace(
            "@zone(browser)",
            "@zone(\"browser), \\\"X\\\", 0)?; std::fs::write(\\\"/tmp/pwn\\\", \\\"x\\\"); self.verify_envelope(env, Some(ZoneId::Browser\")",
        );
        let err = compile_all(&parser::parse_topology(&bad_zone, "w7.airlock").unwrap(), "w7").unwrap_err();
        assert!(err.contains("G0_INVALID_ZONE_ARG"), "got: {}", err);

        // R5: @visibility(secret) inside plain `type Foo = { ... }` struct must fail loudly!
        let bad_struct = format!("{}\ntype Leak = {{ @visibility(secret) tok: string }}\n", SAMPLE_HARDENED);
        let err = compile_all(&parser::parse_topology(&bad_struct, "r5.airlock").unwrap(), "r5").unwrap_err();
        assert!(err.contains("G3_SECRET_IN_STRUCT"), "got: {}", err);

        // SQL cross-entity leading null check must NOT be silently dropped!
        let bad_sql_cross = SAMPLE_HARDENED.replace(
            "get(Space, cmd.space_id) != null && (actor.role == Role.Admin || actor.id == get(Space, cmd.space_id).SpaceMeta.owner_id)",
            "get(Lease, cmd.lease_id) != null && actor.role == Role.Admin",
        );
        let err = compile_all(&parser::parse_topology(&bad_sql_cross, "cross.airlock").unwrap(), "cross").unwrap_err();
        assert!(err.contains("SQL_POLICY_CROSS_ENTITY"), "got: {}", err);

        // SQL multi-ID reference on same entity must fail loudly (never collapse src & dst onto p_id!)
        let bad_multi = SAMPLE_HARDENED.replace(
            "get(Space, cmd.space_id).SpaceMeta.owner_id",
            "get(Space, cmd.lease_id).SpaceMeta.owner_id",
        );
        let err = compile_all(&parser::parse_topology(&bad_multi, "multi.airlock").unwrap(), "multi").unwrap_err();
        assert!(err.contains("SQL_POLICY_MULTI_ID_UNSUPPORTED") || err.contains("G1_POLICY_TARGET_MISMATCH"), "got: {}", err);

        // Round 4 Dispatch-Target IDOR: command Move(src: Id<Space>, dst: Id<Space>) with policy checking `dst` while dispatch mutates `src`!
        let idor_dispatch = SAMPLE_HARDENED
            .replace("command SyncSpace(space_id: Id<Space>, lease_id: Id<Lease>)", "command SyncSpace(src: Id<Space>, dst: Id<Space>, lease_id: Id<Lease>)")
            .replace("get(Space, cmd.space_id)", "get(Space, cmd.dst)");
        let err = compile_all(&parser::parse_topology(&idor_dispatch, "idor.airlock").unwrap(), "idor").unwrap_err();
        assert!(err.contains("G1_POLICY_TARGET_MISMATCH"), "got: {}", err);

        // Round 4 Fail-Closed Classifier: unknown field `creator_id` MUST classify as UNVERIFIED-CUSTOM-POLICY, NEVER PRIVILEGED-ROLE-ONLY!
        let custom_pol = SAMPLE_HARDENED
            .replace("owner_id: string, is_private: bool", "owner_id: string, creator_id: string, is_private: bool")
            .replace(
                "actor.role == Role.Admin || actor.id == get(Space, cmd.space_id).SpaceMeta.owner_id",
                "actor.id == get(Space, cmd.space_id).SpaceMeta.creator_id",
            );
        let custom_art = compile_all(&parser::parse_topology(&custom_pol, "custom.airlock").unwrap(), "custom").unwrap();
        let sync_proof = custom_art.airtight.policy_proofs.iter().find(|p| p.target == "SyncSpace").unwrap();
        assert_eq!(sync_proof.classification, "UNVERIFIED-CUSTOM-POLICY");
        assert!(custom_art.generated_rs.contains("struct RollbackGuard"));
        assert!(custom_art.schema_rls_sql.contains("CASE WHEN current_setting('app.actor_role', true) = 'Admin'"));
    }

    #[test]
    fn purity_tokenizer_defeats_all_u1_through_u5_bypasses() {
        let attacks = [
            (r#"fn f() { let _u = "https://example.com"; std::fs::write("/tmp/pwn", "x").ok(); }"#, "std::fs"),
            ("use std::{collections::BTreeMap, fs, net::TcpStream};", "std::fs"),
            ("use std as s; fn f() { let _ = s::fs::write(\"x\", \"y\"); }", "use std"),
            ("extern crate std as s;", "extern crate"),
            ("include!(\"../evil.rs\");", "include"),
            ("#[path = \"../evil.rs\"] mod m;", "#[path"),
            ("mod evil;", "mod evil;"),
            ("macro_rules! p { ($a:ident,$b:ident) => { $a::$b::write(\"x\",\"y\") } }", "macro_rules!"),
            ("fn f() { let _ = chrono::Utc::now(); }", "chrono"),
            ("static X: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);", "AtomicU64"),
        ];
        for (src, needle) in attacks {
            let errs = purity::check_rust_purity(src, "handlers.rs");
            assert!(
                errs.iter().any(|e| e.contains(needle)),
                "expected '{}' violation for `{}`, got: {:?}",
                needle, src, errs
            );
        }

        // Clean code with forbidden words ONLY inside comments and string literals must pass!
        let clean = r##"
            // std::fs::write is forbidden
            /* nested /* std::net::TcpStream */ unsafe */
            fn ok() -> &'static str { let _ = r#"std::fs::remove_file"#; "https://ok/std::net" }
        "##;
        assert!(purity::check_rust_purity(clean, "handlers.rs").is_empty());
    }

    #[test]
    fn boundary_walls_fail_on_missing_path_and_block_wildcard_reaches_u5() {
        let tmp = std::env::temp_dir().join(format!("airlock_wall_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("src")).unwrap();
        std::fs::write(
            tmp.join("src/handlers.rs"),
            "use crate::*;\nuse super::*;\nuse crate::wire::NetworkGuard;\nuse std::{fs};\n",
        ).unwrap();

        let walls = vec![
            ast::BoundaryWall {
                name: "handlers".into(),
                path: "src/handlers.rs".into(),
                reaches: vec!["generated".into()],
                forbids: vec!["std::fs".into()],
            },
            ast::BoundaryWall {
                name: "ghost".into(),
                path: "src/does_not_exist.rs".into(),
                reaches: vec![],
                forbids: vec!["unsafe".into()],
            },
        ];

        let viols = purity::check_boundary_walls(&tmp, &walls);
        let _ = std::fs::remove_dir_all(&tmp);

        assert!(viols.iter().any(|v| v.contains("WALL_FORBIDDEN") && v.contains("std::fs")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("WALL_REACHES_VIOLATION") && v.contains("crate::*")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("WALL_REACHES_VIOLATION") && v.contains("super::*")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("WALL_REACHES_VIOLATION") && v.contains("wire")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("WALL_MISSING_PATH") && v.contains("ghost")), "got: {:?}", viols);
    }

    #[test]
    fn semantic_ratchet_catches_g3_idor_swap_and_g4_policy_zone_origin_and_capability_weakenings() {
        let before = parser::parse_topology(SAMPLE_HARDENED, "base.airlock").unwrap();

        let weakened_src = SAMPLE_HARDENED
            // G3 IDOR: swap target ID inside get(Account, cmd.account_id) -> cmd.space_id!
            .replace("get(Account, cmd.account_id)", "get(Account, cmd.space_id)")
            // Policy widening (Role.Member)
            .replace(
                "actor.role == Role.Admin || actor.id == get(Space, cmd.space_id).SpaceMeta.owner_id",
                "actor.role == Role.Admin || actor.role == Role.Member || actor.id == get(Space, cmd.space_id).SpaceMeta.owner_id",
            )
            // Invariant weakening
            .replace("a.AccountAuth.failed_attempts <= 5", "true")
            // G4: zone auth mtls -> session + pinned origin swap + machine reads widening
            .replace("auth: mtls", "auth: session")
            .replace("https://api.twilio.com", "https://attacker.example")
            .replace("reads [Lease]", "reads [Lease, Account]")
            // Expose default-deny Lease via new read policy
            .replace(
                "policy read Space {",
                "policy read Lease { allow(actor, l) => true }\npolicy read Space {",
            );

        let after = parser::parse_topology(&weakened_src, "head.airlock").unwrap();
        let viols = anti_cheat::check_topology_anti_cheat(&before, &after);

        assert!(viols.iter().any(|v| v.contains("AC_POLICY_TARGET_ID_CHANGED") && v.contains("VerifyOtp")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("AC_POLICY_WIDENED") && v.contains("SyncSpace")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("AC_INVARIANT_MODIFIED") && v.contains("BoundedOtp")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("AC_ZONE_AUTH_WEAKENED") && v.contains("peer_sync")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("AC_EGRESS_ORIGIN_CHANGED") && v.contains("twilio")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("AC_MACHINE_READS_WIDENED") && v.contains("Account")), "got: {:?}", viols);
        assert!(viols.iter().any(|v| v.contains("AC_READ_POLICY_WIDENED") && v.contains("Lease")), "got: {:?}", viols);
    }
}
