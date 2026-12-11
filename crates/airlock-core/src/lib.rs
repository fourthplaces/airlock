#![forbid(unsafe_code)]
//! `airlock-core` — Zero-dependency pure-Rust Security, State, Network, & Crate-Boundary Compiler.

pub mod ast;
pub mod parser;
pub mod purity;
pub mod anti_cheat;
pub mod lockfile;
pub mod emit_rust;
pub mod emit_wire;
pub mod emit_protocol;
pub mod emit_infra;
pub mod emit_targets;
pub mod emit_durable_otel;
pub mod emit_sql;
pub mod emit_frontend;
pub mod emit_airtight;

use ast::TopologyAst;
use emit_airtight::AirtightBundle;
use emit_targets::TargetOutputs;

#[derive(Debug, Clone)]
pub struct CompiledArtifacts {
    pub schema_hash: String,
    pub generated_rs: String,
    pub wire_rs: String,
    pub protocols_rs: String,
    pub durable_otel_rs: String,
    pub wasm_abi_rs: String,
    pub client_sdk_ts: String,
    pub schema_rls_sql: String,
    pub docker_compose_yml: String,
    pub pulumi_index_ts: String,
    pub targets: TargetOutputs,
    pub airtight: AirtightBundle,
}

pub fn compile_all(ast: &TopologyAst, app_name: &str) -> Result<CompiledArtifacts, String> {
    let schema_hash = lockfile::compute_schema_hash(ast);
    let generated_rs = emit_rust::compile_airlock_to_rust(ast)?;
    let wire_rs = emit_wire::compile_wire_rust(ast);
    let protocols_rs = emit_protocol::compile_protocols_rust(ast)?;
    let durable_otel_rs = emit_durable_otel::compile_durable_otel_rust(ast, app_name);
    let wasm_abi_rs = emit_frontend::compile_wasm_abi_rs(ast);
    let client_sdk_ts = emit_frontend::compile_frontend_ts(ast, app_name);
    let schema_rls_sql = emit_sql::compile_postgres_sql(ast, app_name);
    let docker_compose_yml = emit_infra::compile_docker_compose(ast, app_name);
    let pulumi_index_ts = emit_infra::compile_pulumi_ts(ast, app_name);
    let targets = emit_targets::compile_targets(ast, app_name);
    let airtight = emit_airtight::compile_airtight(ast, app_name);
    Ok(CompiledArtifacts {
        schema_hash,
        generated_rs,
        wire_rs,
        protocols_rs,
        durable_otel_rs,
        wasm_abi_rs,
        client_sdk_ts,
        schema_rls_sql,
        docker_compose_yml,
        pulumi_index_ts,
        targets,
        airtight,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_V11: &str = r#"
network {
  zone browser { trust: untrusted, auth: session, replay_window_s: 300 }
  zone twilio  { trust: external, auth: none, egress: "https://api.twilio.com", replay_window_s: 60 }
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

entity Account { required: [AccountAuth], optional: [] }
entity Space   { required: [SpaceMeta], optional: [] }

@zone(browser)
command VerifyOtp(account_id: Id<Account>, space_id: Id<Space>, code: string) -> Result<bool, Err>

policy command VerifyOtp { authority: server, allow(actor, cmd) => get(Account, cmd.account_id) != null && (actor.role == Role.Admin || actor.id == get(Account, cmd.account_id).AccountAuth.owner_id) }
policy read Space { allow(actor, s) => actor.role == Role.Admin || !s.SpaceMeta.is_private || actor.id == s.SpaceMeta.owner_id }

machine AccountAuthFlow on Account {
  initial: ChallengeSent
  state ChallengeSent {
    on command VerifyOtp -> Verified | same reads [Space]
  }
  terminal state Verified {}
}

invariant BoundedOtp { forall a in Account { a.AccountAuth.failed_attempts <= 5 } }
"#;

    #[test]
    fn parses_and_compiles_v11_read_policy_world_read_reject_commit_and_boundary() {
        let ast = parser::parse_topology(SAMPLE_V11, "sample.airlock").unwrap();
        assert_eq!(ast.boundaries.len(), 1);
        assert_eq!(ast.read_policies.len(), 1);

        let art = compile_all(&ast, "sample").unwrap();
        assert_eq!(art.airtight.findings.len(), 0);
        // v1.1 features present in generated Rust & SQL:
        assert!(art.generated_rs.contains("RejectCommit(Err)"));
        assert!(art.generated_rs.contains("world_read: &WorldRead<'_>"));
        assert!(art.generated_rs.contains("pub fn authorize_read_space"));
        assert!(art.wire_rs.contains("world.authorize_read_space(actor, e)"));
        assert!(art.wire_rs.contains("pub trait AirlockLiveViewAdapter"));
        assert!(art.schema_rls_sql.contains("FOR SELECT USING"));
        assert!(!art.client_sdk_ts.contains("otp_hash"));

        // Signed lockfile + tamper + anti-cheat tests:
        let lf = lockfile::Lockfile::create("sample", &ast, SAMPLE_V11);
        let text = lf.to_toml_text();
        assert!(lockfile::Lockfile::parse(&text).is_ok());
        let tampered = text.replace(&lf.schema_hash, "0x0000000000000000");
        assert!(lockfile::Lockfile::parse(&tampered).is_err());

        // Anti-cheat catches dropped boundary forbid & dropped read policy!
        let weakened_src = SAMPLE_V11
            .replace(r#""std::net", "#, "")
            .replace("policy read Space { allow(actor, s) => actor.role == Role.Admin || !s.SpaceMeta.is_private || actor.id == s.SpaceMeta.owner_id }", "");
        let weakened = parser::parse_topology(&weakened_src, "v2.airlock").unwrap();
        let viols = anti_cheat::check_topology_anti_cheat(&ast, &weakened);
        assert!(viols.iter().any(|v| v.contains("AC_BOUNDARY_FORBID_DROPPED")));
        assert!(viols.iter().any(|v| v.contains("AC_READ_POLICY_DROPPED")));
    }
}
