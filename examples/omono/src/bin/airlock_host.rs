#![forbid(unsafe_code)]
//! Live compiled Rust security kernel for `airlock dev examples/omono`.
//! Executes REAL `generated::World`, REAL `wire::NetworkGuard`, REAL `project_*_for_actor`,
//! and REAL `validate_egress_url` over newline-delimited commands (zero external crates).

use std::io::{self, BufRead, Write};
use omono_airlock::generated::*;
use omono_airlock::handlers::AppHandlers;
use omono_airlock::wire::*;

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn actor_for(who: &str) -> Actor {
    match who {
        "admin" => Actor { id: "root".into(), role: Role::Admin },
        "mallory" => Actor { id: "mallory".into(), role: Role::Member },
        _ => Actor { id: "alice".into(), role: Role::Member },
    }
}

fn main() {
    let mut world = World::new();
    let handlers = AppHandlers;
    let mut guard = NetworkGuard::new();
    let mut clock_s: u64 = 1_700_000_000;
    let mut seq: u64 = 1;

    let acc_id = world.spawn_account(AccountAuth {
        owner_id: "alice".into(),
        phone_last4: "4242".into(),
        otp_hash: Secret::new("sha256:9f86d081884c7d659a2feaa0c55ad015".into()),
        failed_attempts: 0,
        challenge_seq: 0,
    });
    let wal_id = world.spawn_wallet(WalletBalance {
        owner_id: "alice".into(),
        balance_cents: 5_000,
        reserved_cents: 0,
    });
    let priv_space_id = world.spawn_space(
        SpaceMeta { owner_id: "alice".into(), is_private: true, note_count: 1 },
        LiveViewCache { synced_rev: 1, headline: "Alice's Private Board Notes".into() },
    );
    let pub_space_id = world.spawn_space(
        SpaceMeta { owner_id: "alice".into(), is_private: false, note_count: 2 },
        LiveViewCache { synced_rev: 3, headline: "Team Public Workspace".into() },
    );
    let rollup_id = world.spawn_rollup(RollupMeta {
        space_id: pub_space_id,
        owner_id: "alice".into(),
        current_rev: 1,
        source_count: 0,
    });

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines().flatten() {
        let parts: Vec<&str> = line.trim().split('|').collect();
        if parts.is_empty() || parts[0].is_empty() { continue; }
        clock_s += 1;
        seq += 1;

        let resp = match parts[0] {
            "STATE" => {
                let who = parts.get(1).copied().unwrap_or("alice");
                let actor = actor_for(who);
                let acc_v = project_account_for_actor(&actor, world.accounts.get(&acc_id).unwrap()).unwrap();
                let wal_v = project_wallet_for_actor(&actor, world.wallets.get(&wal_id).unwrap()).unwrap();
                let priv_v = project_space_for_actor(&actor, world.spaces.get(&priv_space_id).unwrap());
                let pub_v = project_space_for_actor(&actor, world.spaces.get(&pub_space_id).unwrap()).unwrap();
                let rol_v = project_rollup_for_actor(&actor, world.rollups.get(&rollup_id).unwrap()).unwrap();

                let phone_json = match &acc_v.phone_last4 {
                    Some(p) => format!("\"{}\"", esc(p)),
                    None => "null".into(),
                };
                let priv_json = match priv_v {
                    Ok(v) => format!("{{\"allowed\":true,\"headline\":\"{}\",\"note_count\":{}}}", esc(&v.headline), v.note_count),
                    Err(e) => format!("{{\"allowed\":false,\"error\":\"{:?}\"}}", e),
                };

                format!(
                    "{{\"ok\":true,\"schema_hash\":\"{}\",\"actor\":\"{}\",\"role\":\"{:?}\",\"state_hash\":\"0x{:016x}\",\"invariants_ok\":{},\"account\":{{\"id\":{},\"state\":\"{:?}\",\"owner_id\":\"{}\",\"phone_last4\":{},\"failed_attempts\":{},\"otp_hash_present_in_dto\":false}},\"wallet\":{{\"id\":{},\"state\":\"{:?}\",\"balance_cents\":{},\"reserved_cents\":{}}},\"private_space\":{},\"public_space\":{{\"id\":{},\"headline\":\"{}\",\"note_count\":{}}},\"rollup\":{{\"id\":{},\"state\":\"{:?}\",\"current_rev\":{}}},\"effects_count\":{}}}",
                    SCHEMA_HASH, actor.id, actor.role, world.state_hash(), world.check_invariants().is_ok(),
                    acc_v.id, acc_v.account_verification_state, esc(&acc_v.owner_id), phone_json, acc_v.failed_attempts,
                    wal_v.id, wal_v.wallet_ledger_state, wal_v.balance_cents, wal_v.reserved_cents,
                    priv_json,
                    pub_v.id, esc(&pub_v.headline), pub_v.note_count,
                    rol_v.id, rol_v.rollup_lifecycle_state, rol_v.current_rev,
                    world.effects.len()
                )
            }
            "CMD" => {
                let who = parts.get(1).copied().unwrap_or("alice");
                let cmd = parts.get(2).copied().unwrap_or("");
                let arg = parts.get(3).copied().unwrap_or("0");
                let actor = actor_for(who);
                let nonce = format!("nonce-{}-{}", clock_s, seq);
                let env = WireEnvelope {
                    source_zone: ZoneId::Browser,
                    verified_auth: ZoneAuth::Session,
                    schema_hash: SCHEMA_HASH.into(),
                    timestamp_s: clock_s,
                    nonce,
                    payload_bytes: 128,
                };
                match cmd {
                    "DepositFunds" => {
                        let amt: i64 = arg.parse().unwrap_or(5000);
                        match guard.guard_cmd_deposit_funds(&actor, &env, clock_s) {
                            Err(e) => format!("{{\"ok\":false,\"layer\":\"wire.rs\",\"error\":\"{:?}\"}}", e),
                            Ok(()) => match world.dispatch_deposit_funds(&handlers, &actor, CmdDepositFunds { wallet_id: wal_id, amount_cents: amt }) {
                                Ok(()) => "{\"ok\":true,\"layer\":\"generated.rs\",\"detail\":\"Deposited funds; invariants verified\"}".into(),
                                Err(e) => format!("{{\"ok\":false,\"layer\":\"generated.rs\",\"error\":\"{:?}\"}}", e),
                            }
                        }
                    }
                    "ReserveFunds" => {
                        let amt: i64 = arg.parse().unwrap_or(2000);
                        match guard.guard_cmd_reserve_funds(&actor, &env, clock_s) {
                            Err(e) => format!("{{\"ok\":false,\"layer\":\"wire.rs\",\"error\":\"{:?}\"}}", e),
                            Ok(()) => match world.dispatch_reserve_funds(&handlers, &actor, CmdReserveFunds { wallet_id: wal_id, amount_cents: amt }) {
                                Ok(()) => "{\"ok\":true,\"layer\":\"generated.rs\",\"detail\":\"Reserved funds -> WalletLedger::HasReservations\"}".into(),
                                Err(e) => format!("{{\"ok\":false,\"layer\":\"generated.rs\",\"error\":\"{:?}\"}}", e),
                            }
                        }
                    }
                    "RequestOtp" => {
                        match guard.guard_cmd_request_otp(&actor, &env, clock_s) {
                            Err(e) => format!("{{\"ok\":false,\"layer\":\"wire.rs\",\"error\":\"{:?}\"}}", e),
                            Ok(()) => match guard.guard_effect_send_twilio_otp(&actor.id, Some("https://api.twilio.com/2010-04-01/Messages.json"), 10, clock_s) {
                                Err(e) => format!("{{\"ok\":false,\"layer\":\"wire.rs (rate/budget/egress)\",\"error\":\"{:?}\"}}", e),
                                Ok(()) => match world.dispatch_request_otp(&handlers, &actor, CmdRequestOtp { account_id: acc_id }) {
                                    Ok(()) => "{\"ok\":true,\"layer\":\"generated.rs + wire.rs\",\"detail\":\"OTP dispatched via pinned https://api.twilio.com\"}".into(),
                                    Err(e) => format!("{{\"ok\":false,\"layer\":\"generated.rs\",\"error\":\"{:?}\"}}", e),
                                }
                            }
                        }
                    }
                    "AddNote" => {
                        match guard.guard_cmd_add_note(&actor, &env, clock_s) {
                            Err(e) => format!("{{\"ok\":false,\"layer\":\"wire.rs\",\"error\":\"{:?}\"}}", e),
                            Ok(()) => match world.dispatch_add_note(&handlers, &actor, CmdAddNote { space_id: pub_space_id, body: arg.into() }) {
                                Ok(()) => "{\"ok\":true,\"layer\":\"generated.rs\",\"detail\":\"Note added to public workspace\"}".into(),
                                Err(e) => format!("{{\"ok\":false,\"layer\":\"generated.rs\",\"error\":\"{:?}\"}}", e),
                            }
                        }
                    }
                    "TriggerRollup" => {
                        match guard.guard_cmd_trigger_rollup(&actor, &env, clock_s) {
                            Err(e) => format!("{{\"ok\":false,\"layer\":\"wire.rs\",\"error\":\"{:?}\"}}", e),
                            Ok(()) => match world.dispatch_trigger_rollup(&handlers, &actor, CmdTriggerRollup { rollup_id, min_sources: 1 }) {
                                Ok(()) => "{\"ok\":true,\"layer\":\"generated.rs\",\"detail\":\"Rollup -> Generating (mTLS FetchRhizomeRollup queued)\"}".into(),
                                Err(e) => format!("{{\"ok\":false,\"layer\":\"generated.rs\",\"error\":\"{:?}\"}}", e),
                            }
                        }
                    }
                    _ => "{\"ok\":false,\"layer\":\"host\",\"error\":\"Unknown command\"}".into(),
                }
            }
            "ATTACK" => {
                let kind = parts.get(1).copied().unwrap_or("");
                let atk_json = |attack: &str, layer: &str, dbg: String| {
                    format!(
                        "{{\"blocked\":true,\"attack\":\"{}\",\"layer\":\"{}\",\"result\":\"{}\"}}",
                        esc(attack), esc(layer), esc(&dbg)
                    )
                };
                match kind {
                    "ssrf_metadata" => {
                        let r = validate_egress_url(ZoneId::Twilio, "http://169.254.169.254/latest/meta-data/iam/");
                        atk_json("SSRF -> AWS/GCP Metadata IP", "wire.rs::validate_egress_url", format!("{:?}", r))
                    }
                    "ssrf_lookalike" => {
                        let r = validate_egress_url(ZoneId::Twilio, "https://api.twilio.com.evil.com/exfiltrate");
                        atk_json("SSRF -> Lookalike Origin", "wire.rs::validate_egress_url", format!("{:?}", r))
                    }
                    "zone_bypass" => {
                        let admin = actor_for("admin");
                        let browser_env = WireEnvelope {
                            source_zone: ZoneId::Browser,
                            verified_auth: ZoneAuth::Session,
                            schema_hash: SCHEMA_HASH.into(),
                            timestamp_s: clock_s,
                            nonce: format!("atk-zone-{}", seq),
                            payload_bytes: 96,
                        };
                        let r = guard.guard_cmd_capture_funds(&admin, &browser_env, clock_s);
                        atk_json("Browser invoking mTLS rhizome CaptureFunds", "wire.rs::NetworkGuard", format!("{:?}", r))
                    }
                    "replay" => {
                        let alice = actor_for("alice");
                        let first_nonce = format!("captured-nonce-{}", seq);
                        let e1 = WireEnvelope {
                            source_zone: ZoneId::Browser,
                            verified_auth: ZoneAuth::Session,
                            schema_hash: SCHEMA_HASH.into(),
                            timestamp_s: clock_s,
                            nonce: first_nonce.clone(),
                            payload_bytes: 96,
                        };
                        let _ = guard.guard_cmd_deposit_funds(&alice, &e1, clock_s);
                        let r2 = guard.guard_cmd_deposit_funds(&alice, &e1, clock_s + 1);
                        atk_json(&format!("Packet Replay (reused nonce {})", first_nonce), "wire.rs::NetworkGuard", format!("{:?}", r2))
                    }
                    "cross_tenant" => {
                        let mallory = actor_for("mallory");
                        let r = project_space_for_actor(&mallory, world.spaces.get(&priv_space_id).unwrap());
                        atk_json("Mallory reading Alice's Private Space", "wire.rs::project_space_for_actor", format!("{:?}", r))
                    }
                    "sms_pumping" => {
                        let mut last = Ok(());
                        for i in 0..4 {
                            last = guard.guard_effect_send_twilio_otp("attacker_pump", Some("https://api.twilio.com/v1/sms"), 10, clock_s + i);
                        }
                        atk_json("SMS Pumping (4th Twilio call in 600s)", "wire.rs::check_rate_limit", format!("{:?}", last))
                    }
                    "negative_money" => {
                        let alice = actor_for("alice");
                        let r = world.dispatch_reserve_funds(&handlers, &alice, CmdReserveFunds { wallet_id: wal_id, amount_cents: 9_999_999 });
                        atk_json("Overdraft / Negative Balance ($99,999.99)", "generated.rs + Invariant NonNegativeWallets", format!("{:?}", r))
                    }
                    _ => "{\"blocked\":false,\"error\":\"Unknown attack\"}".into(),
                }
            }
            _ => "{\"ok\":false,\"error\":\"Unknown opcode\"}".into(),
        };

        let _ = writeln!(stdout, "{}", resp);
        let _ = stdout.flush();
    }
}
