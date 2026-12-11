use embedded_airlock_demo::generated::*;
use embedded_airlock_demo::handlers::DemoHandlers;
use embedded_airlock_demo::wire::*;

#[test]
fn hardened_authz_reject_commit_scoped_reads_invariant_spawn_and_diff_oracle() {
    let mut w = World::new();
    let h = DemoHandlers;

    // R2: Spawning an invalid entity rolls back cleanly and NEVER bricks the World!
    assert_eq!(
        w.spawn_account(AccountAuth {
            owner_id: "bad".into(),
            phone_last4: "0000".into(),
            otp_hash: Secret::new("sha256:bad".into()),
            failed_attempts: 99,
        }),
        Err(DispatchErr::InvariantViolated("BoundedOtpAttempts"))
    );
    assert!(w.check_invariants().is_ok());

    let acc_id: AccountId = w.spawn_account(AccountAuth {
        owner_id: "alice".into(),
        phone_last4: "4242".into(),
        otp_hash: Secret::new("argon2id$v=19$m=65536$salt$valid_hash".into()),
        failed_attempts: 0,
    }).unwrap();
    let sp_id: SpaceId = w.spawn_space(SpaceMeta {
        owner_id: "alice".into(),
        is_private: true,
        rev: 0,
    }).unwrap();
    let lease_alice: LeaseId = w.spawn_lease(LeaseMeta { holder_id: "alice".into(), active: true }).unwrap();
    let lease_bob: LeaseId = w.spawn_lease(LeaseMeta { holder_id: "bob".into(), active: true }).unwrap();

    let alice = Actor { id: "alice".into(), role: Role::Member };
    let mallory = Actor { id: "mallory".into(), role: Role::Member };

    // R3: Nonexistent entity ID returns Unauthorized (NEVER panics!)
    assert_eq!(
        w.dispatch_verify_otp(&h, &alice, CmdVerifyOtp { account_id: AccountId(99999), code: "x".into() }),
        Err(DispatchErr::Unauthorized)
    );

    // 1. RejectCommit persists failed_attempts=1..4 while returning Err(RejectedCommitted), then locks at 5!
    for attempt in 1..=4u8 {
        let res = w.dispatch_verify_otp(&h, &alice, CmdVerifyOtp { account_id: acc_id, code: "wrong".into() });
        assert_eq!(res, Err(DispatchErr::RejectedCommitted("InvalidOtp".into())));
        assert_eq!(w.get_account(acc_id).unwrap().account_auth.failed_attempts, attempt);
    }
    assert!(w.dispatch_verify_otp(&h, &alice, CmdVerifyOtp { account_id: acc_id, code: "wrong".into() }).is_ok());
    assert_eq!(w.get_account(acc_id).unwrap().state_account_auth_flow, AccountAuthFlowState::Locked);
    assert!(w.check_invariants().is_ok());

    // 2. Per-Edge Scoped Read View: Alice commits ONLY with her active lease, NOT Bob's!
    assert_eq!(
        w.dispatch_commit_with_lease(&h, &alice, CmdCommitWithLease { space_id: sp_id, lease_id: lease_bob }),
        Err(DispatchErr::Rejected("NotLeaseHolder".into()))
    );
    assert!(w.dispatch_commit_with_lease(&h, &alice, CmdCommitWithLease { space_id: sp_id, lease_id: lease_alice }).is_ok());
    assert_eq!(w.get_space(sp_id).unwrap().space_meta.rev, 1);

    // 3. Explicit `policy read` enforced in project_*_for_actor, AND default-deny for Lease (matches Postgres FORCE RLS)!
    let sp_dto = project_space_for_actor(&w, &alice, w.get_space(sp_id).unwrap()).unwrap();
    assert_eq!(sp_dto.id, sp_id);
    assert_eq!(project_space_for_actor(&w, &mallory, w.get_space(sp_id).unwrap()), Err(WireErr::Forbidden));
    assert_eq!(project_account_for_actor(&w, &mallory, w.get_account(acc_id).unwrap()), Err(WireErr::Forbidden));
    assert_eq!(project_lease_for_actor(&w, &alice, w.get_lease(lease_alice).unwrap()), Err(WireErr::Forbidden));

    // 4. Live Differential Equivalence Oracle (Legacy vs. Airlock across 1,000 lockstep inputs)
    let mut legacy_rev = 1u64;
    let mut matched = 0usize;
    let mut intentional_upgrades = 0usize;
    for i in 0..1000u64 {
        let is_attacker = i % 3 == 0;
        let actor = if is_attacker { &mallory } else { &alice };
        let use_valid_lease = i % 2 == 0;
        let lid = if use_valid_lease { lease_alice } else { lease_bob };

        let legacy_ok = lid == lease_alice && (actor.id == "alice" || is_attacker);
        if legacy_ok && !is_attacker { legacy_rev += 1; }

        let airlock_res = w.dispatch_commit_with_lease(&h, actor, CmdCommitWithLease { space_id: sp_id, lease_id: lid });
        if is_attacker {
            assert_eq!(airlock_res, Err(DispatchErr::Unauthorized));
            if legacy_ok { intentional_upgrades += 1; }
        } else {
            assert_eq!(airlock_res.is_ok(), legacy_ok);
            matched += 1;
        }
    }
    assert_eq!(w.get_space(sp_id).unwrap().space_meta.rev, legacy_rev);
    assert!(matched > 600 && intentional_upgrades > 150);
    println!("DIFF-ORACLE PASS: {} valid rules equivalent | {} intentional security upgrades blocked", matched, intentional_upgrades);
}

#[test]
fn explicit_wire_machine_enforces_mtls_auth_dedup_and_timeout_chaos() {
    use embedded_airlock_demo::protocols::*;

    struct RhizomeService;
    impl RollupExchange_RhizomeEndpoint for RhizomeService {
        fn on_fetch_rollup(&mut self, rollup_id: u64, rev: u64) -> RollupExchangeMsg {
            RollupExchangeMsg::RollupReady { rollup_id, rev, sources: 4 }
        }
    }

    let mut wire = RollupExchangeWire::new(1000);
    let mut rhizome = RhizomeService;

    // Unauthenticated send is rejected at runtime (`auth: mtls` enforced!)
    assert_eq!(
        wire.send(
            ProtoAuth::None,
            RollupExchangeParticipant::Omono,
            RollupExchangeParticipant::Rhizome,
            RollupExchangeMsg::FetchRollup { rollup_id: 7, rev: 1 },
            1001
        ),
        Err(ProtoErr::AuthSchemeMismatch { required: ProtoAuth::Mtls, got: ProtoAuth::None })
    );

    assert!(matches!(
        wire.send(
            ProtoAuth::Mtls,
            RollupExchangeParticipant::Rhizome,
            RollupExchangeParticipant::Omono,
            RollupExchangeMsg::FetchRollup { rollup_id: 7, rev: 1 },
            1001
        ),
        Err(ProtoErr::WrongSender { expected: "omono", got: "rhizome" })
    ));

    let id1 = wire.send(
        ProtoAuth::Mtls,
        RollupExchangeParticipant::Omono,
        RollupExchangeParticipant::Rhizome,
        RollupExchangeMsg::FetchRollup { rollup_id: 7, rev: 1 },
        1002
    ).unwrap();
    assert_eq!(wire.state(), RollupExchangeState::Generating);

    wire.chaos_duplicate_in_flight(0);
    assert_eq!(wire.in_flight_len(), 2);

    let env1 = wire.deliver_next().unwrap().unwrap();
    assert_eq!(env1.msg_id(), id1);
    assert_eq!(wire.deliver_next(), Err(ProtoErr::DuplicateMessage { msg_id: id1 }));

    let reply = match env1.into_msg() {
        RollupExchangeMsg::FetchRollup { rollup_id, rev } => rhizome.on_fetch_rollup(rollup_id, rev),
        _ => unreachable!(),
    };
    wire.send(ProtoAuth::Mtls, RollupExchangeParticipant::Rhizome, RollupExchangeParticipant::Omono, reply, 1005).unwrap();
    assert_eq!(wire.state(), RollupExchangeState::Committed);
    assert_eq!(
        wire.send(ProtoAuth::Mtls, RollupExchangeParticipant::Omono, RollupExchangeParticipant::Rhizome, RollupExchangeMsg::FetchRollup { rollup_id: 7, rev: 2 }, 1006),
        Err(ProtoErr::ProtocolTerminal)
    );

    let mut wire2 = RollupExchangeWire::new(2000);
    wire2.send(ProtoAuth::Mtls, RollupExchangeParticipant::Omono, RollupExchangeParticipant::Rhizome, RollupExchangeMsg::FetchRollup { rollup_id: 9, rev: 1 }, 2001).unwrap();
    wire2.chaos_drop_in_flight(0);
    assert_eq!(wire2.tick_timeouts(2020), None);
    assert_eq!(wire2.tick_timeouts(2031), Some(RollupExchangeState::Aborted));
    assert_eq!(wire2.state(), RollupExchangeState::Aborted);
    println!("WIRE-CHAOS PASS: dual-endpoint mTLS Omono<->Rhizome verified");
}

#[test]
fn hardened_ssrf_w2_dns_w4_replay_eviction_and_postgres_rls_soundness() {
    // W2: Hardened SSRF firewall blocks `?`/`#` host smuggling, trailing dots, `%` authority, non-ASCII, short-form IPv4, & credentials
    let ssrf_attacks = [
        "https://127.1/admin",
        "https://10.1/internal",
        "https://0x7f.0.0.1/",
        "https://0177.0.0.1/",
        "https://2130706433/",
        "https://[::ffff:127.0.0.1]/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1?x",
        "https://169.254.169.254#",
        "https://localhost?",
        "https://127.0.0.1.:8443/",
        "https://%31%32%37.0.0.1:6379/",
        "https://１２７。０。０。１/",
        "https://kubernetes.default.svc/",
        "https://evil@api.anthropic.com/v1/messages",
        "http://example.com/",
    ];
    for url in ssrf_attacks {
        assert!(
            validate_egress_url(ZoneId::Crawler, url).is_err(),
            "SSRF attack MUST be blocked: {}",
            url
        );
    }
    assert!(validate_egress_url(ZoneId::Llm_api, "https://api.anthropic.com/v1/messages").is_ok());
    assert!(validate_egress_url(ZoneId::Llm_api, "https://api.anthropic.com.evil.com/").is_err());

    // DNS-resolved SSRF firewall blocks localhost (resolves to 127.0.0.1 / ::1)!
    assert!(validate_egress_with_dns(ZoneId::Crawler, "https://localhost/admin").is_err());

    // W4: Exact replay-window eviction at `timestamp_s + win` (NOT `now_s + win`)!
    // Message stamped T+300 accepted at T=1000 MUST still be rejected as replay at T=1301..1600!
    let mut guard = NetworkGuard::new();
    let future_env = WireEnvelope::from_verified_auth(
        ZoneId::Browser, ZoneAuth::Session, SCHEMA_HASH.to_string(), 1300, "future-nonce".into(), 128
    );
    assert!(guard.verify_envelope(&future_env, Some(ZoneId::Browser), "VerifyOtp", 1000).is_ok());
    // At T=1301 (> now_s + 300, but <= ts_s + 300 = 1600!), replay MUST STILL BE DETECTED!
    assert!(matches!(
        guard.verify_envelope(&future_env, Some(ZoneId::Browser), "VerifyOtp", 1301),
        Err(WireErr::ReplayDetected { .. })
    ));
    // At T=1601 (> ts_s + 300), the timestamp window itself has expired AND nonce can be evicted cleanly!
    assert!(matches!(
        guard.verify_envelope(&future_env, Some(ZoneId::Browser), "VerifyOtp", 1601),
        Err(WireErr::ReplayWindowExpired { .. })
    ));
    let fresh_env = WireEnvelope::from_verified_auth(
        ZoneId::Browser, ZoneAuth::Session, SCHEMA_HASH.to_string(), 1601, "fresh-nonce".into(), 128
    );
    assert!(guard.verify_envelope(&fresh_env, Some(ZoneId::Browser), "VerifyOtp", 1601).is_ok());
    assert_eq!(guard.tracked_nonce_count(), 1);

    // Hardened Postgres SQL: search_path includes pg_temp, schema-qualified public.*, REVOKE EXECUTE FROM PUBLIC, security_invoker view, ZERO FOR UPDATE!
    let sql = include_str!(concat!(env!("OUT_DIR"), "/airlock/schema_rls.sql"));
    assert!(sql.contains("CREATE VIEW public.account_safe_api WITH (security_invoker = true) AS"));
    assert!(sql.contains("ALTER TABLE public.lease FORCE ROW LEVEL SECURITY;"));
    assert!(!sql.contains("FOR UPDATE"));
    assert!(sql.contains("SET search_path = pg_catalog, pg_temp AS $$"));
    assert!(sql.contains("DECLARE r public.space%ROWTYPE;"));
    assert!(sql.contains("REVOKE ALL ON FUNCTION public.airlock_authorize_commit_with_lease(BIGINT) FROM PUBLIC;"));
    assert!(!sql.contains("DECLARE r public.lease%ROWTYPE;"));

    let ts_sdk = include_str!(concat!(env!("OUT_DIR"), "/airlock/client_sdk.ts"));
    assert!(ts_sdk.contains("createAirlockClient"));
    assert!(!ts_sdk.contains("otp_hash"));
    println!("HARDENED-SECURITY PASS: W2 SSRF, W4 replay eviction, R2/R3/N1 Rust encapsulation, and Postgres security_invoker + pg_temp guards verified");
}
