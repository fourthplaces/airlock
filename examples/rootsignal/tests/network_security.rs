use rootsignal_airlock::generated::*;
use rootsignal_airlock::handlers::RootSignalHandlers;
use rootsignal_airlock::wire::*;

fn env(zone: ZoneId, auth: ZoneAuth, ts: u64, nonce: &str) -> WireEnvelope {
    WireEnvelope {
        source_zone: zone,
        verified_auth: auth,
        schema_hash: SCHEMA_HASH.to_string(),
        timestamp_s: ts,
        nonce: nonce.to_string(),
        payload_bytes: 200,
    }
}

#[test]
fn rootsignal_ssrf_gauntlet_pinned_llm_mtls_and_budget_enforcement() {
    // 1. Live SSRF Gauntlet against web_crawler (PublicInternetNoPrivateIps)
    assert!(validate_egress_url(ZoneId::Web_crawler, "https://news.ycombinator.com/item?id=1").is_ok());
    let ssrf_attacks = [
        "http://example.com/downgrade",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "https://10.0.0.5/internal-api",
        "https://192.168.1.1/router",
        "https://172.16.0.10/db",
        "https://[::1]/secret",
        "https://[fe80::1]/link-local",
        "https://0x7f000001/hex-loopback",
        "https://2130706433/decimal-loopback",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://attacker@example.com/creds",
    ];
    for url in ssrf_attacks {
        assert!(
            matches!(validate_egress_url(ZoneId::Web_crawler, url), Err(WireErr::SsrfBlocked { .. })),
            "Expected SSRF block for {}",
            url
        );
    }

    // 2. Pinned LLM origin blocks lookalike exfiltration domains
    assert!(validate_egress_url(ZoneId::Llm_api, "https://api.anthropic.com/v1/messages").is_ok());
    assert!(matches!(
        validate_egress_url(ZoneId::Llm_api, "https://api.anthropic.com.evil.io/v1/messages"),
        Err(WireErr::SsrfBlocked { .. })
    ));

    // 3. Operator UI CANNOT invoke mTLS scout_worker command RecordCrawlCost
    let mut guard = NetworkGuard::new();
    let analyst = Actor { id: "analyst_1".into(), role: Role::Analyst };
    let worker = Actor { id: "worker_1".into(), role: Role::ScoutWorker };
    let ui_env = env(ZoneId::Operator_ui, ZoneAuth::Session, 3000, "r1");
    assert!(matches!(
        guard.guard_cmd_record_crawl_cost(&analyst, &ui_env, 3001),
        Err(WireErr::ZoneViolation { zone: "operator_ui", command: "RecordCrawlCost" })
    ));
    let mtls_env = env(ZoneId::Scout_worker, ZoneAuth::Mtls, 3000, "r2");
    assert!(guard.guard_cmd_record_crawl_cost(&worker, &mtls_env, 3001).is_ok());

    // 4. Wire projection redacts @visibility(owner) operator_notes & physically omits proxy_auth_token
    let mut w = World::new();
    let h = RootSignalHandlers;
    let m_id = w.spawn_mission(ScoutMission {
        owner_id: "analyst_1".into(),
        proxy_auth_token: Secret::new("px_live_secret".into()),
        operator_notes: "investigating civic water permits".into(),
        spent_cents: 0,
        max_budget_cents: 100,
        pages_fetched: 0,
        max_pages: 50,
    });
    let reader = Actor { id: "public_reader".into(), role: Role::Reader };
    let m = w.missions.get(&m_id).unwrap();
    assert_eq!(project_mission_for_actor(&analyst, m).unwrap().operator_notes, Some("investigating civic water permits".into()));
    assert_eq!(project_mission_for_actor(&reader, m).unwrap().operator_notes, None);

    // 5. Budget overflow deterministically halts mission in terminal BudgetHalted state!
    assert!(w.dispatch_start_mission(&h, &analyst, CmdStartMission { mission_id: m_id, target_url: "https://example.org/permits".into() }).is_ok());
    assert!(w.dispatch_record_crawl_cost(&h, &worker, CmdRecordCrawlCost { mission_id: m_id, cost_cents: 40, pages: 5 }).is_ok());
    assert!(w.dispatch_record_crawl_cost(&h, &worker, CmdRecordCrawlCost { mission_id: m_id, cost_cents: 80, pages: 5 }).is_ok());
    assert_eq!(w.missions.get(&m_id).unwrap().state_mission_lifecycle, MissionLifecycleState::BudgetHalted);
    assert!(w.check_invariants().is_ok());
}
