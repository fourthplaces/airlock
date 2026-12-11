use omono_airlock::generated::*;
use omono_airlock::wire::*;

fn env(zone: ZoneId, auth: ZoneAuth, ts: u64, nonce: &str) -> WireEnvelope {
    WireEnvelope {
        source_zone: zone,
        verified_auth: auth,
        schema_hash: SCHEMA_HASH.to_string(),
        timestamp_s: ts,
        nonce: nonce.to_string(),
        payload_bytes: 256,
    }
}

#[test]
fn omono_wire_projection_redacts_secrets_and_private_spaces() {
    let mut w = World::new();
    let acc_id = w.spawn_account(AccountAuth {
        owner_id: "alice".into(),
        phone_last4: "4242".into(),
        otp_hash: Secret::new("sha256:topsecret".into()),
        failed_attempts: 0,
        challenge_seq: 0,
    });
    let sp_id = w.spawn_space(
        SpaceMeta { owner_id: "alice".into(), is_private: true, note_count: 1 },
        LiveViewCache { synced_rev: 1, headline: "private diary".into() },
    );

    let alice = Actor { id: "alice".into(), role: Role::Member };
    let mallory = Actor { id: "mallory".into(), role: Role::Member };
    let admin = Actor { id: "root".into(), role: Role::Admin };

    // 1. Account projection: owner & admin see phone_last4; mallory gets None; otp_hash DOES NOT EXIST on DTO!
    let acc = w.accounts.get(&acc_id).unwrap();
    assert_eq!(project_account_for_actor(&alice, acc).unwrap().phone_last4, Some("4242".into()));
    assert_eq!(project_account_for_actor(&admin, acc).unwrap().phone_last4, Some("4242".into()));
    assert_eq!(project_account_for_actor(&mallory, acc).unwrap().phone_last4, None);

    // 2. Private space projection: mallory is blocked with WireErr::Forbidden!
    let sp = w.spaces.get(&sp_id).unwrap();
    assert!(project_space_for_actor(&alice, sp).is_ok());
    assert_eq!(project_space_for_actor(&mallory, sp), Err(WireErr::Forbidden));
}

#[test]
fn omono_cross_network_zone_replay_ssrf_rate_and_budget_walls() {
    let mut guard = NetworkGuard::new();
    let alice = Actor { id: "alice".into(), role: Role::Member };
    let admin = Actor { id: "root".into(), role: Role::Admin };

    // 1. Browser CANNOT invoke mTLS-only rhizome command CaptureFunds
    let browser_env = env(ZoneId::Browser, ZoneAuth::Session, 1000, "n1");
    assert!(matches!(
        guard.guard_cmd_capture_funds(&admin, &browser_env, 1005),
        Err(WireErr::ZoneViolation { zone: "browser", command: "CaptureFunds" })
    ));

    // 2. Rhizome peer MUST present Mtls (Session rejected!)
    let bad_auth = env(ZoneId::Rhizome, ZoneAuth::Session, 1000, "n2");
    assert!(matches!(
        guard.guard_cmd_capture_funds(&admin, &bad_auth, 1005),
        Err(WireErr::AuthSchemeMismatch { required: ZoneAuth::Mtls, got: ZoneAuth::Session })
    ));

    // 3. Valid mTLS CaptureFunds succeeds ONCE, then replay with same nonce is BLOCKED!
    let good_mtls = env(ZoneId::Rhizome, ZoneAuth::Mtls, 1000, "n3");
    assert!(guard.guard_cmd_capture_funds(&admin, &good_mtls, 1005).is_ok());
    assert!(matches!(
        guard.guard_cmd_capture_funds(&admin, &good_mtls, 1006),
        Err(WireErr::ReplayDetected { .. })
    ));

    // 4. Stale timestamp outside 60s rhizome replay window is BLOCKED!
    let stale_env = env(ZoneId::Rhizome, ZoneAuth::Mtls, 900, "n4");
    assert!(matches!(
        guard.guard_cmd_capture_funds(&admin, &stale_env, 1005),
        Err(WireErr::ReplayWindowExpired { .. })
    ));

    // 5. Twilio SSRF pin: exact origin OK, lookalike evil host & metadata IP BLOCKED!
    assert!(validate_egress_url(ZoneId::Twilio, "https://api.twilio.com/2010-04-01/Messages.json").is_ok());
    assert!(matches!(validate_egress_url(ZoneId::Twilio, "https://api.twilio.com.evil.com/steal"), Err(WireErr::SsrfBlocked { .. })));
    assert!(matches!(validate_egress_url(ZoneId::Twilio, "http://169.254.169.254/latest/meta-data"), Err(WireErr::SsrfBlocked { .. })));

    // 6. Twilio rate limit (3 per 600s) blocks 4th SMS attempt by same user!
    for i in 0..3 {
        assert!(guard.guard_effect_send_twilio_otp(&alice.id, Some("https://api.twilio.com/v1/sms"), 10, 2000 + i).is_ok());
    }
    assert!(matches!(
        guard.guard_effect_send_twilio_otp(&alice.id, Some("https://api.twilio.com/v1/sms"), 10, 2005),
        Err(WireErr::RateLimitExceeded { target: "SendTwilioOtp", limit: 3, .. })
    ));

    // 7. Budget cap (5000 cents/day) blocks runaway spend across users!
    assert!(matches!(
        guard.guard_effect_send_twilio_otp("bob", Some("https://api.twilio.com/v1/sms"), 5000, 2010),
        Err(WireErr::BudgetCapExceeded { target: "SendTwilioOtp", cap_cents: 5000, .. })
    ));
}
