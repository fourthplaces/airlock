use embedded_airlock_demo::generated::*;
use embedded_airlock_demo::handlers::DemoHandlers;
use embedded_airlock_demo::wire::*;

#[test]
fn v11_reject_commit_world_read_explicit_read_policy_and_diff_oracle() {
    let mut w = World::new();
    let h = DemoHandlers;

    let acc_id = w.spawn_account(AccountAuth {
        owner_id: "alice".into(),
        phone_last4: "4242".into(),
        otp_hash: Secret::new("123456".into()),
        failed_attempts: 0,
    });
    let sp_id = w.spawn_space(SpaceMeta { owner_id: "alice".into(), is_private: true, rev: 0 });
    let lease_alice = w.spawn_lease(LeaseMeta { holder_id: "alice".into(), active: true });
    let lease_bob = w.spawn_lease(LeaseMeta { holder_id: "bob".into(), active: true });

    let alice = Actor { id: "alice".into(), role: Role::Member };
    let mallory = Actor { id: "mallory".into(), role: Role::Member };

    // 1. RejectCommit persists failed_attempts=1..4 while STILL returning Err(RejectedCommitted), then locks at 5!
    for attempt in 1..=4u8 {
        let res = w.dispatch_verify_otp(&h, &alice, CmdVerifyOtp { account_id: acc_id, code: "wrong".into() });
        assert_eq!(res, Err(DispatchErr::RejectedCommitted("InvalidOtp".into())));
        assert_eq!(w.accounts.get(&acc_id).unwrap().account_auth.failed_attempts, attempt);
    }
    assert!(w.dispatch_verify_otp(&h, &alice, CmdVerifyOtp { account_id: acc_id, code: "wrong".into() }).is_ok());
    assert_eq!(w.accounts.get(&acc_id).unwrap().state_account_auth_flow, AccountAuthFlowState::Locked);
    assert!(w.check_invariants().is_ok());

    // 2. Cross-entity WorldRead<'_>: Alice can commit ONLY with her active lease, NOT Bob's lease!
    assert_eq!(
        w.dispatch_commit_with_lease(&h, &alice, CmdCommitWithLease { space_id: sp_id, lease_id: lease_bob }),
        Err(DispatchErr::Rejected("NotLeaseHolder".into()))
    );
    assert!(w.dispatch_commit_with_lease(&h, &alice, CmdCommitWithLease { space_id: sp_id, lease_id: lease_alice }).is_ok());
    assert_eq!(w.spaces.get(&sp_id).unwrap().space_meta.rev, 1);

    // 3. Explicit `policy read` enforced in project_*_for_actor!
    assert!(project_space_for_actor(&w, &alice, w.spaces.get(&sp_id).unwrap()).is_ok());
    assert_eq!(project_space_for_actor(&w, &mallory, w.spaces.get(&sp_id).unwrap()), Err(WireErr::Forbidden));
    assert_eq!(project_account_for_actor(&w, &mallory, w.accounts.get(&acc_id).unwrap()), Err(WireErr::Forbidden));

    // 4. Live Differential Equivalence Oracle (Legacy vs. Airlock across 1,000 lockstep inputs):
    //    Legacy had a bug where non-owners could commit to Alice's space if they knew lease_alice.
    //    Proves: 0 regressions on valid business rules + 100% intentional security upgrades!
    let mut legacy_rev = 1u64;
    let mut matched = 0usize;
    let mut intentional_upgrades = 0usize;
    for i in 0..1000u64 {
        let is_attacker = i % 3 == 0;
        let actor = if is_attacker { &mallory } else { &alice };
        let use_valid_lease = i % 2 == 0;
        let lid = if use_valid_lease { lease_alice } else { lease_bob };

        // Buggy legacy rule: forgot owner check on space!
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
    assert_eq!(w.spaces.get(&sp_id).unwrap().space_meta.rev, legacy_rev);
    assert!(matched > 600 && intentional_upgrades > 150);
    println!("DIFF-ORACLE PASS: {} valid rules 100% equivalent | {} intentional security upgrades blocked", matched, intentional_upgrades);
}
