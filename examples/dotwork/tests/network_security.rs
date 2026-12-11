use dotwork_airlock::generated::*;
use dotwork_airlock::handlers::DotworkHandlers;
use dotwork_airlock::wire::*;

fn env(zone: ZoneId, auth: ZoneAuth, ts: u64, nonce: &str) -> WireEnvelope {
    WireEnvelope {
        source_zone: zone,
        verified_auth: auth,
        schema_hash: SCHEMA_HASH.to_string(),
        timestamp_s: ts,
        nonce: nonce.to_string(),
        payload_bytes: 128,
    }
}

#[test]
fn dotwork_frontend_projection_zone_isolation_and_live_flow() {
    let mut w = World::new();
    let h = DotworkHandlers;
    let room_id = w.spawn_room(
        RoomMeta {
            owner_id: "craig".into(),
            is_private: true,
            invite_token_hash: Secret::new("tok_secret_hash".into()),
            owner_email: "craig@fourthplaces.com".into(),
            active_rev: 0,
        },
        CanvasReplica { rendered_rev: 0, frame_checksum: 0 },
    );
    let lease_id = w.spawn_lease(LeaseState { room_id, holder_id: String::new(), lease_epoch: 0 });
    let sg_id = w.spawn_shotgun(ShotgunJob { room_id, owner_id: "craig".into(), base_rev: 0, candidate_count: 0 });

    let owner = Actor { id: "craig".into(), role: Role::Owner };
    let viewer = Actor { id: "guest".into(), role: Role::Viewer };

    // 1. Private room projection blocks guest; owner sees owner_email; invite_token_hash absent from DTO!
    let room = w.rooms.get(&room_id).unwrap();
    assert_eq!(project_room_for_actor(&owner, room).unwrap().owner_email, Some("craig@fourthplaces.com".into()));
    assert_eq!(project_room_for_actor(&viewer, room), Err(WireErr::Forbidden));

    // 2. Studio UI cannot invoke internal sync_peer ForceExpireLease
    let mut guard = NetworkGuard::new();
    let ui_env = env(ZoneId::Studio_ui, ZoneAuth::Session, 5000, "d1");
    assert!(matches!(
        guard.guard_cmd_force_expire_lease(&owner, &ui_env, 5001),
        Err(WireErr::ZoneViolation { zone: "studio_ui", command: "ForceExpireLease" })
    ));

    // 3. End-to-end live studio state flow: AcquireLease -> CommitDocRev -> FrameRendered -> LaunchShotgun -> Committed
    assert!(w.dispatch_acquire_lease(&h, &owner, CmdAcquireLease { lease_id }).is_ok());
    assert!(w.dispatch_commit_doc_rev(&h, &viewer, CmdCommitDocRev { room_id, expected_rev: 0 }).is_err()); // Viewer denied!
    assert!(w.dispatch_commit_doc_rev(&h, &owner, CmdCommitDocRev { room_id, expected_rev: 0 }).is_ok());
    assert!(w.dispatch_event_frame_rendered(&h, EvFrameRendered { room_id, rev: 1, checksum: 0xdeadbeef }).is_ok());
    assert!(w.dispatch_launch_shotgun(&h, &owner, CmdLaunchShotgun { shotgun_id: sg_id, candidates: 4 }).is_ok());
    assert!(w.dispatch_event_shotgun_scored(&h, EvShotgunScored { shotgun_id: sg_id, rev: 1, passed: true }).is_ok());
    assert_eq!(w.shotguns.get(&sg_id).unwrap().state_shotgun_coord, ShotgunCoordState::Committed);
    assert!(w.dispatch_close_room(&h, &owner, CmdCloseRoom { room_id }).is_ok());
    // Terminal state Closed blocks all further commits!
    assert!(w.dispatch_commit_doc_rev(&h, &owner, CmdCommitDocRev { room_id, expected_rev: 1 }).is_err());
    assert!(w.check_invariants().is_ok());
}
