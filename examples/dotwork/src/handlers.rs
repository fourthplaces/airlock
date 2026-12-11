use crate::generated::*;

pub struct DotworkHandlers;

impl Handlers for DotworkHandlers {
    fn on_room_lifecycle_open_commit_doc_rev(
        &self,
        target: RoomCmdTx<'_>,
        input: &CmdCommitDocRev,
        _actor: &Actor,
        fx: &mut Fx_RoomLifecycle_Open_CommitDocRev<'_>,
    ) -> RoomLifecycle_Open_CommitDocRev_Next {
        if target.room_meta.active_rev != input.expected_rev {
            return RoomLifecycle_Open_CommitDocRev_Next::Reject(DotworkErr::StaleRev);
        }
        target.room_meta.active_rev += 1;
        fx.render_preview_frame(target.id, target.room_meta.active_rev);
        RoomLifecycle_Open_CommitDocRev_Next::Stay
    }

    fn on_room_lifecycle_open_frame_rendered(
        &self,
        target: RoomEvTx<'_>,
        input: &EvFrameRendered,
        fx: &mut Fx_RoomLifecycle_Open_FrameRendered<'_>,
    ) -> RoomLifecycle_Open_FrameRendered_Next {
        if input.rev >= target.canvas_replica.rendered_rev {
            target.canvas_replica.rendered_rev = input.rev;
            target.canvas_replica.frame_checksum = input.checksum;
            fx.broadcast_canvas_patch(target.id, input.rev, input.checksum);
        }
        RoomLifecycle_Open_FrameRendered_Next::Stay
    }

    fn on_room_lifecycle_open_close_room(
        &self,
        _target: RoomCmdTx<'_>,
        _input: &CmdCloseRoom,
        _actor: &Actor,
        _fx: &mut Fx_RoomLifecycle_Open_CloseRoom<'_>,
    ) -> RoomLifecycle_Open_CloseRoom_Next {
        RoomLifecycle_Open_CloseRoom_Next::Closed
    }

    fn on_edit_lease_free_acquire_lease(
        &self,
        target: LeaseCmdTx<'_>,
        _input: &CmdAcquireLease,
        actor: &Actor,
        _fx: &mut Fx_EditLease_Free_AcquireLease<'_>,
    ) -> EditLease_Free_AcquireLease_Next {
        target.lease_state.holder_id = actor.id.clone();
        target.lease_state.lease_epoch += 1;
        EditLease_Free_AcquireLease_Next::Held
    }

    fn on_edit_lease_held_release_lease(
        &self,
        target: LeaseCmdTx<'_>,
        _input: &CmdReleaseLease,
        _actor: &Actor,
        _fx: &mut Fx_EditLease_Held_ReleaseLease<'_>,
    ) -> EditLease_Held_ReleaseLease_Next {
        target.lease_state.holder_id.clear();
        EditLease_Held_ReleaseLease_Next::Free
    }

    fn on_edit_lease_held_force_expire_lease(
        &self,
        target: LeaseCmdTx<'_>,
        _input: &CmdForceExpireLease,
        _actor: &Actor,
        _fx: &mut Fx_EditLease_Held_ForceExpireLease<'_>,
    ) -> EditLease_Held_ForceExpireLease_Next {
        target.lease_state.holder_id.clear();
        target.lease_state.lease_epoch += 1;
        EditLease_Held_ForceExpireLease_Next::Free
    }

    fn on_shotgun_coord_idle_launch_shotgun(
        &self,
        target: ShotgunCmdTx<'_>,
        input: &CmdLaunchShotgun,
        _actor: &Actor,
        fx: &mut Fx_ShotgunCoord_Idle_LaunchShotgun<'_>,
    ) -> ShotgunCoord_Idle_LaunchShotgun_Next {
        if input.candidates == 0 || input.candidates > 16 {
            return ShotgunCoord_Idle_LaunchShotgun_Next::Reject(DotworkErr::InvalidSnapshot);
        }
        target.shotgun_job.candidate_count = input.candidates;
        fx.run_shotgun_batch(target.id, input.candidates);
        ShotgunCoord_Idle_LaunchShotgun_Next::Running
    }

    fn on_shotgun_coord_aborted_launch_shotgun(
        &self,
        target: ShotgunCmdTx<'_>,
        input: &CmdLaunchShotgun,
        _actor: &Actor,
        fx: &mut Fx_ShotgunCoord_Aborted_LaunchShotgun<'_>,
    ) -> ShotgunCoord_Aborted_LaunchShotgun_Next {
        if input.candidates == 0 || input.candidates > 16 {
            return ShotgunCoord_Aborted_LaunchShotgun_Next::Reject(DotworkErr::InvalidSnapshot);
        }
        target.shotgun_job.candidate_count = input.candidates;
        fx.run_shotgun_batch(target.id, input.candidates);
        ShotgunCoord_Aborted_LaunchShotgun_Next::Running
    }

    fn on_shotgun_coord_running_shotgun_scored(
        &self,
        target: ShotgunEvTx<'_>,
        input: &EvShotgunScored,
        _fx: &mut Fx_ShotgunCoord_Running_ShotgunScored<'_>,
    ) -> ShotgunCoord_Running_ShotgunScored_Next {
        if input.passed && target.shotgun_job.candidate_count > 0 {
            target.shotgun_job.base_rev = input.rev;
            ShotgunCoord_Running_ShotgunScored_Next::Committed
        } else {
            ShotgunCoord_Running_ShotgunScored_Next::Aborted
        }
    }

    fn on_shotgun_coord_running_shotgun_failed(
        &self,
        _target: ShotgunEvTx<'_>,
        _input: &EvShotgunFailed,
        _fx: &mut Fx_ShotgunCoord_Running_ShotgunFailed<'_>,
    ) -> ShotgunCoord_Running_ShotgunFailed_Next {
        ShotgunCoord_Running_ShotgunFailed_Next::Aborted
    }
}
