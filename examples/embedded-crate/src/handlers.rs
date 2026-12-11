use crate::generated::*;

pub struct DemoHandlers;

impl Handlers for DemoHandlers {
    fn on_account_auth_flow_challenge_sent_verify_otp(
        &self,
        target: AccountCmdTx<'_>,
        input: &CmdVerifyOtp,
        _actor: &Actor,
        _fx: &mut Fx_AccountAuthFlow_ChallengeSent_VerifyOtp<'_>,
    ) -> AccountAuthFlow_ChallengeSent_VerifyOtp_Next {
        // Hardened `&Secret<String>`: un-reassignable, constant-time verify_eq_str only!
        // `target.account_auth.owner_id` is `&str` — impossible to reassign or overwrite!
        if target.account_auth.otp_hash.verify_eq_str(&input.code) {
            return AccountAuthFlow_ChallengeSent_VerifyOtp_Next::Verified;
        }
        *target.account_auth.failed_attempts += 1;
        if *target.account_auth.failed_attempts >= 5 {
            AccountAuthFlow_ChallengeSent_VerifyOtp_Next::Locked
        } else {
            // RejectCommit: returns Err(InvalidOtp) AND atomically persists failed_attempts!
            AccountAuthFlow_ChallengeSent_VerifyOtp_Next::RejectCommit(DemoErr::InvalidOtp)
        }
    }

    fn on_space_flow_open_commit_with_lease(
        &self,
        target: SpaceCmdTx<'_>,
        input: &CmdCommitWithLease,
        actor: &Actor,
        _fx: &mut Fx_SpaceFlow_Open_CommitWithLease<'_>,
        world_read: &Read_SpaceFlow_Open_CommitWithLease<'_>,
    ) -> SpaceFlow_Open_CommitWithLease_Next {
        // Per-Edge Scoped Read View: `world_read` ONLY exposes `get_lease(LeaseId)` (cannot read Account or Space)!
        // `target.space_meta.owner_id` is `&str` — cannot be mutated or swapped!
        let Some(lease) = world_read.get_lease(input.lease_id) else {
            return SpaceFlow_Open_CommitWithLease_Next::Reject(DemoErr::NotLeaseHolder);
        };
        if !lease.lease_meta.active || lease.lease_meta.holder_id != actor.id {
            return SpaceFlow_Open_CommitWithLease_Next::Reject(DemoErr::NotLeaseHolder);
        }
        *target.space_meta.rev += 1;
        SpaceFlow_Open_CommitWithLease_Next::Stay
    }
}
