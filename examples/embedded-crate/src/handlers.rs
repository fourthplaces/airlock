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
        if target.account_auth.otp_hash.expose_for_auth() == &input.code {
            return AccountAuthFlow_ChallengeSent_VerifyOtp_Next::Verified;
        }
        target.account_auth.failed_attempts += 1;
        if target.account_auth.failed_attempts >= 5 {
            AccountAuthFlow_ChallengeSent_VerifyOtp_Next::Locked
        } else {
            // v1.1 RejectCommit: returns Err(InvalidOtp) AND atomically persists failed_attempts!
            AccountAuthFlow_ChallengeSent_VerifyOtp_Next::RejectCommit(DemoErr::InvalidOtp)
        }
    }

    fn on_space_flow_open_commit_with_lease(
        &self,
        target: SpaceCmdTx<'_>,
        input: &CmdCommitWithLease,
        actor: &Actor,
        _fx: &mut Fx_SpaceFlow_Open_CommitWithLease<'_>,
        world_read: &WorldRead<'_>,
    ) -> SpaceFlow_Open_CommitWithLease_Next {
        // v1.1 Cross-Entity WorldRead<'_>: read-only check that actor holds an active Lease!
        let Some(lease) = world_read.get_lease(input.lease_id) else {
            return SpaceFlow_Open_CommitWithLease_Next::Reject(DemoErr::NotLeaseHolder);
        };
        if !lease.lease_meta.active || lease.lease_meta.holder_id != actor.id {
            return SpaceFlow_Open_CommitWithLease_Next::Reject(DemoErr::NotLeaseHolder);
        }
        target.space_meta.rev += 1;
        SpaceFlow_Open_CommitWithLease_Next::Stay
    }
}
