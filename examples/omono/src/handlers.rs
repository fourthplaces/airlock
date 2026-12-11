use crate::generated::*;

#[derive(Debug, Default, Clone, Copy)]
pub struct AppHandlers;

impl AppHandlers {
    fn trigger_rollup_common(
        target: &mut RollupCmdTx<'_>,
        input: &CmdTriggerRollup,
    ) -> Result<u64, OmonoErr> {
        if input.min_sources == 0 {
            return Err(OmonoErr::NoSources);
        }
        target.rollup_meta.current_rev = target.rollup_meta.current_rev.saturating_add(1);
        Ok(target.rollup_meta.current_rev)
    }

    fn reserve_funds_common(
        target: &mut WalletCmdTx<'_>,
        input: &CmdReserveFunds,
    ) -> Result<(), OmonoErr> {
        if input.amount_cents <= 0 {
            return Err(OmonoErr::InvalidAmount);
        }
        if target.wallet_balance.balance_cents < input.amount_cents {
            return Err(OmonoErr::InsufficientFunds);
        }
        let Some(new_balance) = target
            .wallet_balance
            .balance_cents
            .checked_sub(input.amount_cents)
        else {
            return Err(OmonoErr::InsufficientFunds);
        };
        let Some(new_reserved) = target
            .wallet_balance
            .reserved_cents
            .checked_add(input.amount_cents)
        else {
            return Err(OmonoErr::InvalidAmount);
        };
        target.wallet_balance.balance_cents = new_balance;
        target.wallet_balance.reserved_cents = new_reserved;
        Ok(())
    }
}

impl Handlers for AppHandlers {
    fn on_account_verification_unverified_request_otp(
        &self,
        target: AccountCmdTx<'_>,
        _input: &CmdRequestOtp,
        _actor: &Actor,
        fx: &mut Fx_AccountVerification_Unverified_RequestOtp<'_>,
    ) -> AccountVerification_Unverified_RequestOtp_Next {
        if target.account_auth.failed_attempts >= 5 {
            return AccountVerification_Unverified_RequestOtp_Next::Reject(
                OmonoErr::AccountLocked,
            );
        }
        target.account_auth.challenge_seq = target.account_auth.challenge_seq.saturating_add(1);
        fx.send_twilio_otp(target.id, target.account_auth.challenge_seq);
        AccountVerification_Unverified_RequestOtp_Next::ChallengeSent
    }

    fn on_account_verification_challenge_sent_otp_sent(
        &self,
        _target: AccountEvTx<'_>,
        _input: &EvOtpSent,
        _fx: &mut Fx_AccountVerification_ChallengeSent_OtpSent<'_>,
    ) -> AccountVerification_ChallengeSent_OtpSent_Next {
        AccountVerification_ChallengeSent_OtpSent_Next::Stay
    }

    fn on_account_verification_challenge_sent_otp_send_err(
        &self,
        target: AccountEvTx<'_>,
        input: &EvOtpSendErr,
        _fx: &mut Fx_AccountVerification_ChallengeSent_OtpSendErr<'_>,
    ) -> AccountVerification_ChallengeSent_OtpSendErr_Next {
        if input.seq != target.account_auth.challenge_seq {
            return AccountVerification_ChallengeSent_OtpSendErr_Next::Reject(
                "stale otp send error".to_string(),
            );
        }
        AccountVerification_ChallengeSent_OtpSendErr_Next::Unverified
    }

    fn on_account_verification_challenge_sent_verify_otp(
        &self,
        target: AccountCmdTx<'_>,
        input: &CmdVerifyOtp,
        _actor: &Actor,
        _fx: &mut Fx_AccountVerification_ChallengeSent_VerifyOtp<'_>,
    ) -> AccountVerification_ChallengeSent_VerifyOtp_Next {
        if input.code == *target.account_auth.otp_hash.expose_for_auth() {
            return AccountVerification_ChallengeSent_VerifyOtp_Next::Verified;
        }
        target.account_auth.failed_attempts = target
            .account_auth
            .failed_attempts
            .saturating_add(1)
            .min(5);
        if target.account_auth.failed_attempts >= 5 {
            AccountVerification_ChallengeSent_VerifyOtp_Next::Locked
        } else {
            AccountVerification_ChallengeSent_VerifyOtp_Next::Stay
        }
    }

    fn on_wallet_ledger_idle_reserve_funds(
        &self,
        mut target: WalletCmdTx<'_>,
        input: &CmdReserveFunds,
        _actor: &Actor,
        _fx: &mut Fx_WalletLedger_Idle_ReserveFunds<'_>,
    ) -> WalletLedger_Idle_ReserveFunds_Next {
        match Self::reserve_funds_common(&mut target, input) {
            Ok(()) => WalletLedger_Idle_ReserveFunds_Next::HasReservations,
            Err(e) => WalletLedger_Idle_ReserveFunds_Next::Reject(e),
        }
    }

    fn on_wallet_ledger_has_reservations_reserve_funds(
        &self,
        mut target: WalletCmdTx<'_>,
        input: &CmdReserveFunds,
        _actor: &Actor,
        _fx: &mut Fx_WalletLedger_HasReservations_ReserveFunds<'_>,
    ) -> WalletLedger_HasReservations_ReserveFunds_Next {
        match Self::reserve_funds_common(&mut target, input) {
            Ok(()) => WalletLedger_HasReservations_ReserveFunds_Next::Stay,
            Err(e) => WalletLedger_HasReservations_ReserveFunds_Next::Reject(e),
        }
    }

    fn on_wallet_ledger_has_reservations_capture_funds(
        &self,
        target: WalletCmdTx<'_>,
        input: &CmdCaptureFunds,
        _actor: &Actor,
        _fx: &mut Fx_WalletLedger_HasReservations_CaptureFunds<'_>,
    ) -> WalletLedger_HasReservations_CaptureFunds_Next {
        if input.amount_cents <= 0 {
            return WalletLedger_HasReservations_CaptureFunds_Next::Reject(
                OmonoErr::InvalidAmount,
            );
        }
        if target.wallet_balance.reserved_cents < input.amount_cents {
            return WalletLedger_HasReservations_CaptureFunds_Next::Reject(
                OmonoErr::InsufficientReserved,
            );
        }
        target.wallet_balance.reserved_cents -= input.amount_cents;
        if target.wallet_balance.reserved_cents == 0 {
            WalletLedger_HasReservations_CaptureFunds_Next::Idle
        } else {
            WalletLedger_HasReservations_CaptureFunds_Next::Stay
        }
    }

    fn on_wallet_ledger_has_reservations_refund_funds(
        &self,
        target: WalletCmdTx<'_>,
        input: &CmdRefundFunds,
        _actor: &Actor,
        _fx: &mut Fx_WalletLedger_HasReservations_RefundFunds<'_>,
    ) -> WalletLedger_HasReservations_RefundFunds_Next {
        if input.amount_cents <= 0 {
            return WalletLedger_HasReservations_RefundFunds_Next::Reject(OmonoErr::InvalidAmount);
        }
        if target.wallet_balance.reserved_cents < input.amount_cents {
            return WalletLedger_HasReservations_RefundFunds_Next::Reject(
                OmonoErr::InsufficientReserved,
            );
        }
        let Some(new_balance) = target
            .wallet_balance
            .balance_cents
            .checked_add(input.amount_cents)
        else {
            return WalletLedger_HasReservations_RefundFunds_Next::Reject(OmonoErr::InvalidAmount);
        };
        target.wallet_balance.reserved_cents -= input.amount_cents;
        target.wallet_balance.balance_cents = new_balance;
        if target.wallet_balance.reserved_cents == 0 {
            WalletLedger_HasReservations_RefundFunds_Next::Idle
        } else {
            WalletLedger_HasReservations_RefundFunds_Next::Stay
        }
    }

    fn on_wallet_ledger_any_deposit_funds(
        &self,
        target: WalletCmdTx<'_>,
        input: &CmdDepositFunds,
        _actor: &Actor,
        _fx: &mut Fx_WalletLedger_Any_DepositFunds<'_>,
    ) -> WalletLedger_Any_DepositFunds_Next {
        if input.amount_cents <= 0 {
            return WalletLedger_Any_DepositFunds_Next::Reject(OmonoErr::InvalidAmount);
        }
        let Some(new_balance) = target
            .wallet_balance
            .balance_cents
            .checked_add(input.amount_cents)
        else {
            return WalletLedger_Any_DepositFunds_Next::Reject(OmonoErr::InvalidAmount);
        };
        target.wallet_balance.balance_cents = new_balance;
        WalletLedger_Any_DepositFunds_Next::Stay
    }

    fn on_space_sync_active_add_note(
        &self,
        target: SpaceCmdTx<'_>,
        _input: &CmdAddNote,
        _actor: &Actor,
        _fx: &mut Fx_SpaceSync_Active_AddNote<'_>,
    ) -> SpaceSync_Active_AddNote_Next {
        target.space_meta.note_count = target.space_meta.note_count.saturating_add(1);
        SpaceSync_Active_AddNote_Next::Stay
    }

    fn on_space_sync_active_live_view_synced(
        &self,
        target: SpaceEvTx<'_>,
        input: &EvLiveViewSynced,
        fx: &mut Fx_SpaceSync_Active_LiveViewSynced<'_>,
    ) -> SpaceSync_Active_LiveViewSynced_Next {
        if input.rev < target.live_view_cache.synced_rev
            || (target.live_view_cache.synced_rev > 0
                && input.rev == target.live_view_cache.synced_rev)
        {
            return SpaceSync_Active_LiveViewSynced_Next::Stay;
        }
        target.live_view_cache.synced_rev = input.rev;
        target.live_view_cache.headline = input.headline.clone();
        fx.push_live_frame(target.id, input.rev, input.headline.clone());
        SpaceSync_Active_LiveViewSynced_Next::Stay
    }

    fn on_rollup_lifecycle_draft_trigger_rollup(
        &self,
        mut target: RollupCmdTx<'_>,
        input: &CmdTriggerRollup,
        _actor: &Actor,
        fx: &mut Fx_RollupLifecycle_Draft_TriggerRollup<'_>,
    ) -> RollupLifecycle_Draft_TriggerRollup_Next {
        match Self::trigger_rollup_common(&mut target, input) {
            Ok(rev) => {
                fx.fetch_rhizome_rollup(target.id, rev);
                RollupLifecycle_Draft_TriggerRollup_Next::Generating
            }
            Err(e) => RollupLifecycle_Draft_TriggerRollup_Next::Reject(e),
        }
    }

    fn on_rollup_lifecycle_generating_trigger_rollup(
        &self,
        mut target: RollupCmdTx<'_>,
        input: &CmdTriggerRollup,
        _actor: &Actor,
        fx: &mut Fx_RollupLifecycle_Generating_TriggerRollup<'_>,
    ) -> RollupLifecycle_Generating_TriggerRollup_Next {
        match Self::trigger_rollup_common(&mut target, input) {
            Ok(rev) => {
                fx.fetch_rhizome_rollup(target.id, rev);
                RollupLifecycle_Generating_TriggerRollup_Next::Stay
            }
            Err(e) => RollupLifecycle_Generating_TriggerRollup_Next::Reject(e),
        }
    }

    fn on_rollup_lifecycle_generating_rhizome_ok(
        &self,
        target: RollupEvTx<'_>,
        input: &EvRhizomeOk,
        fx: &mut Fx_RollupLifecycle_Generating_RhizomeOk<'_>,
    ) -> RollupLifecycle_Generating_RhizomeOk_Next {
        if input.rev != target.rollup_meta.current_rev {
            return RollupLifecycle_Generating_RhizomeOk_Next::Stay;
        }
        if input.sources == 0 {
            target.rollup_meta.source_count = 0;
            return RollupLifecycle_Generating_RhizomeOk_Next::Failed;
        }
        target.rollup_meta.source_count = input.sources;
        fx.push_live_frame(target.rollup_meta.space_id, input.rev, input.headline.clone());
        RollupLifecycle_Generating_RhizomeOk_Next::Ready
    }

    fn on_rollup_lifecycle_generating_rhizome_err(
        &self,
        target: RollupEvTx<'_>,
        input: &EvRhizomeErr,
        _fx: &mut Fx_RollupLifecycle_Generating_RhizomeErr<'_>,
    ) -> RollupLifecycle_Generating_RhizomeErr_Next {
        if input.rev != target.rollup_meta.current_rev {
            return RollupLifecycle_Generating_RhizomeErr_Next::Stay;
        }
        RollupLifecycle_Generating_RhizomeErr_Next::Failed
    }

    fn on_rollup_lifecycle_ready_mark_stale(
        &self,
        _target: RollupCmdTx<'_>,
        _input: &CmdMarkStale,
        _actor: &Actor,
        _fx: &mut Fx_RollupLifecycle_Ready_MarkStale<'_>,
    ) -> RollupLifecycle_Ready_MarkStale_Next {
        RollupLifecycle_Ready_MarkStale_Next::Stale
    }

    fn on_rollup_lifecycle_ready_trigger_rollup(
        &self,
        mut target: RollupCmdTx<'_>,
        input: &CmdTriggerRollup,
        _actor: &Actor,
        fx: &mut Fx_RollupLifecycle_Ready_TriggerRollup<'_>,
    ) -> RollupLifecycle_Ready_TriggerRollup_Next {
        match Self::trigger_rollup_common(&mut target, input) {
            Ok(rev) => {
                fx.fetch_rhizome_rollup(target.id, rev);
                RollupLifecycle_Ready_TriggerRollup_Next::Generating
            }
            Err(e) => RollupLifecycle_Ready_TriggerRollup_Next::Reject(e),
        }
    }

    fn on_rollup_lifecycle_stale_trigger_rollup(
        &self,
        mut target: RollupCmdTx<'_>,
        input: &CmdTriggerRollup,
        _actor: &Actor,
        fx: &mut Fx_RollupLifecycle_Stale_TriggerRollup<'_>,
    ) -> RollupLifecycle_Stale_TriggerRollup_Next {
        match Self::trigger_rollup_common(&mut target, input) {
            Ok(rev) => {
                fx.fetch_rhizome_rollup(target.id, rev);
                RollupLifecycle_Stale_TriggerRollup_Next::Generating
            }
            Err(e) => RollupLifecycle_Stale_TriggerRollup_Next::Reject(e),
        }
    }

    fn on_rollup_lifecycle_failed_trigger_rollup(
        &self,
        mut target: RollupCmdTx<'_>,
        input: &CmdTriggerRollup,
        _actor: &Actor,
        fx: &mut Fx_RollupLifecycle_Failed_TriggerRollup<'_>,
    ) -> RollupLifecycle_Failed_TriggerRollup_Next {
        match Self::trigger_rollup_common(&mut target, input) {
            Ok(rev) => {
                fx.fetch_rhizome_rollup(target.id, rev);
                RollupLifecycle_Failed_TriggerRollup_Next::Generating
            }
            Err(e) => RollupLifecycle_Failed_TriggerRollup_Next::Reject(e),
        }
    }
}
