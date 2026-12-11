use crate::generated::*;

pub struct RootSignalHandlers;

impl Handlers for RootSignalHandlers {
    fn on_mission_lifecycle_queued_start_mission(
        &self,
        target: MissionCmdTx<'_>,
        input: &CmdStartMission,
        _actor: &Actor,
        fx: &mut Fx_MissionLifecycle_Queued_StartMission<'_>,
    ) -> MissionLifecycle_Queued_StartMission_Next {
        if !input.target_url.starts_with("https://") {
            return MissionLifecycle_Queued_StartMission_Next::Reject(RsErr::InvalidUrl);
        }
        fx.fetch_public_url(target.id, input.target_url.clone());
        MissionLifecycle_Queued_StartMission_Next::Crawling
    }

    fn on_mission_lifecycle_crawling_record_crawl_cost(
        &self,
        target: MissionCmdTx<'_>,
        input: &CmdRecordCrawlCost,
        _actor: &Actor,
        _fx: &mut Fx_MissionLifecycle_Crawling_RecordCrawlCost<'_>,
    ) -> MissionLifecycle_Crawling_RecordCrawlCost_Next {
        if input.cost_cents < 0 {
            return MissionLifecycle_Crawling_RecordCrawlCost_Next::Reject(RsErr::BudgetExceeded);
        }
        let next_spent = target.scout_mission.spent_cents.saturating_add(input.cost_cents);
        let next_pages = target.scout_mission.pages_fetched.saturating_add(input.pages);
        if next_spent > target.scout_mission.max_budget_cents {
            return MissionLifecycle_Crawling_RecordCrawlCost_Next::BudgetHalted;
        }
        if next_pages > target.scout_mission.max_pages {
            return MissionLifecycle_Crawling_RecordCrawlCost_Next::Reject(RsErr::TooManyPages);
        }
        target.scout_mission.spent_cents = next_spent;
        target.scout_mission.pages_fetched = next_pages;
        MissionLifecycle_Crawling_RecordCrawlCost_Next::Stay
    }

    fn on_mission_lifecycle_crawling_crawl_ok(
        &self,
        target: MissionEvTx<'_>,
        input: &EvCrawlOk,
        fx: &mut Fx_MissionLifecycle_Crawling_CrawlOk<'_>,
    ) -> MissionLifecycle_Crawling_CrawlOk_Next {
        let clamped = target.scout_mission.pages_fetched.saturating_add(input.pages)
            .min(target.scout_mission.max_pages);
        target.scout_mission.pages_fetched = clamped;
        fx.extract_claims_llm(target.id, input.pages);
        MissionLifecycle_Crawling_CrawlOk_Next::Extracting
    }

    fn on_mission_lifecycle_crawling_crawl_err(
        &self,
        _target: MissionEvTx<'_>,
        _input: &EvCrawlErr,
        _fx: &mut Fx_MissionLifecycle_Crawling_CrawlErr<'_>,
    ) -> MissionLifecycle_Crawling_CrawlErr_Next {
        MissionLifecycle_Crawling_CrawlErr_Next::Failed
    }

    fn on_mission_lifecycle_extracting_extract_ok(
        &self,
        target: MissionEvTx<'_>,
        input: &EvExtractOk,
        _fx: &mut Fx_MissionLifecycle_Extracting_ExtractOk<'_>,
    ) -> MissionLifecycle_Extracting_ExtractOk_Next {
        if input.cost_cents < 0 {
            return MissionLifecycle_Extracting_ExtractOk_Next::BudgetHalted;
        }
        let next_spent = target.scout_mission.spent_cents.saturating_add(input.cost_cents);
        if next_spent > target.scout_mission.max_budget_cents {
            return MissionLifecycle_Extracting_ExtractOk_Next::BudgetHalted;
        }
        target.scout_mission.spent_cents = next_spent;
        MissionLifecycle_Extracting_ExtractOk_Next::Completed
    }

    fn on_mission_lifecycle_extracting_extract_err(
        &self,
        _target: MissionEvTx<'_>,
        _input: &EvExtractErr,
        _fx: &mut Fx_MissionLifecycle_Extracting_ExtractErr<'_>,
    ) -> MissionLifecycle_Extracting_ExtractErr_Next {
        MissionLifecycle_Extracting_ExtractErr_Next::Failed
    }

    fn on_claim_review_pending_review_verify_claim(
        &self,
        target: ClaimCmdTx<'_>,
        _input: &CmdVerifyClaim,
        _actor: &Actor,
        _fx: &mut Fx_ClaimReview_PendingReview_VerifyClaim<'_>,
    ) -> ClaimReview_PendingReview_VerifyClaim_Next {
        if target.signal_claim.source_count == 0 || target.signal_claim.confidence_bps > 10_000 {
            return ClaimReview_PendingReview_VerifyClaim_Next::Reject(RsErr::AlreadyReviewed);
        }
        ClaimReview_PendingReview_VerifyClaim_Next::Verified
    }

    fn on_claim_review_pending_review_reject_claim(
        &self,
        _target: ClaimCmdTx<'_>,
        _input: &CmdRejectClaim,
        _actor: &Actor,
        _fx: &mut Fx_ClaimReview_PendingReview_RejectClaim<'_>,
    ) -> ClaimReview_PendingReview_RejectClaim_Next {
        ClaimReview_PendingReview_RejectClaim_Next::Rejected
    }

    fn on_claim_review_verified_feed_synced(
        &self,
        target: ClaimEvTx<'_>,
        input: &EvFeedSynced,
        fx: &mut Fx_ClaimReview_Verified_FeedSynced<'_>,
    ) -> ClaimReview_Verified_FeedSynced_Next {
        if input.rev >= target.murmur_feed_view.published_rev {
            target.murmur_feed_view.published_rev = input.rev;
            target.murmur_feed_view.summary_headline = input.headline.clone();
            fx.broadcast_murmur(target.id, input.rev, input.headline.clone());
        }
        ClaimReview_Verified_FeedSynced_Next::Stay
    }
}
