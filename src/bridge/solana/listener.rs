//! Event listener for Solana deposits
//!
//! Periodically polls the Paraloom Solana program for new deposit
//! transactions, decodes them via [`crate::bridge::solana::decoder`],
//! and feeds the resulting events into the local privacy pool.

use crate::bridge::solana::decoder::{extract_deposit_events, LISTENER_TX_ENCODING};
use crate::bridge::solana::rpc::BridgeRpc;
use crate::bridge::{BridgeConfig, BridgeError, BridgeStats, DepositEvent, Result};
use crate::privacy::poseidon_circom::v3_commit;
use crate::privacy::types::{fr_to_bytes_32, Commitment};
use crate::privacy::{DepositTx, ShieldedAddress, ShieldedPool};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use solana_client::rpc_client::GetConfirmedSignaturesForAddress2Config;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signature::Signature;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{interval, Duration};

/// Maximum number of signatures to request per RPC call. Bounded to
/// keep memory and round-trip latency predictable; when the program
/// volume between two polls exceeds one batch, `fetch_events` paginates
/// (walking older pages with `before`) so no deposit in the gap is lost.
const SIGNATURE_BATCH_LIMIT: usize = 1_000;

/// Safety cap on how many `SIGNATURE_BATCH_LIMIT` pages a single poll walks
/// back toward the cursor. At 50 pages that is 50k program transactions in one
/// poll interval — far beyond any real load — so it never fires in practice; it
/// exists only to bound a pathological backlog or a misbehaving RPC. If it ever
/// fires the listener logs it loudly rather than silently dropping the tail.
const MAX_SIGNATURE_PAGES: usize = 50;

/// Cap on the in-memory dedup set so a long-running listener cannot
/// grow it without bound. Once the cap is reached the oldest entries
/// are dropped — the cursor is still the primary defense against
/// reprocessing.
const SEEN_SIGNATURE_CAP: usize = 100_000;

/// Event listener for deposit events
pub struct EventListener {
    /// Bridge configuration
    config: BridgeConfig,

    /// RPC client (behind the trait so tests can substitute a mock).
    rpc: Arc<dyn BridgeRpc>,

    /// Privacy pool to process deposits into
    pool: Arc<ShieldedPool>,

    /// Bridge statistics
    stats: Arc<RwLock<BridgeStats>>,

    /// Running flag
    running: Arc<RwLock<bool>>,

    /// Last successfully processed Solana signature. The next poll uses
    /// this as the `until` boundary on `getSignaturesForAddress`, so we
    /// only ever fetch transactions newer than this point.
    last_signature: Arc<RwLock<Option<Signature>>>,

    /// In-memory set of signatures the listener has already emitted
    /// during this run. The cursor (`last_signature`) covers the
    /// across-restart case for everything strictly older than itself;
    /// this set covers the within-poll case where the same signature
    /// appears in two consecutive batches before the cursor advances.
    seen_signatures: Arc<RwLock<HashSet<Signature>>>,

    /// Cap-truncated signature-scan resume point (#1678), shared with the
    /// poller. See [`PollerState::scan_resume`].
    scan_resume: Arc<RwLock<Option<ScanResume>>>,

    /// Last slot number observed on a processed deposit. Reported via
    /// [`BridgeStats::last_block`] for operator visibility.
    last_processed_slot: Arc<RwLock<u64>>,
}

/// Resume point for a signature scan that hit [`MAX_SIGNATURE_PAGES`] (or
/// could not paginate further) before reaching the bottom of the backlog
/// (#1678). Persisted next to the cursor so a restart mid-catch-up resumes
/// the tail scan instead of restarting from the chain tip.
#[derive(Clone, Copy)]
struct ScanResume {
    /// `before` boundary: the next poll pages signatures *older* than this —
    /// everything newer was already fetched (and marked seen) by the poll
    /// that truncated.
    before: Signature,
    /// `until` boundary captured when the scan truncated, so the catch-up
    /// walk stays bounded by the same cursor instead of drifting to the
    /// chain tip. `None` only when the truncated walk itself was an
    /// unbounded stale-cursor rescan.
    until: Option<Signature>,
}

/// Result of [`EventListener::fetch_events`]: the decoded deposit events
/// plus, when the page cap truncated the signature walk, the resume point
/// the next poll must continue from. `None` means the walk reached the
/// bottom (cursor, short page, or end of history) and the scan is complete.
struct FetchOutcome {
    events: Vec<DepositEvent>,
    resume: Option<ScanResume>,
}

/// State shared with the spawned poller task. Grouping it keeps the
/// `tokio::spawn` body from accumulating clones of every field.
struct PollerState {
    rpc: Arc<dyn BridgeRpc>,
    program_id: Pubkey,
    pool: Arc<ShieldedPool>,
    stats: Arc<RwLock<BridgeStats>>,
    last_signature: Arc<RwLock<Option<Signature>>>,
    seen_signatures: Arc<RwLock<HashSet<Signature>>>,
    last_processed_slot: Arc<RwLock<u64>>,
    /// Slot count above which the listener emits a warning each poll —
    /// pulled from [`BridgeConfig::event_lag_warn_threshold_slots`].
    lag_warn_threshold_slots: u64,
    /// Signatures requested per `getSignaturesForAddress` page. Production uses
    /// [`SIGNATURE_BATCH_LIMIT`]; tests set it small to exercise pagination
    /// without synthesising a thousand transactions.
    batch_limit: usize,
    /// Where to persist the scan cursor after each advance. `None` keeps the
    /// cursor in memory only (the default and what tests use).
    cursor_path: Option<PathBuf>,
    /// Set while a cap-truncated signature scan is still catching up on the
    /// pages it skipped (#1678). `Some` means the next `fetch_events` must
    /// page older than `before`, bounded by `until`, before the cursor can
    /// be considered fully caught up.
    scan_resume: Arc<RwLock<Option<ScanResume>>>,
}

impl EventListener {
    /// Create a new event listener with the supplied RPC implementation.
    /// `SolanaBridge::new` wires the production `RealBridgeRpc`; tests
    /// substitute a `MockBridgeRpc`.
    pub fn new(
        config: BridgeConfig,
        rpc: Arc<dyn BridgeRpc>,
        pool: Arc<ShieldedPool>,
        stats: Arc<RwLock<BridgeStats>>,
    ) -> Self {
        Self {
            config,
            rpc,
            pool,
            stats,
            running: Arc::new(RwLock::new(false)),
            last_signature: Arc::new(RwLock::new(None)),
            seen_signatures: Arc::new(RwLock::new(HashSet::new())),
            scan_resume: Arc::new(RwLock::new(None)),
            last_processed_slot: Arc::new(RwLock::new(0)),
        }
    }

    /// Start listening for events
    pub async fn start(&mut self) -> Result<()> {
        // Defer program-ID resolution to start time so that
        // construction of the listener cannot fail just because the
        // bridge hasn't been configured yet.
        let program_id = Pubkey::from_str(&self.config.program_id).map_err(|e| {
            BridgeError::ConfigError(format!(
                "invalid bridge program_id '{}': {}",
                self.config.program_id, e
            ))
        })?;

        *self.running.write().await = true;

        // Resume from the persisted cursor if one exists, so a restart does not
        // re-scan from the chain tip and lose deposits that landed while the node
        // was down. A missing or unparsable cursor falls back to an in-memory
        // cold start.
        if let Some(path) = &self.config.cursor_path {
            if let Some(sig) = Self::load_cursor(path).await {
                *self.last_signature.write().await = Some(sig);
                log::info!(
                    target: "paraloom::bridge::solana",
                    "resumed deposit listener cursor {} from {}",
                    sig,
                    path.display()
                );
            }
            // A cap-truncated scan persists its resume point next to the
            // cursor; pick it up so the tail is still scanned after restart.
            if let Some(resume) = Self::load_resume(&Self::resume_path(path)).await {
                *self.scan_resume.write().await = Some(resume);
                log::info!(
                    target: "paraloom::bridge::solana",
                    "resumed cap-truncated deposit scan from {}",
                    Self::resume_path(path).display()
                );
            }
        }

        let state = PollerState {
            rpc: Arc::clone(&self.rpc),
            program_id,
            pool: Arc::clone(&self.pool),
            stats: Arc::clone(&self.stats),
            last_signature: Arc::clone(&self.last_signature),
            seen_signatures: Arc::clone(&self.seen_signatures),
            scan_resume: Arc::clone(&self.scan_resume),
            last_processed_slot: Arc::clone(&self.last_processed_slot),
            lag_warn_threshold_slots: self.config.event_lag_warn_threshold_slots,
            batch_limit: SIGNATURE_BATCH_LIMIT,
            cursor_path: self.config.cursor_path.clone(),
        };
        let running = Arc::clone(&self.running);
        let poll_interval = self.config.poll_interval_secs;

        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(poll_interval));

            while *running.read().await {
                ticker.tick().await;

                match Self::poll_events(&state).await {
                    Ok(count) => {
                        if count > 0 {
                            log::info!(
                                target: "paraloom::bridge::solana",
                                "processed {} deposit event(s)",
                                count
                            );
                        }
                    }
                    Err(e) => {
                        log::error!(
                            target: "paraloom::bridge::solana",
                            "error polling events: {}",
                            e
                        );
                    }
                }
            }
        });

        Ok(())
    }

    /// Stop listening
    pub async fn stop(&mut self) -> Result<()> {
        *self.running.write().await = false;
        Ok(())
    }

    /// True when an RPC error reports the `until`/`before` boundary signature as
    /// unknown (JSON-RPC error -32020). This happens when the persisted cursor
    /// ages out of a provider's signature history: the boundary can never be
    /// satisfied again, so retrying it forever would stall the listener. The
    /// caller drops the cursor and cold-starts instead.
    fn is_stale_until_cursor(e: &BridgeError) -> bool {
        matches!(e, BridgeError::SolanaRpc(msg) if msg.contains("-32020"))
    }

    /// Drop the scan cursor — in memory and on disk — so the next fetch resumes
    /// from the latest signatures (a cold start). Used when the cursor ages out
    /// of the RPC's history and can no longer serve as an `until` boundary.
    async fn clear_cursor(state: &PollerState) {
        *state.last_signature.write().await = None;
        *state.scan_resume.write().await = None;
        if let Some(path) = &state.cursor_path {
            let resume_path = Self::resume_path(path);
            match tokio::fs::remove_file(&resume_path).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => log::warn!(
                    target: "paraloom::bridge::solana",
                    "failed to remove stale scan-resume file at {}: {}",
                    resume_path.display(),
                    e
                ),
            }
            match tokio::fs::remove_file(path).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => log::warn!(
                    target: "paraloom::bridge::solana",
                    "failed to remove stale deposit cursor at {}: {}",
                    path.display(),
                    e
                ),
            }
        }
    }

    /// Read the persisted scan cursor. A missing file (first run) or an
    /// unparsable one yields `None` so the listener cold-starts rather than
    /// failing — a corrupt cursor is recoverable, a refusal to start is not.
    async fn load_cursor(path: &Path) -> Option<Signature> {
        let raw = tokio::fs::read_to_string(path).await.ok()?;
        match raw.trim().parse::<Signature>() {
            Ok(sig) => Some(sig),
            Err(e) => {
                log::warn!(
                    target: "paraloom::bridge::solana",
                    "ignoring unparsable persisted cursor at {}: {}",
                    path.display(),
                    e
                );
                None
            }
        }
    }

    /// Persist the scan cursor durably. Writes to a sibling temp file and
    /// renames it over the target so a crash mid-write cannot leave a truncated
    /// cursor (the rename is atomic on a single filesystem).
    async fn persist_cursor(path: &Path, sig: &Signature) {
        let tmp = path.with_extension("tmp");
        if let Err(e) = tokio::fs::write(&tmp, sig.to_string()).await {
            log::warn!(
                target: "paraloom::bridge::solana",
                "failed to write deposit cursor to {}: {}",
                tmp.display(),
                e
            );
            return;
        }
        if let Err(e) = tokio::fs::rename(&tmp, path).await {
            log::warn!(
                target: "paraloom::bridge::solana",
                "failed to commit deposit cursor to {}: {}",
                path.display(),
                e
            );
        }
    }

    /// Sibling file holding the cap-truncated scan resume point (#1678),
    /// derived from the cursor path so the two always live together.
    fn resume_path(cursor_path: &Path) -> PathBuf {
        cursor_path.with_extension("resume")
    }

    /// Read the persisted scan-resume point. A missing or unparsable file
    /// yields `None`: the scan then restarts from the newest page, which is
    /// the same recovery a missing cursor already performs.
    async fn load_resume(path: &Path) -> Option<ScanResume> {
        let raw = tokio::fs::read_to_string(path).await.ok()?;
        let mut lines = raw.lines();
        let before = lines.next()?.trim().parse::<Signature>().ok()?;
        let until = match lines.next().map(str::trim) {
            None | Some("") | Some("-") => None,
            Some(s) => match s.parse::<Signature>() {
                Ok(sig) => Some(sig),
                Err(e) => {
                    log::warn!(
                        target: "paraloom::bridge::solana",
                        "ignoring unparsable scan-resume boundary at {}: {}",
                        path.display(),
                        e
                    );
                    return None;
                }
            },
        };
        Some(ScanResume { before, until })
    }

    /// Record the scan-resume point in memory and, when a cursor path is
    /// configured, mirror it to disk next to the cursor. `None` clears both
    /// so a completed scan leaves nothing behind. Best-effort like
    /// [`Self::persist_cursor`]: a write failure is logged, not fatal.
    async fn store_scan_resume(state: &PollerState, resume: Option<ScanResume>) {
        *state.scan_resume.write().await = resume;
        let Some(cursor_path) = &state.cursor_path else {
            return;
        };
        let path = Self::resume_path(cursor_path);
        match resume {
            Some(r) => {
                let until = r
                    .until
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string());
                // `path` already ends in `.resume`; appending `.tmp` keeps the
                // temp name distinct from the cursor's own `.tmp` sibling.
                let tmp = PathBuf::from(format!("{}.tmp", path.display()));
                if let Err(e) =
                    tokio::fs::write(&tmp, format!("{}\n{}", r.before, until)).await
                {
                    log::warn!(
                        target: "paraloom::bridge::solana",
                        "failed to write scan-resume file to {}: {}",
                        tmp.display(),
                        e
                    );
                    return;
                }
                if let Err(e) = tokio::fs::rename(&tmp, &path).await {
                    log::warn!(
                        target: "paraloom::bridge::solana",
                        "failed to commit scan-resume file to {}: {}",
                        path.display(),
                        e
                    );
                }
            }
            None => match tokio::fs::remove_file(&path).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => log::warn!(
                    target: "paraloom::bridge::solana",
                    "failed to remove scan-resume file at {}: {}",
                    path.display(),
                    e
                ),
            },
        }
    }

    /// Decide how far the scan cursor may advance, given each processed
    /// deposit's `(signature, succeeded)` in the ascending order they were
    /// handled. The cursor may move up only through the unbroken run of
    /// successes from the old cursor: the moment one fails it must stop before
    /// that signature, or the next poll's `until` boundary would skip the failed
    /// deposit forever (a later success would otherwise carry the cursor past an
    /// earlier failure). Returns the new cursor (the last contiguous success, if
    /// any) and every failed signature, which the caller un-sees so the next
    /// poll re-fetches and retries them.
    ///
    /// A single transaction can emit several deposit events (a batched
    /// `deposit_note`), all sharing one signature. The `until` boundary is
    /// per-signature, so the cursor may advance onto a signature only if EVERY
    /// event under it succeeded: one failed sibling event must freeze the cursor
    /// *before* that signature even when an earlier event under the same
    /// signature succeeded, otherwise the boundary would skip the failed
    /// sibling forever (#604).
    fn contiguous_cursor(outcomes: &[(Signature, bool)]) -> (Option<Signature>, Vec<Signature>) {
        let failed_sigs: HashSet<Signature> = outcomes
            .iter()
            .filter(|(_, ok)| !ok)
            .map(|(sig, _)| *sig)
            .collect();
        let mut cursor = None;
        let mut frozen = false;
        let mut failed = Vec::new();
        for (sig, ok) in outcomes {
            // Freeze at the first signature carrying any failure — including one
            // whose current event succeeded but has a failed sibling (#604).
            if failed_sigs.contains(sig) {
                frozen = true;
            }
            if frozen {
                if !*ok {
                    failed.push(*sig);
                }
            } else if *ok {
                cursor = Some(*sig);
            }
        }
        (cursor, failed)
    }

    /// Run a single poll cycle: fetch new signatures, decode any deposits,
    /// process them into the pool. Returns the number of events processed.
    async fn poll_events(state: &PollerState) -> Result<usize> {
        let cursor = *state.last_signature.read().await;
        // While a cap-truncated scan is catching up, every signature it can
        // fetch is older than `last_signature`; the cursor must not move.
        let resuming = state.scan_resume.read().await.is_some();
        let fetch = Self::fetch_events(state, cursor).await?;
        Self::store_scan_resume(state, fetch.resume).await;
        let events = fetch.events;

        let mut processed = 0;
        let mut latest_slot: u64 = 0;
        // Per-signature outcome, in the ascending order deposits are processed,
        // so the cursor can advance only through the unbroken run of successes.
        let mut outcomes: Vec<(Signature, bool)> = Vec::new();

        for event in events {
            let amount = event.amount;
            let slot = event.block;
            let sig_str = event.signature.clone();
            let parsed = sig_str.parse::<Signature>().ok();

            match Self::process_deposit(&state.pool, event).await {
                Ok(_) => {
                    processed += 1;
                    let mut stats_guard = state.stats.write().await;
                    stats_guard.total_deposits += 1;
                    stats_guard.volume_deposited += amount;
                    drop(stats_guard);

                    if slot > latest_slot {
                        latest_slot = slot;
                    }
                    if let Some(sig) = parsed {
                        outcomes.push((sig, true));
                    }
                }
                Err(e) => {
                    log::error!(
                        target: "paraloom::bridge::solana",
                        "failed to process deposit {}: {}",
                        sig_str,
                        e
                    );
                    if let Some(sig) = parsed {
                        outcomes.push((sig, false));
                    }
                }
            }
        }

        let (cursor_advance, failed) = Self::contiguous_cursor(&outcomes);

        // Un-see the failed signatures so the next poll re-fetches and retries
        // them. The cursor stays below the first failure, so the re-fetch's
        // `until` boundary actually returns them; re-processing is idempotent at
        // the pool, so the successes after a failure are no-ops on retry.
        if !failed.is_empty() {
            let mut seen = state.seen_signatures.write().await;
            for sig in &failed {
                seen.remove(sig);
            }
        }

        if let Some(sig) = cursor_advance {
            // A resume poll fetches only the skipped tail — all older than
            // `last_signature` — so its newest success would regress the
            // cursor and make the next poll re-walk already-seen signatures.
            // The cursor already sits ahead of the whole catch-up window.
            if !resuming {
                *state.last_signature.write().await = Some(sig);
                // Persist the advanced cursor so a restart resumes here.
                // Best-effort: a write failure is logged but does not fail
                // the poll — the in-memory cursor still drives this run.
                if let Some(path) = &state.cursor_path {
                    Self::persist_cursor(path, &sig).await;
                }
            }
        }
        if latest_slot > 0 {
            // `last_block` tracks the most recent DEPOSIT slot for stats; the
            // scan frontier (`last_processed_slot`) is advanced by
            // `update_lag_metric` to the chain tip, not to the deposit slot.
            state.stats.write().await.last_block = latest_slot;
        }

        Self::update_lag_metric(state).await;

        Ok(processed)
    }

    /// Record the listener's lag and advance the scan frontier.
    ///
    /// `last_processed_slot` is the chain tip as of the last SUCCESSFUL poll —
    /// the frontier the listener has scanned through. This runs only after a
    /// successful fetch (a failed fetch returns early from `poll_events` and the
    /// caller logs it), so the reported lag is the slots elapsed since the
    /// previous successful poll (≈ the poll interval, normally tiny), NOT the
    /// time since the last deposit. We then advance the frontier to the tip.
    ///
    /// This is what keeps a merely quiet chain (no deposits for hours) from
    /// tripping the warning, while a genuine fetch outage — which freezes the
    /// frontier because this is not called — surfaces as a large lag (and a
    /// warning) on the first poll after recovery, plus the caller's per-tick
    /// "error polling events" logs during the outage.
    ///
    /// During cold start (`last_processed_slot == 0`) the warning is
    /// suppressed but the metric is still written.
    async fn update_lag_metric(state: &PollerState) {
        let current_slot = match state.rpc.get_slot().await {
            Ok(slot) => slot,
            Err(e) => {
                log::warn!(
                    target: "paraloom::bridge::solana",
                    "skipping lag metric — {}",
                    e
                );
                return;
            }
        };

        let last_processed = *state.last_processed_slot.read().await;
        let lag = current_slot.saturating_sub(last_processed);

        state.stats.write().await.event_lag_slots = lag;

        if last_processed > 0 && lag > state.lag_warn_threshold_slots {
            log::warn!(
                target: "paraloom::bridge::solana",
                "deposit listener is {} slots behind chain tip (current={}, last_processed={}, threshold={})",
                lag,
                current_slot,
                last_processed,
                state.lag_warn_threshold_slots
            );
        }

        // Advance the frontier to the tip: this poll confirmed the chain is
        // scanned through `current_slot`, so the next poll measures lag from
        // here, not from the last deposit.
        *state.last_processed_slot.write().await = current_slot;
    }

    /// Fetch deposit events newer than `cursor` from the Solana RPC.
    ///
    /// Uses `getSignaturesForAddress` to walk the recent transaction
    /// history of the bridge program, pulls each transaction in full,
    /// and lets [`extract_deposit_events`] turn them into typed events.
    /// Signatures already seen during this listener's lifetime are
    /// filtered out before the RPC fetch to avoid redundant
    /// `getTransaction` calls.
    ///
    /// When a previous poll truncated at [`MAX_SIGNATURE_PAGES`], the walk
    /// resumes at the persisted [`ScanResume`] point — paging older than
    /// `before`, bounded by the `until` captured at truncation — so the
    /// skipped tail is scanned instead of lost when the cursor advances
    /// past it (#1678).
    async fn fetch_events(state: &PollerState, cursor: Option<Signature>) -> Result<FetchOutcome> {
        // RPC calls go through the BridgeRpc trait — RealBridgeRpc
        // handles the spawn_blocking + ClientError mapping, mocks
        // return canned data directly.
        //
        // `getSignaturesForAddress` returns newest-first, capped at
        // `SIGNATURE_BATCH_LIMIT`. When more than one batch of program
        // transactions accumulated since `cursor` (a burst, or a resume after
        // downtime), a single call would return only the newest batch and drop
        // every deposit older than it. Walk older pages with `before` until a
        // short page reaches `cursor` (or history runs out), so the gap is never
        // dropped. On a cold start (`cursor == None`) there is no resume point,
        // so take only the newest page and begin scanning from now rather than
        // replaying the program's entire history.
        // A pending resume point means this poll continues a scan that a
        // previous poll truncated at the page cap: start paging just older
        // than `before`, still bounded by the `until` captured then.
        let resume = *state.scan_resume.read().await;
        let mut signatures = Vec::new();
        let mut before: Option<Signature> = resume.map(|r| r.before);
        let mut pages = 0usize;
        // The cursor is the `until` boundary. If it ages out of the RPC's
        // queryable history (some providers retain devnet signatures only
        // briefly), the RPC rejects it as a boundary with a "Transaction not
        // found" (-32020) error, and every poll fails forever — the listener
        // stalls and stops indexing deposits. Detect that, drop the stale
        // cursor, and resume from the latest page (a cold start) so the listener
        // self-heals. `effective_cursor` may be reset to `None` mid-loop.
        // `resume.until` is authoritative — including `None`, which marks an
        // unbounded stale-cursor rescan that must keep paging to the end of
        // retained history rather than re-bounding at the advanced cursor.
        let mut effective_cursor = resume.map(|r| r.until).unwrap_or(cursor);
        // Set when the persisted cursor ages out mid-walk: the rescan then
        // pages through ALL retained history rather than only the newest
        // page, so deposits between the stale cursor and that page are not
        // dropped (#1678).
        let mut scan_to_end = false;
        // Set when the walk stops before reaching the bottom — the page cap
        // or an unpaginated oldest signature — leaving older signatures
        // unscanned. The oldest fetched signature becomes the resume point.
        let mut truncated = false;
        loop {
            let batch = match state
                .rpc
                .get_signatures_for_address_with_config(
                    &state.program_id,
                    GetConfirmedSignaturesForAddress2Config {
                        before,
                        until: effective_cursor,
                        limit: Some(state.batch_limit),
                        // Enumerate (and therefore credit) deposits only once
                        // finalized. A `confirmed` slot is not rooted: a deposit
                        // credited at confirmed, then orphaned by a fork-choice
                        // switch, would leave the shielded pool believing more
                        // value exists than the vault custodies. Finality costs a
                        // few seconds of deposit latency for reorg safety.
                        commitment: Some(
                            solana_sdk::commitment_config::CommitmentConfig::finalized(),
                        ),
                    },
                )
                .await
            {
                Ok(batch) => batch,
                Err(e) if effective_cursor.is_some() && Self::is_stale_until_cursor(&e) => {
                    log::warn!(
                        target: "paraloom::bridge::solana",
                        "deposit listener cursor {} is no longer resolvable by the RPC ({}); resetting it and resuming from the latest signatures",
                        effective_cursor.expect("guarded by effective_cursor.is_some()"),
                        e
                    );
                    Self::clear_cursor(state).await;
                    effective_cursor = None;
                    before = None;
                    pages = 0;
                    signatures.clear();
                    scan_to_end = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let batch_len = batch.len();
            if batch_len == 0 {
                break;
            }
            // The batch is newest-first, so its last entry is the oldest — the
            // boundary for the next, older page.
            let oldest = batch
                .last()
                .and_then(|s| s.signature.parse::<Signature>().ok());
            signatures.extend(batch);
            pages += 1;

            // A short page means this batch reached `cursor` (or the end of
            // history): there is nothing older left to walk.
            if batch_len < state.batch_limit {
                break;
            }
            // Cold start: take only the newest page, do not walk all history.
            // A stale-cursor rescan (`scan_to_end`) and an in-progress resume
            // are the exceptions — both must page to the bottom or they drop
            // deposits sitting between the cursor and the newest page.
            if effective_cursor.is_none() && !scan_to_end && resume.is_none() {
                break;
            }
            if pages >= MAX_SIGNATURE_PAGES {
                log::warn!(
                    target: "paraloom::bridge::solana",
                    "deposit listener hit the {}-page scan cap (~{} transactions) before reaching the cursor; the tail is deferred to the next poll via the scan-resume point",
                    MAX_SIGNATURE_PAGES,
                    MAX_SIGNATURE_PAGES * state.batch_limit
                );
                truncated = true;
                break;
            }
            match oldest {
                Some(sig) => before = Some(sig),
                // The oldest signature cannot be parsed into a `before`
                // boundary, so older pages are unreachable this poll —
                // treat it like the cap and resume from the oldest
                // parseable signature next poll.
                None => {
                    truncated = true;
                    break;
                }
            }
        }

        // When the walk truncated before reaching the bottom, the signatures
        // older than the fetched window are still unscanned. Record the
        // oldest fetched signature as the resume point so the next poll
        // continues there — bounded by the same `until` — instead of
        // re-walking the same newest pages and truncating at the same place,
        // which would let the cursor advance past deposits that were never
        // fetched (#1678).
        let resume_out = if truncated {
            signatures
                .iter()
                .rev()
                .find_map(|s| s.signature.parse::<Signature>().ok())
                .map(|oldest| ScanResume {
                    before: oldest,
                    until: effective_cursor,
                })
        } else {
            None
        };

        if signatures.is_empty() {
            return Ok(FetchOutcome {
                events: Vec::new(),
                resume: resume_out,
            });
        }

        // The RPC returns newest-first; we want to process in the order
        // the chain produced them so the cursor advances monotonically.
        let mut to_fetch = Vec::with_capacity(signatures.len());
        {
            let seen = state.seen_signatures.read().await;
            for s in signatures.into_iter().rev() {
                let sig = match s.signature.parse::<Signature>() {
                    Ok(sig) => sig,
                    Err(e) => {
                        log::warn!(
                            target: "paraloom::bridge::solana",
                            "skipping unparsable signature '{}': {}",
                            s.signature,
                            e
                        );
                        continue;
                    }
                };
                if s.err.is_some() {
                    continue;
                }
                if seen.contains(&sig) {
                    continue;
                }
                to_fetch.push(sig);
            }
        }

        let mut events = Vec::new();
        let mut newly_seen = Vec::with_capacity(to_fetch.len());
        for sig in to_fetch {
            let confirmed = match state.rpc.get_transaction(&sig, LISTENER_TX_ENCODING).await {
                Ok(tx) => tx,
                Err(e) => {
                    // Do NOT skip. A `getTransaction` failure happens before we
                    // can decode whether this finalized program signature was a
                    // deposit, so it produces no outcome — and the
                    // contiguous-cursor barrier only freezes on decoded
                    // outcomes. If we skipped it and a newer deposit in the same
                    // batch succeeded, the cursor would advance past this
                    // un-fetched signature: the next poll's `until` boundary
                    // would exclude it and a restart would resume past it,
                    // durably losing a real deposit (#429). Propagate the error
                    // so the cursor stays put; the next poll re-fetches this
                    // signature (it was never marked seen), and re-processing is
                    // idempotent at the pool.
                    log::warn!(
                        target: "paraloom::bridge::solana",
                        "failed to fetch tx {}: {} — aborting this poll so the cursor cannot advance past it",
                        sig,
                        e
                    );
                    return Err(e);
                }
            };

            let sig_str = sig.to_string();
            let mut decoded = extract_deposit_events(&sig_str, &confirmed, &state.program_id);
            events.append(&mut decoded);
            newly_seen.push(sig);
        }

        // Mark signatures seen only after the WHOLE batch was fetched
        // successfully. Inserting per-signature inside the loop would let a
        // later `getTransaction` failure — which aborts the poll with `Err` and
        // discards `events` — leave an already-fetched-but-discarded signature
        // marked seen; the next poll would then filter it out and advance the
        // cursor past it, durably losing that deposit (#515).
        {
            let mut seen = state.seen_signatures.write().await;
            for sig in newly_seen {
                if seen.len() >= SEEN_SIGNATURE_CAP {
                    seen.clear();
                }
                seen.insert(sig);
            }
        }

        Ok(FetchOutcome {
            events,
            resume: resume_out,
        })
    }

    /// Process a single deposit event
    async fn process_deposit(pool: &Arc<ShieldedPool>, event: DepositEvent) -> Result<()> {
        log::info!(
            target: "paraloom::bridge::solana",
            "processing deposit: {} lamports from {:?}",
            event.amount,
            &event.from[..8]
        );

        // Create shielded address from recipient
        let recipient = ShieldedAddress(event.recipient);

        // Create deposit transaction, indexed under the deposit's asset (#237):
        // an SPL deposit carries its mint, a native deposit NATIVE_SOL.
        let deposit_tx = DepositTx::new_asset(
            event.from.to_vec(),
            event.amount,
            recipient,
            event.randomness,
            event.fee,
            event.asset_id,
        );

        // Verify deposit transaction
        if !deposit_tx.verify() {
            return Err(BridgeError::InvalidTransaction(
                "Deposit verification failed".to_string(),
            ));
        }

        // Mirror the leaf the program appended, rather than deriving one.
        // `deposit_note` computes `Poseidon(amount, pubkey, blinding, asset)`
        // on chain over the lamports it actually received, so recomputing it
        // the same way is what keeps the two trees the same tree. The `Note`'s
        // own `commitment()` is the v2 hash — a different function — and using
        // it here would put a leaf in the pool that the chain never appended.
        let commitment = Commitment(fr_to_bytes_32(v3_commit(
            Fr::from(event.amount),
            Fr::from_le_bytes_mod_order(&event.recipient),
            Fr::from_le_bytes_mod_order(&event.randomness),
            Fr::from_le_bytes_mod_order(&event.asset_id),
        )));

        // Credit the deposited amount, not a net of it: the on-chain leaf
        // commits to the full amount, so a fee netted here would credit a
        // supply that does not match the tree.
        pool.credit_commitment(
            commitment,
            deposit_tx.output_note,
            event.amount,
            event.asset_id,
        )
        .await
        .map_err(|e| BridgeError::DepositFailed(e.to_string()))?;

        log::info!(target: "paraloom::bridge::solana", "deposit processed successfully");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::pedersen;

    /// The pool's leaf has to be the leaf the program appended, or the two
    /// trees drift apart and the first anyone hears of it is a settlement
    /// rejecting a root nobody recognises.
    ///
    /// The program computes it as `hashv(Bn254X5, LittleEndian, [amount_le,
    /// pubkey, blinding, asset])` (`merkle_tree::commitment`). This recomputes
    /// that byte-for-byte with the same primitive the syscall wraps, and
    /// checks the listener's path lands on the same 32 bytes. It fails if
    /// either side moves — including if anyone routes the deposit back through
    /// `Note::commitment()`, which is the v2 hash and a different function.
    #[test]
    fn deposit_commitment_matches_the_on_chain_leaf() {
        use ark_bn254::Fr;
        use ark_ff::PrimeField;
        use light_poseidon::{Poseidon, PoseidonBytesHasher};

        let amount: u64 = 2_500_000;
        let pubkey = [11u8; 32];
        let blinding = [13u8; 32];
        let asset = crate::privacy::types::NATIVE_SOL_ASSET;

        // What the listener credits.
        let ours =
            crate::privacy::types::fr_to_bytes_32(crate::privacy::poseidon_circom::v3_commit(
                Fr::from(amount),
                Fr::from_le_bytes_mod_order(&pubkey),
                Fr::from_le_bytes_mod_order(&blinding),
                Fr::from_le_bytes_mod_order(&asset),
            ));

        // What the program appends, spelled out rather than imported: the
        // program is a separate crate, so copying the formula is the only way
        // to notice if it changes.
        let mut amount_le = [0u8; 32];
        amount_le[..8].copy_from_slice(&amount.to_le_bytes());
        let theirs = Poseidon::<Fr>::new_circom(4)
            .unwrap()
            .hash_bytes_le(&[&amount_le, &pubkey, &blinding, &asset])
            .unwrap();

        assert_eq!(ours, theirs, "off-chain leaf must equal the on-chain leaf");
    }

    /// The SPL twin of the test above, and the one that decides whether the
    /// `deposit_note_spl` decoder arm is right (#795). The decoder's asset
    /// choice only shows up here: `process_deposit` reduces `event.asset_id`
    /// into the fourth `v3_commit` input, so a decoder that handed over the raw
    /// mint bytes would still decode, still credit, and still produce a leaf
    /// the chain never appended.
    ///
    /// So this walks the whole path a real SPL deposit takes — mint bytes to
    /// asset to leaf — and compares it against the program's own formula,
    /// spelled out rather than imported.
    #[test]
    fn spl_deposit_commitment_matches_the_on_chain_leaf() {
        use ark_bn254::Fr;
        use ark_ff::PrimeField;
        use light_poseidon::{Poseidon, PoseidonBytesHasher};

        let amount: u64 = 5_000_000;
        let pubkey = [11u8; 32];
        let blinding = [13u8; 32];
        let mint = Pubkey::new_unique().to_bytes();

        // What the listener credits, starting from what the decoder emits.
        let asset = crate::privacy::poseidon_circom::mint_to_asset(&mint);
        let ours =
            crate::privacy::types::fr_to_bytes_32(crate::privacy::poseidon_circom::v3_commit(
                Fr::from(amount),
                Fr::from_le_bytes_mod_order(&pubkey),
                Fr::from_le_bytes_mod_order(&blinding),
                Fr::from_le_bytes_mod_order(&asset),
            ));

        // What `deposit_note_spl` appends: `merkle_tree::mint_to_asset` is
        // Poseidon(2) over the mint's two 16-byte halves, each zero-extended to
        // a 32-byte little-endian field element, and the leaf is the same
        // Poseidon(4) the native path uses.
        let mut lo = [0u8; 32];
        lo[..16].copy_from_slice(&mint[..16]);
        let mut hi = [0u8; 32];
        hi[..16].copy_from_slice(&mint[16..]);
        let their_asset = Poseidon::<Fr>::new_circom(2)
            .unwrap()
            .hash_bytes_le(&[&lo, &hi])
            .unwrap();
        let mut amount_le = [0u8; 32];
        amount_le[..8].copy_from_slice(&amount.to_le_bytes());
        let theirs = Poseidon::<Fr>::new_circom(4)
            .unwrap()
            .hash_bytes_le(&[&amount_le, &pubkey, &blinding, &their_asset])
            .unwrap();

        assert_eq!(
            ours, theirs,
            "off-chain SPL leaf must equal the on-chain SPL leaf"
        );
        assert_ne!(
            asset, mint,
            "the asset is Poseidon over the mint's halves, never the mint itself"
        );
    }

    #[test]
    fn test_listener_creation() {
        use crate::bridge::solana::rpc::RealBridgeRpc;
        use solana_client::rpc_client::RpcClient;
        let config = BridgeConfig::default();
        let pool = Arc::new(ShieldedPool::new());
        let stats = Arc::new(RwLock::new(BridgeStats::default()));
        let rpc = Arc::new(RealBridgeRpc::new(Arc::new(RpcClient::new(
            config.solana_rpc_url.clone(),
        ))));

        let listener = EventListener::new(config, rpc, pool, stats);
        assert!(listener.last_signature.blocking_read().is_none());
        assert_eq!(*listener.last_processed_slot.blocking_read(), 0);
    }

    fn make_state(rpc: Arc<dyn BridgeRpc>) -> PollerState {
        PollerState {
            rpc,
            program_id: Pubkey::new_unique(),
            pool: Arc::new(ShieldedPool::new()),
            stats: Arc::new(RwLock::new(BridgeStats::default())),
            last_signature: Arc::new(RwLock::new(None)),
            seen_signatures: Arc::new(RwLock::new(HashSet::new())),
            scan_resume: Arc::new(RwLock::new(None)),
            last_processed_slot: Arc::new(RwLock::new(0)),
            lag_warn_threshold_slots: 100,
            batch_limit: SIGNATURE_BATCH_LIMIT,
            cursor_path: None,
        }
    }

    /// Drives `fetch_events` through `MockBridgeRpc` — the mock
    /// returns an empty signature list, so `get_transaction` is never
    /// called and the function reports no events. Validates the
    /// trait+mock plumbing on the listener side end to end.
    #[tokio::test]
    async fn fetch_events_with_no_signatures_returns_empty() {
        use crate::bridge::solana::test_support::MockBridgeRpc;
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_signatures.lock().unwrap() = Some(Ok(vec![]));
        let events = EventListener::fetch_events(&make_state(mock), None)
            .await
            .unwrap()
            .events;
        assert!(events.is_empty());
    }

    /// When the persisted cursor ages out of the RPC's history, the boundary
    /// `getSignaturesForAddress(until = cursor)` call fails with -32020
    /// "Transaction not found" *forever* — the listener would stall and stop
    /// indexing deposits. `fetch_events` must detect that, drop the stale cursor,
    /// and cold-start from the latest page so deposits keep flowing. Models the
    /// real Helius-devnet failure that stalled the anchor for ~3 days.
    #[tokio::test]
    async fn fetch_events_self_heals_when_cursor_ages_out() {
        use crate::bridge::solana::test_support::{synth_deposit_tx, MockBridgeRpc};
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;

        let stale = Signature::new_unique();
        let fresh = Signature::new_unique();
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let mock = Arc::new(MockBridgeRpc::new());

        // First page (the `until = stale` boundary call) is rejected: the RPC no
        // longer knows the cursor signature. Second page (the cold-start retry,
        // `until = None`) returns a real deposit.
        {
            let mut pages = mock.get_signatures_pages.lock().unwrap();
            pages.push_back(Err(BridgeError::SolanaRpc(format!(
                "getSignaturesForAddress: RPC response error -32020: Transaction {stale} not found"
            ))));
            pages.push_back(Ok(vec![RpcConfirmedTransactionStatusWithSignature {
                signature: fresh.to_string(),
                slot: 9,
                err: None,
                memo: None,
                block_time: None,
                confirmation_status: None,
            }]));
        }
        *mock.next_get_transaction.lock().unwrap() = Some(Ok(synth_deposit_tx(
            fresh,
            9,
            &program_id,
            &depositor,
            2_000,
            [7u8; 32],
            [13u8; 32],
        )));

        let mut state = make_state(mock);
        state.program_id = program_id;
        *state.last_signature.write().await = Some(stale);

        let events = EventListener::fetch_events(&state, Some(stale))
            .await
            .expect("a stale cursor must self-heal, not propagate the error")
            .events;

        assert_eq!(
            events.len(),
            1,
            "the cold-start retry must recover the deposit"
        );
        assert_eq!(
            *state.last_signature.read().await,
            None,
            "the stale cursor must be cleared so a restart does not reload it"
        );
    }

    /// A non-cursor RPC failure (one that is not the -32020 stale-boundary case)
    /// must still propagate: self-healing is scoped to the aged-out cursor, not a
    /// blanket "swallow every RPC error".
    #[tokio::test]
    async fn fetch_events_propagates_non_cursor_rpc_errors() {
        use crate::bridge::solana::test_support::MockBridgeRpc;
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_signatures.lock().unwrap() = Some(Err(BridgeError::SolanaRpc(
            "getSignaturesForAddress: connection reset".to_string(),
        )));
        let state = make_state(mock);
        let result = EventListener::fetch_events(&state, Some(Signature::new_unique())).await;
        assert!(
            result.is_err(),
            "a non-cursor RPC error must not be swallowed"
        );
    }

    /// `update_lag_metric` writes `current_slot - last_processed_slot`
    /// to `stats.event_lag_slots`. The metric powers the operator-
    /// visible "deposit listener is N slots behind chain tip" line;
    /// a regression that wrote zero would silently mask a stalled
    /// listener.
    #[tokio::test]
    async fn update_lag_metric_writes_slot_delta_to_stats() {
        use crate::bridge::solana::test_support::MockBridgeRpc;
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_slot.lock().unwrap() = Some(Ok(1_000));
        let state = make_state(mock);
        *state.last_processed_slot.write().await = 100;
        EventListener::update_lag_metric(&state).await;
        assert_eq!(state.stats.read().await.event_lag_slots, 900);
    }

    /// During cold start (`last_processed_slot == 0`) the lag is
    /// still written to stats — the warn-on-threshold path is what
    /// suppresses the noisy "we are 200_000 slots behind" message,
    /// not the metric itself. Operators who scrape the metric should
    /// see a real value from boot, even if it temporarily looks like
    /// the listener has the entire chain to catch up on.
    #[tokio::test]
    async fn update_lag_metric_writes_lag_during_cold_start() {
        use crate::bridge::solana::test_support::MockBridgeRpc;
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_slot.lock().unwrap() = Some(Ok(1_000));
        let state = make_state(mock);
        // last_processed_slot defaults to 0 — cold start.
        EventListener::update_lag_metric(&state).await;
        assert_eq!(state.stats.read().await.event_lag_slots, 1_000);
    }

    /// When `get_slot` errors out the listener must skip the metric
    /// update entirely — no half-written stats, no panic. Without
    /// that guard a flaky RPC could clobber `event_lag_slots` with
    /// stale or zero values and operators would lose visibility on
    /// the actual lag.
    #[tokio::test]
    async fn update_lag_metric_silent_on_rpc_error() {
        use crate::bridge::solana::test_support::MockBridgeRpc;
        let mock = Arc::new(MockBridgeRpc::new());
        // Leave next_get_slot unconfigured — the mock returns Err.
        let state = make_state(mock);
        *state.last_processed_slot.write().await = 100;
        // Pre-seed a previous lag value to detect any clobber.
        state.stats.write().await.event_lag_slots = 42;
        EventListener::update_lag_metric(&state).await;
        assert_eq!(
            state.stats.read().await.event_lag_slots,
            42,
            "rpc error must not overwrite a previous lag reading"
        );
    }

    /// After recording the lag, `update_lag_metric` advances the scan frontier
    /// to the current tip, so a later poll measures lag from there (≈ the poll
    /// interval) rather than from the last deposit. This is what stops a quiet,
    /// deposit-free chain from accumulating a false "N slots behind chain tip".
    #[tokio::test]
    async fn update_lag_metric_advances_frontier_to_tip() {
        use crate::bridge::solana::test_support::MockBridgeRpc;
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_slot.lock().unwrap() = Some(Ok(1_000));
        let state = make_state(mock);
        *state.last_processed_slot.write().await = 100;

        EventListener::update_lag_metric(&state).await;

        assert_eq!(state.stats.read().await.event_lag_slots, 900);
        assert_eq!(
            *state.last_processed_slot.read().await,
            1_000,
            "frontier must advance to the tip after a successful poll"
        );
    }

    /// `poll_events` must update `state.last_signature` to the most
    /// recent successfully-processed deposit's signature so the next
    /// poll narrows `getSignaturesForAddress` to "newer than this".
    /// Drives the full path: get_signatures → get_transaction →
    /// extract_deposit_events → process_deposit → cursor update.
    /// The synth_deposit_tx helper builds the in-memory tx the
    /// decoder expects so we never need to boot a validator.
    #[tokio::test]
    async fn poll_events_advances_cursor_after_successful_deposit() {
        use crate::bridge::solana::test_support::{synth_deposit_tx, MockBridgeRpc};
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;
        let sig = Signature::new_unique();
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_signatures.lock().unwrap() =
            Some(Ok(vec![RpcConfirmedTransactionStatusWithSignature {
                signature: sig.to_string(),
                slot: 7,
                err: None,
                memo: None,
                block_time: None,
                confirmation_status: None,
            }]));
        *mock.next_get_transaction.lock().unwrap() = Some(Ok(synth_deposit_tx(
            sig,
            7,
            &program_id,
            &depositor,
            1_000,
            [9u8; 32],
            [11u8; 32],
        )));
        let mut state = make_state(mock);
        state.program_id = program_id;
        let processed = EventListener::poll_events(&state).await.unwrap();
        assert_eq!(processed, 1, "exactly one deposit must process");
        assert_eq!(*state.last_signature.read().await, Some(sig));
        assert_eq!(state.pool.commitment_count().await, 1);
    }

    /// #429 regression: a `getTransaction` failure on one signature must not let
    /// the cursor advance past it when a newer deposit in the same batch
    /// succeeds. Before the fix, `fetch_events` logged and continued on the
    /// failed fetch, so the un-fetched signature produced no outcome and the
    /// contiguous cursor advanced to the newer deposit — durably skipping the
    /// older finalized deposit (the next poll's `until` boundary and the
    /// persisted cursor both excluded it forever). The fix propagates the fetch
    /// error so the cursor stays put and the next poll re-fetches and indexes
    /// the older deposit.
    #[tokio::test]
    async fn poll_does_not_skip_a_deposit_whose_body_failed_to_fetch() {
        use crate::bridge::solana::test_support::{synth_deposit_tx, MockBridgeRpc};
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;

        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let older = Signature::new_unique();
        let newer = Signature::new_unique();
        let status = |sig: &Signature, slot: u64| RpcConfirmedTransactionStatusWithSignature {
            signature: sig.to_string(),
            slot,
            err: None,
            memo: None,
            block_time: None,
            confirmation_status: None,
        };

        let mock = Arc::new(MockBridgeRpc::new());
        let mut state = make_state(mock.clone());
        state.program_id = program_id;

        // Poll 1: the RPC lists [newer, older] (newest-first). The listener
        // fetches in chain order (older first); `getTransaction(older)` fails.
        // `newer`'s body is available but is never reached — the poll aborts.
        *mock.next_get_signatures.lock().unwrap() =
            Some(Ok(vec![status(&newer, 8), status(&older, 7)]));
        *mock.next_get_transaction.lock().unwrap() = Some(Err(BridgeError::SolanaRpc(
            "transient getTransaction failure".to_string(),
        )));
        mock.get_transactions.lock().unwrap().insert(
            newer,
            synth_deposit_tx(
                newer,
                8,
                &program_id,
                &depositor,
                2_000,
                [9u8; 32],
                [11u8; 32],
            ),
        );

        let poll1 = EventListener::poll_events(&state).await;
        assert!(
            poll1.is_err(),
            "a getTransaction failure must abort the poll, not skip the signature"
        );
        assert_eq!(
            *state.last_signature.read().await,
            None,
            "cursor must not advance past the un-fetched signature"
        );
        assert_eq!(state.pool.commitment_count().await, 0);

        // Poll 2: the older body is now available and the cursor never advanced,
        // so the same batch is re-fetched and BOTH deposits are indexed.
        mock.get_transactions.lock().unwrap().insert(
            older,
            synth_deposit_tx(
                older,
                7,
                &program_id,
                &depositor,
                1_000,
                [7u8; 32],
                [13u8; 32],
            ),
        );
        *mock.next_get_signatures.lock().unwrap() =
            Some(Ok(vec![status(&newer, 8), status(&older, 7)]));

        let processed = EventListener::poll_events(&state).await.unwrap();
        assert_eq!(
            processed, 2,
            "both deposits index once the older body is available"
        );
        assert_eq!(state.pool.commitment_count().await, 2);
        assert_eq!(*state.last_signature.read().await, Some(newer));
    }

    /// #515 — the inverse ordering of the test above: an EARLIER signature in
    /// the batch is fetched successfully, then a LATER one fails. The successful
    /// fetch must NOT be marked seen until the whole batch succeeds, otherwise
    /// the aborted poll discards its event while leaving it in the seen set, and
    /// the retry filters it out — durably losing the older deposit.
    #[tokio::test]
    async fn poll_does_not_strand_an_earlier_deposit_when_a_later_sig_fails() {
        use crate::bridge::solana::test_support::{synth_deposit_tx, MockBridgeRpc};
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;

        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let older = Signature::new_unique();
        let newer = Signature::new_unique();
        let status = |sig: &Signature, slot: u64| RpcConfirmedTransactionStatusWithSignature {
            signature: sig.to_string(),
            slot,
            err: None,
            memo: None,
            block_time: None,
            confirmation_status: None,
        };

        let mock = Arc::new(MockBridgeRpc::new());
        let mut state = make_state(mock.clone());
        state.program_id = program_id;

        // Poll 1: RPC lists [newer, older]; fetched oldest-first. `older`
        // succeeds (present in the map); `newer` then falls to the error, so the
        // poll aborts. `older` must NOT be left marked seen.
        *mock.next_get_signatures.lock().unwrap() =
            Some(Ok(vec![status(&newer, 8), status(&older, 7)]));
        *mock.next_get_transaction.lock().unwrap() = Some(Err(BridgeError::SolanaRpc(
            "transient getTransaction failure".to_string(),
        )));
        mock.get_transactions.lock().unwrap().insert(
            older,
            synth_deposit_tx(
                older,
                7,
                &program_id,
                &depositor,
                1_000,
                [7u8; 32],
                [13u8; 32],
            ),
        );

        let poll1 = EventListener::poll_events(&state).await;
        assert!(
            poll1.is_err(),
            "a later getTransaction failure must abort the poll"
        );
        assert_eq!(
            *state.last_signature.read().await,
            None,
            "cursor must not advance"
        );
        assert_eq!(state.pool.commitment_count().await, 0);
        assert!(
            !state.seen_signatures.read().await.contains(&older),
            "an earlier fetched-then-discarded signature must not be marked seen"
        );

        // Poll 2: newer's body is now available. `older` was consumed from the
        // mock by its successful poll-1 fetch, so re-insert it too; because it
        // was never stranded in the seen set, BOTH deposits are re-fetched and
        // indexed. (If the fix regressed, `older` would be filtered as seen and
        // only `newer` would index — `processed == 1`.)
        mock.get_transactions.lock().unwrap().insert(
            older,
            synth_deposit_tx(
                older,
                7,
                &program_id,
                &depositor,
                1_000,
                [7u8; 32],
                [13u8; 32],
            ),
        );
        mock.get_transactions.lock().unwrap().insert(
            newer,
            synth_deposit_tx(
                newer,
                8,
                &program_id,
                &depositor,
                2_000,
                [9u8; 32],
                [11u8; 32],
            ),
        );
        *mock.next_get_signatures.lock().unwrap() =
            Some(Ok(vec![status(&newer, 8), status(&older, 7)]));

        let processed = EventListener::poll_events(&state).await.unwrap();
        assert_eq!(processed, 2, "the earlier deposit is not lost");
        assert_eq!(state.pool.commitment_count().await, 2);
        assert_eq!(*state.last_signature.read().await, Some(newer));
    }

    /// A backlog larger than one signature batch must be walked across pages,
    /// not truncated to the newest batch. With `batch_limit = 2` the first page
    /// returns full (== limit), so the listener must fetch a second page with
    /// `before` to reach the cursor; the deposit on that older page would be
    /// silently dropped without pagination.
    #[tokio::test]
    async fn poll_paginates_a_backlog_larger_than_one_batch() {
        use crate::bridge::solana::test_support::{synth_deposit_tx, MockBridgeRpc};
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;

        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let mock = Arc::new(MockBridgeRpc::new());

        // Three deposits, newest-first across two pages: page1 = [s0, s1] (full),
        // page2 = [s2] (short, reaches the cursor).
        let sigs: Vec<Signature> = (0..3).map(|_| Signature::new_unique()).collect();
        let status = |sig: &Signature, slot: u64| RpcConfirmedTransactionStatusWithSignature {
            signature: sig.to_string(),
            slot,
            err: None,
            memo: None,
            block_time: None,
            confirmation_status: None,
        };
        mock.get_signatures_pages.lock().unwrap().extend([
            Ok(vec![status(&sigs[0], 30), status(&sigs[1], 20)]),
            Ok(vec![status(&sigs[2], 10)]),
        ]);
        for (i, sig) in sigs.iter().enumerate() {
            // Distinct randomness per deposit so the commitments differ.
            mock.get_transactions.lock().unwrap().insert(
                *sig,
                synth_deposit_tx(
                    *sig,
                    30 - i as u64 * 10,
                    &program_id,
                    &depositor,
                    1_000,
                    [9u8; 32],
                    [11u8 + i as u8; 32],
                ),
            );
        }
        *mock.next_get_slot.lock().unwrap() = Some(Ok(30));

        let mut state = make_state(mock);
        state.program_id = program_id;
        state.batch_limit = 2;
        // A resume cursor (not a cold start) so pagination engages.
        *state.last_signature.write().await = Some(Signature::new_unique());

        let processed = EventListener::poll_events(&state).await.unwrap();
        assert_eq!(
            processed, 3,
            "every deposit across both pages must process, not just the newest batch"
        );
        assert_eq!(state.pool.commitment_count().await, 3);
        // The cursor advances to the newest processed signature.
        assert_eq!(*state.last_signature.read().await, Some(sigs[0]));
    }

    #[tokio::test]
    async fn cursor_persists_and_reloads_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bridge_cursor");
        let sig = Signature::new_unique();
        EventListener::persist_cursor(&path, &sig).await;
        // A fresh listener (the restart) reads the same signature back.
        assert_eq!(EventListener::load_cursor(&path).await, Some(sig));
    }

    #[tokio::test]
    async fn load_cursor_cold_starts_on_a_missing_or_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        // Missing file (first run) → cold start, not an error.
        let missing = dir.path().join("absent");
        assert_eq!(EventListener::load_cursor(&missing).await, None);
        // Corrupt contents → cold start rather than a refusal to start.
        let corrupt = dir.path().join("corrupt");
        tokio::fs::write(&corrupt, "not-a-signature").await.unwrap();
        assert_eq!(EventListener::load_cursor(&corrupt).await, None);
    }

    #[tokio::test]
    async fn poll_persists_the_advanced_cursor_to_disk() {
        use crate::bridge::solana::test_support::{synth_deposit_tx, MockBridgeRpc};
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bridge_cursor");
        let sig = Signature::new_unique();
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_signatures.lock().unwrap() =
            Some(Ok(vec![RpcConfirmedTransactionStatusWithSignature {
                signature: sig.to_string(),
                slot: 7,
                err: None,
                memo: None,
                block_time: None,
                confirmation_status: None,
            }]));
        *mock.next_get_transaction.lock().unwrap() = Some(Ok(synth_deposit_tx(
            sig,
            7,
            &program_id,
            &depositor,
            1_000,
            [9u8; 32],
            [11u8; 32],
        )));
        *mock.next_get_slot.lock().unwrap() = Some(Ok(7));

        let mut state = make_state(mock);
        state.program_id = program_id;
        state.cursor_path = Some(path.clone());

        let processed = EventListener::poll_events(&state).await.unwrap();
        assert_eq!(processed, 1);
        // The cursor advanced and was committed to disk, so a restart resumes here.
        assert_eq!(EventListener::load_cursor(&path).await, Some(sig));
    }

    #[test]
    fn contiguous_cursor_stops_before_the_first_failure() {
        let a = Signature::new_unique();
        let b = Signature::new_unique();
        let c = Signature::new_unique();

        // All succeed → the cursor advances to the last, nothing to retry.
        let (cursor, failed) = EventListener::contiguous_cursor(&[(a, true), (b, true), (c, true)]);
        assert_eq!(cursor, Some(c));
        assert!(failed.is_empty());

        // A failure in the middle freezes the cursor at the last success before
        // it; the later success must NOT carry the cursor past the failure, and
        // the failure is reported for retry.
        let (cursor, failed) =
            EventListener::contiguous_cursor(&[(a, true), (b, false), (c, true)]);
        assert_eq!(cursor, Some(a));
        assert_eq!(failed, vec![b]);

        // A failure first leaves the cursor unmoved.
        let (cursor, failed) = EventListener::contiguous_cursor(&[(a, false), (b, true)]);
        assert_eq!(cursor, None);
        assert_eq!(failed, vec![a]);

        // Nothing processed → no movement.
        let (cursor, failed) = EventListener::contiguous_cursor(&[]);
        assert_eq!(cursor, None);
        assert!(failed.is_empty());
    }

    #[test]
    fn contiguous_cursor_freezes_on_a_failed_sibling_event_under_one_signature() {
        // A batched transaction emits several deposit events under ONE
        // signature. If the first succeeds and a sibling fails, the cursor must
        // not advance onto that signature — the per-signature `until` boundary
        // is exclusive, so advancing would skip the failed sibling forever
        // (#604). The failed signature is reported for retry; re-processing the
        // already-succeeded sibling is idempotent in the pool.
        let x = Signature::new_unique();
        let (cursor, failed) = EventListener::contiguous_cursor(&[(x, true), (x, false)]);
        assert_eq!(
            cursor, None,
            "must not advance onto a signature with a failed sibling"
        );
        assert_eq!(failed, vec![x]);

        // An earlier, fully-successful signature still advances the cursor, but
        // only up to the last signature before the one carrying the failure.
        let a = Signature::new_unique();
        let (cursor, failed) =
            EventListener::contiguous_cursor(&[(a, true), (x, true), (x, false)]);
        assert_eq!(cursor, Some(a));
        assert_eq!(failed, vec![x]);
    }

    /// A signature already in `state.seen_signatures` must be filtered
    /// before `get_transaction` is reached. The mock leaves
    /// get_transaction unconfigured for the seen sig — if the dedup
    /// guard regressed, the listener would call `get_transaction` and
    /// pick up the "mock not configured" Err. The empty-Vec assertion
    /// catches that path too.
    #[tokio::test]
    async fn fetch_events_skips_signatures_already_in_seen_set() {
        use crate::bridge::solana::test_support::MockBridgeRpc;
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;
        let already_seen = Signature::new_unique();
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_signatures.lock().unwrap() =
            Some(Ok(vec![RpcConfirmedTransactionStatusWithSignature {
                signature: already_seen.to_string(),
                slot: 1,
                err: None,
                memo: None,
                block_time: None,
                confirmation_status: None,
            }]));
        let state = make_state(mock);
        state.seen_signatures.write().await.insert(already_seen);
        let events = EventListener::fetch_events(&state, None).await.unwrap().events;
        assert!(events.is_empty());
    }

    /// A signature whose `err` field is `Some` (the on-chain
    /// transaction reverted) must be skipped before `get_transaction`
    /// is reached — in this test `get_transaction` is intentionally
    /// not configured, so a regression that lost the filter would
    /// surface as the "mock get_transaction not configured" error,
    /// not as the empty-Vec we assert here.
    #[tokio::test]
    async fn fetch_events_skips_signatures_with_chain_err() {
        use crate::bridge::solana::test_support::MockBridgeRpc;
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;
        use solana_sdk::transaction::TransactionError;
        let mock = Arc::new(MockBridgeRpc::new());
        *mock.next_get_signatures.lock().unwrap() =
            Some(Ok(vec![RpcConfirmedTransactionStatusWithSignature {
                signature: Signature::new_unique().to_string(),
                slot: 1,
                err: Some(TransactionError::AlreadyProcessed),
                memo: None,
                block_time: None,
                confirmation_status: None,
            }]));
        let events = EventListener::fetch_events(&make_state(mock), None)
            .await
            .unwrap()
            .events;
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn test_process_deposit() {
        let pool = Arc::new(ShieldedPool::new());
        let randomness = pedersen::generate_randomness();

        let event = DepositEvent {
            signature: "test_sig".to_string(),
            from: [1u8; 32],
            amount: 1000,
            recipient: [2u8; 32],
            randomness,
            asset_id: crate::privacy::types::NATIVE_SOL_ASSET,
            fee: 10,
            block: 100,
            timestamp: 0,
        };

        let result = EventListener::process_deposit(&pool, event).await;
        assert!(result.is_ok());

        // Verify deposit was added to pool
        // The full amount, not a net of the fee. `deposit_note` moves
        // `amount` lamports and commits to `amount`, so a note worth 1000 is
        // what lands in the tree — netting a fee here would leave the supply
        // disagreeing with the notes backing it. Nothing produces a non-zero
        // fee today (the decoder hardcodes 0), which is why the old netting
        // never surfaced.
        assert_eq!(pool.total_supply().await, 1000);
        assert_eq!(pool.commitment_count().await, 1);
    }

    #[tokio::test]
    async fn test_process_deposit_credits_the_deposits_own_asset() {
        // An SPL deposit must credit its mint's supply, not native SOL's. The
        // note is built asset-aware (`new_asset`), so the supply ledger has to
        // be keyed by the same asset or `supply_of` / the gossiped total drift.
        let pool = Arc::new(ShieldedPool::new());
        let randomness = pedersen::generate_randomness();
        let mint: crate::privacy::types::AssetId = [7u8; 32];

        let event = DepositEvent {
            signature: "spl_sig".to_string(),
            from: [1u8; 32],
            amount: 1000,
            recipient: [2u8; 32],
            randomness,
            asset_id: mint,
            fee: 10,
            block: 100,
            timestamp: 0,
        };

        EventListener::process_deposit(&pool, event).await.unwrap();

        // Credited to the mint, not to native SOL.
        assert_eq!(pool.supply_of(mint).await, 1000);
        assert_eq!(
            pool.supply_of(crate::privacy::types::NATIVE_SOL_ASSET)
                .await,
            0
        );
        assert_eq!(pool.commitment_count().await, 1);
    }
    /// A `getSignaturesForAddress` page whose signatures all carry a chain
    /// error is skipped before `getTransaction`, so it exercises the
    /// pagination loop without needing transaction fixtures.
    fn err_status(
        sig: &Signature,
        slot: u64,
    ) -> solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature {
        solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature {
            signature: sig.to_string(),
            slot,
            err: Some(solana_sdk::transaction::TransactionError::AlreadyProcessed),
            memo: None,
            block_time: None,
            confirmation_status: None,
        }
    }

    /// When the backlog exceeds `MAX_SIGNATURE_PAGES` pages the walk must
    /// not silently drop the tail: it returns a [`ScanResume`] pointing at
    /// the oldest fetched signature so the next poll continues there,
    /// bounded by the same `until` cursor (#1678).
    #[tokio::test]
    async fn fetch_events_page_cap_returns_a_resume_point() {
        use crate::bridge::solana::test_support::MockBridgeRpc;

        let cursor = Signature::new_unique();
        let mock = Arc::new(MockBridgeRpc::new());
        // MAX_SIGNATURE_PAGES full pages of `batch_limit` signatures, all
        // chain-errored so no `getTransaction` fixture is needed. Page i
        // holds sigs [2i, 2i+1] newest-first.
        let sigs: Vec<Signature> = (0..2 * MAX_SIGNATURE_PAGES)
            .map(|_| Signature::new_unique())
            .collect();
        {
            let mut pages = mock.get_signatures_pages.lock().unwrap();
            for chunk in sigs.chunks(2) {
                pages.push_back(Ok(vec![
                    err_status(&chunk[0], 100),
                    err_status(&chunk[1], 99),
                ]));
            }
        }

        let mut state = make_state(mock);
        state.batch_limit = 2;
        *state.last_signature.write().await = Some(cursor);

        let outcome = EventListener::fetch_events(&state, Some(cursor))
            .await
            .unwrap();

        let resume = outcome
            .resume
            .expect("a cap-truncated walk must return a resume point, not drop the tail");
        assert_eq!(
            resume.before,
            sigs[2 * MAX_SIGNATURE_PAGES - 1],
            "resume.before must be the oldest fetched signature"
        );
        assert_eq!(resume.until, Some(cursor));
    }

    /// End-to-end: a poll that truncates at the page cap advances the cursor
    /// only through the fetched window and records the resume point; the
    /// next poll pages the skipped tail, processes every deposit exactly
    /// once, clears the resume, and leaves `last_signature` ahead of the
    /// whole window (#1678).
    #[tokio::test]
    async fn poll_events_cap_truncation_then_resume_scans_the_tail() {
        use crate::bridge::solana::test_support::{synth_deposit_tx, MockBridgeRpc};
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;

        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let cursor = Signature::new_unique();
        let mock = Arc::new(MockBridgeRpc::new());

        // Window: MAX_SIGNATURE_PAGES full pages of 2 = 100 sigs, newest-first.
        // Tail: one full page + one short page = 3 more sigs, consumed by the
        // resume poll.
        let window: Vec<Signature> = (0..2 * MAX_SIGNATURE_PAGES)
            .map(|_| Signature::new_unique())
            .collect();
        let tail: Vec<Signature> = (0..3).map(|_| Signature::new_unique()).collect();
        let status = |sig: &Signature, slot: u64| RpcConfirmedTransactionStatusWithSignature {
            signature: sig.to_string(),
            slot,
            err: None,
            memo: None,
            block_time: None,
            confirmation_status: None,
        };
        {
            let mut pages = mock.get_signatures_pages.lock().unwrap();
            for chunk in window.chunks(2) {
                pages.push_back(Ok(vec![status(&chunk[0], 200), status(&chunk[1], 199)]));
            }
            pages.push_back(Ok(vec![status(&tail[0], 100), status(&tail[1], 99)]));
            pages.push_back(Ok(vec![status(&tail[2], 98)]));
        }
        for (i, sig) in window.iter().chain(tail.iter()).enumerate() {
            mock.get_transactions.lock().unwrap().insert(
                *sig,
                synth_deposit_tx(
                    *sig,
                    300 - i as u64,
                    &program_id,
                    &depositor,
                    1_000,
                    [9u8; 32],
                    [11u8 + (i % 200) as u8; 32],
                ),
            );
        }
        *mock.next_get_slot.lock().unwrap() = Some(Ok(300));

        let mut state = make_state(mock.clone());
        state.program_id = program_id;
        state.batch_limit = 2;
        *state.last_signature.write().await = Some(cursor);

        let processed1 = EventListener::poll_events(&state).await.unwrap();
        assert_eq!(processed1, 2 * MAX_SIGNATURE_PAGES);
        assert_eq!(
            state.pool.commitment_count().await,
            2 * MAX_SIGNATURE_PAGES
        );
        assert_eq!(*state.last_signature.read().await, Some(window[0]));
        {
            let resume = state.scan_resume.read().await;
            let resume = resume.expect("truncated poll must record a resume point");
            assert_eq!(resume.before, window[2 * MAX_SIGNATURE_PAGES - 1]);
            assert_eq!(resume.until, Some(cursor));
        }

        *mock.next_get_slot.lock().unwrap() = Some(Ok(301));
        let processed2 = EventListener::poll_events(&state).await.unwrap();
        assert_eq!(processed2, 3, "the resume poll must scan the skipped tail");
        assert_eq!(
            state.pool.commitment_count().await,
            2 * MAX_SIGNATURE_PAGES + 3,
            "every deposit across the truncated window and its tail must be credited once"
        );
        assert!(state.scan_resume.read().await.is_none());
        assert_eq!(
            *state.last_signature.read().await,
            Some(window[0]),
            "the cursor must not regress into the catch-up window"
        );
    }

    /// When the persisted cursor ages out, the rescan must page through ALL
    /// retained history — not just the newest page — or deposits sitting
    /// between the stale cursor and that page are dropped for good (#1678).
    #[tokio::test]
    async fn fetch_events_stale_cursor_rescan_covers_all_retained_history() {
        use crate::bridge::solana::test_support::{synth_deposit_tx, MockBridgeRpc};
        use solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature;

        let stale = Signature::new_unique();
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let mock = Arc::new(MockBridgeRpc::new());
        let sigs: Vec<Signature> = (0..5).map(|_| Signature::new_unique()).collect();
        let status = |sig: &Signature, slot: u64| RpcConfirmedTransactionStatusWithSignature {
            signature: sig.to_string(),
            slot,
            err: None,
            memo: None,
            block_time: None,
            confirmation_status: None,
        };
        {
            let mut pages = mock.get_signatures_pages.lock().unwrap();
            pages.push_back(Err(BridgeError::SolanaRpc(format!(
                "getSignaturesForAddress: RPC response error -32020: Transaction {stale} not found"
            ))));
            // Post-reset rescan: two full pages then a short page.
            pages.push_back(Ok(vec![status(&sigs[0], 9), status(&sigs[1], 8)]));
            pages.push_back(Ok(vec![status(&sigs[2], 7), status(&sigs[3], 6)]));
            pages.push_back(Ok(vec![status(&sigs[4], 5)]));
        }
        for (i, sig) in sigs.iter().enumerate() {
            mock.get_transactions.lock().unwrap().insert(
                *sig,
                synth_deposit_tx(
                    *sig,
                    10 - i as u64,
                    &program_id,
                    &depositor,
                    1_000,
                    [9u8; 32],
                    [11u8 + i as u8; 32],
                ),
            );
        }

        let mut state = make_state(mock);
        state.program_id = program_id;
        state.batch_limit = 2;
        *state.last_signature.write().await = Some(stale);

        let outcome = EventListener::fetch_events(&state, Some(stale))
            .await
            .expect("a stale cursor must self-heal, not propagate the error");

        assert_eq!(
            outcome.events.len(),
            5,
            "the rescan must cover every retained page, not just the newest one"
        );
        assert!(outcome.resume.is_none());
    }

    /// The resume point persists next to the cursor so a restart mid-catch-up
    /// resumes the tail scan rather than restarting from the chain tip.
    #[tokio::test]
    async fn scan_resume_persists_and_reloads_next_to_the_cursor() {
        use crate::bridge::solana::test_support::MockBridgeRpc;

        let dir = tempfile::tempdir().unwrap();
        let cursor_path = dir.path().join("bridge_cursor");
        let before = Signature::new_unique();
        let until = Signature::new_unique();
        let mut state = make_state(Arc::new(MockBridgeRpc::new()));
        state.cursor_path = Some(cursor_path.clone());

        EventListener::store_scan_resume(
            &state,
            Some(ScanResume {
                before,
                until: Some(until),
            }),
        )
        .await;
        let resume_path = EventListener::resume_path(&cursor_path);
        let loaded = EventListener::load_resume(&resume_path)
            .await
            .expect("a stored resume point must reload");
        assert_eq!(loaded.before, before);
        assert_eq!(loaded.until, Some(until));

        // An unbounded resume (stale-cursor rescan truncation) round-trips too.
        EventListener::store_scan_resume(&state, Some(ScanResume { before, until: None })).await;
        let loaded = EventListener::load_resume(&resume_path)
            .await
            .expect("an unbounded resume point must reload");
        assert_eq!(loaded.until, None);

        // Completing the scan clears the file.
        EventListener::store_scan_resume(&state, None).await;
        assert!(EventListener::load_resume(&resume_path).await.is_none());
    }

}
