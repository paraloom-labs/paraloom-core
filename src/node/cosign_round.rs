//! Leader-side co-signing round orchestration (#260).
//!
//! When this node reaches a withdrawal/transfer quorum it is the settling node —
//! the round leader. [`run_cosign_round`] turns an approved settlement into a
//! fully co-signed transaction: it builds the canonical [`CoSignPayload`], signs
//! the rebuilt message itself, asks each other approving validator to co-sign
//! the same message over the co-sign protocol, and assembles the collected
//! signatures into one transaction that satisfies the on-chain validator quorum.
//!
//! The network send is injected so the orchestration is unit-testable without a
//! swarm; the live caller wires it to `NetworkManager::send_cosign_request`.

use crate::bridge::solana::{
    assemble_transaction, build_settlement_message, gather_signatures, CoSignPayload,
    SettlementParams,
};
use crate::bridge::Result;
use crate::network::{CoSignRequest, CoSignResponse, SettlementKind};
use crate::types::NodeId;
use crate::consensus::reputation::ReputationTracker;
use solana_sdk::{
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};
use std::future::Future;
use std::sync::Arc;

/// Run the leader-side co-signing round and return the assembled, fully-signed
/// settlement transaction (#260).
///
/// - `leader` is this node's settlement keypair; it is the fee payer and one of
///   the quorum co-signers.
/// - `quorum_wallets` is the ordered co-signer set bound into the payload (the
///   leader plus the other approving validators whose wallets are known).
/// - `peers` are the other approving validators to request signatures from,
///   paired with the libp2p node to send to.
/// - `threshold` is how many distinct, verified signatures must be collected
///   (the on-chain quorum size).
/// - `send` performs one co-sign request, yielding the peer's response or
///   `None` on decline/timeout.
///
/// Errors if the message cannot be built, the threshold is not reached, or the
/// assembled transaction fails to verify.
///
/// The leader-side feedback path (#1788): every non-leader peer that does NOT
/// contribute a verified signature to the assembled round — an explicit decline,
/// an unparseable response, or a silent timeout — is recorded as a failure on
/// `reputation` (when supplied), so a validator that votes `Valid` and then
/// refuses to sign its own settlement is penalized instead of vetoing for free,
/// repeatedly. A peer that does sign is recorded as a success. The round itself
/// still fails on an unmet quorum; the penalty is the consequence that lets the
/// fleet (leader selection weights and the reputation floor) work the blocker
/// down without an admin.
#[allow(clippy::too_many_arguments)]
pub async fn run_cosign_round<S, Fut>(
    leader: &Keypair,
    program_id: Pubkey,
    bridge_vault: Pubkey,
    blockhash: [u8; 32],
    request_id: &str,
    kind: SettlementKind,
    params: SettlementParams,
    quorum_wallets: Vec<Pubkey>,
    peers: &[(Pubkey, NodeId)],
    threshold: usize,
    reputation: Option<&Arc<ReputationTracker>>,
    send: S,
) -> Result<Transaction>
where
    S: Fn(NodeId, CoSignRequest) -> Fut,
    Fut: Future<Output = Option<CoSignResponse>>,
{
    let payload = CoSignPayload {
        program_id: program_id.to_bytes(),
        authority: leader.pubkey().to_bytes(),
        bridge_vault: bridge_vault.to_bytes(),
        blockhash,
        quorum_validators: quorum_wallets.iter().map(|p| p.to_bytes()).collect(),
        params,
    };

    let message = build_settlement_message(&payload)?;
    let own_sig = leader.sign_message(&message.serialize()).as_ref().to_vec();

    let request = CoSignRequest {
        request_id: request_id.to_string(),
        kind,
        message: payload.to_bytes()?,
    };

    // Feedback wiring (#1788): every peer asked to co-sign is accounted for
    // after the round, whether it met the quorum or not. A peer that
    // contributed one of the collected signatures did its job and is recorded
    // successful; a peer that declined (a `Some` response with `signature:
    // None`) or timed out (a `None` response) is recorded failed, so a
    // blocker is penalized even when the rest of the fleet still reaches the
    // threshold (and especially when the round fails on the unmet quorum).
    //
    // Only peers actually ASKED are accounted: `gather_signatures` stops
    // requesting as soon as the threshold is met, and a peer never asked (the
    // quorum was already complete) neither signed nor refused — penalizing it
    // would charge silence for a refusal.
    let outcomes: Arc<tokio::sync::Mutex<Vec<(NodeId, Option<Pubkey>)>>> =
        Arc::new(tokio::sync::Mutex::new(Vec::with_capacity(peers.len())));

    let gathered = gather_signatures(
        &message,
        (leader.pubkey(), own_sig),
        peers,
        threshold,
        |peer| {
            let send = &send;
            let request = request.clone();
            let outcomes = Arc::clone(&outcomes);
            async move {
                // Record the outcome for EVERY response shape — including a
                // transport timeout (`None`) and an unparseable wallet — so the
                // feedback pass sees every peer that was actually asked.
                match send(peer.clone(), request).await {
                    Some(response) => {
                        let wallet = response.wallet_pubkey.parse::<Pubkey>().ok();
                        let mut outcomes = outcomes.lock().await;
                        if let Some(sig) = response.signature {
                            outcomes.push((peer, wallet));
                            match wallet {
                                Some(w) => Some((w, sig)),
                                None => None,
                            }
                        } else {
                            outcomes.push((peer, None));
                            None
                        }
                    }
                    None => {
                        outcomes.lock().await.push((peer, None));
                        None
                    }
                }
            }
        },
    )
    .await;

    if let Some(tracker) = reputation {
        let outcomes = outcomes.lock().await;
        let signed_wallets: std::collections::HashSet<Pubkey> = gathered
            .as_ref()
            .map(|collected| collected.keys().copied().collect())
            .unwrap_or_default();
        for (peer, wallet) in outcomes.iter() {
            // A peer that replied under a wallet outside the requested set (or
            // declined/timed out) did not co-sign this settlement.
            let signed = wallet.as_ref().is_some_and(|w| signed_wallets.contains(w));
            let result = if signed {
                tracker.record_success(peer).await
            } else {
                tracker.record_failure(peer).await
            };
            if let Err(e) = result {
                log::warn!("co-sign feedback: could not record {:?}: {}", peer, e);
            }
        }
    }

    assemble_transaction(message, &gathered?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transact_params() -> SettlementParams {
        SettlementParams::Transact {
            recipient: [6u8; 32],
            nullifiers: [[7u8; 32], [8u8; 32]],
            output_commitments: [[9u8; 32], [10u8; 32]],
            root: [11u8; 32],
            ext_amount: -1_000_000_000,
            proof: vec![0u8; 256],
        }
    }

    // A co-signer that signs whatever payload it is sent, as an honest validator
    // would after verifying — used to drive the round in tests.
    fn honest_response(kp: &Keypair, request: &CoSignRequest) -> CoSignResponse {
        let payload = CoSignPayload::from_bytes(&request.message).expect("payload");
        let message = build_settlement_message(&payload).expect("message");
        let sig = kp.sign_message(&message.serialize());
        CoSignResponse {
            request_id: request.request_id.clone(),
            wallet_pubkey: kp.pubkey().to_string(),
            signature: Some(sig.as_ref().to_vec()),
        }
    }

    #[tokio::test]
    async fn assembles_a_fully_co_signed_transaction() {
        let leader = Keypair::new();
        let p1 = Keypair::new();
        let p2 = Keypair::new();

        let quorum_wallets = vec![leader.pubkey(), p1.pubkey(), p2.pubkey()];
        let peers = vec![
            (p1.pubkey(), NodeId(vec![1])),
            (p2.pubkey(), NodeId(vec![2])),
        ];

        let tx = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            transact_params(),
            quorum_wallets,
            &peers,
            3,
            None,
            |peer, request| {
                let (p1, p2) = (&p1, &p2);
                async move {
                    let kp = if peer == NodeId(vec![1]) { p1 } else { p2 };
                    Some(honest_response(kp, &request))
                }
            },
        )
        .await
        .expect("round completes");

        assert!(
            tx.verify().is_ok(),
            "the assembled co-signed transaction must verify"
        );
        assert_eq!(
            tx.signatures.len(),
            3,
            "leader plus both co-signers must have signed"
        );
    }

    #[tokio::test]
    async fn errors_when_a_co_signer_declines_below_threshold() {
        let leader = Keypair::new();
        let p1 = Keypair::new();

        let quorum_wallets = vec![leader.pubkey(), p1.pubkey()];
        let peers = vec![(p1.pubkey(), NodeId(vec![1]))];

        // The only peer declines, so the threshold of 2 cannot be reached.
        let result = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            transact_params(),
            quorum_wallets,
            &peers,
            2,
            None,
            |_peer, _request| async move { None },
        )
        .await;

        assert!(result.is_err(), "an unmet quorum must error, not submit");
    }

    // --- #1788: refusal feedback -------------------------------------------------

    /// Register a peer into the tracker so `record_failure`/`record_success`
    /// have a metrics entry (an unknown NodeId is an error, by design).
    async fn registered_tracker(peers: &[NodeId]) -> Arc<ReputationTracker> {
        let tracker = Arc::new(ReputationTracker::new());
        for peer in peers {
            tracker.register_validator(peer.clone()).await;
        }
        tracker
    }

    /// A decline is recorded: the blocking peer that votes Valid and then
    /// refuses the settlement round is penalized (reputation drops by the
    /// failure amount), even though the round still errors on the unmet quorum.
    #[tokio::test]
    async fn records_a_refusal_as_a_reputation_failure() {
        let leader = Keypair::new();
        let p1 = Keypair::new();
        let blocker = NodeId(vec![1]);
        let tracker = registered_tracker(&[blocker.clone()]).await;
        let before = tracker.get_reputation(&blocker).await.unwrap();

        let quorum_wallets = vec![leader.pubkey(), p1.pubkey()];
        let peers = vec![(p1.pubkey(), blocker.clone())];
        let result = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            transact_params(),
            quorum_wallets,
            &peers,
            2,
            Some(&tracker),
            // The blocker responds but declines (no signature).
            |_peer, request| {
                let kp = &p1;
                async move {
                    Some(CoSignResponse {
                        request_id: request.request_id.clone(),
                        wallet_pubkey: kp.pubkey().to_string(),
                        signature: None,
                    })
                }
            },
        )
        .await;
        assert!(result.is_err(), "an unmet quorum must error");

        let after = tracker.get_reputation(&blocker).await.unwrap();
        assert_eq!(
            after,
            before - crate::consensus::reputation::REPUTATION_DECREASE_FAILURE,
            "a co-sign refusal must penalize the refusing validator"
        );
    }

    /// A timeout is recorded the same way: a peer that never answers is a
    /// refusal of the same settlement, so it is penalized too. Here the round
    /// still ERRORS (the only peer is silent), but the penalty must land even
    /// on the failure path — that is the whole point of the feedback: a
    /// permanently-silent blocker is charged for every round it blocks.
    #[tokio::test]
    async fn records_a_timeout_as_a_reputation_failure() {
        let leader = Keypair::new();
        let blocker_kp = Keypair::new();
        let blocker = NodeId(vec![1]);
        let tracker = registered_tracker(&[blocker.clone()]).await;
        let before = tracker.get_reputation(&blocker).await.unwrap();

        let quorum_wallets = vec![leader.pubkey(), blocker_kp.pubkey()];
        let peers = vec![(blocker_kp.pubkey(), blocker.clone())];
        let result = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            transact_params(),
            quorum_wallets,
            &peers,
            2,
            Some(&tracker),
            |_peer, _request| async move { None },
        )
        .await;
        assert!(result.is_err(), "an unanswered peer still blocks the quorum");
        let after = tracker.get_reputation(&blocker).await.unwrap();
        assert_eq!(
            after,
            before - crate::consensus::reputation::REPUTATION_DECREASE_FAILURE,
            "a co-sign timeout must penalize the silent validator"
        );
    }

    /// A signer is rewarded, and — the production caller's pruning contract
    /// (#1788) — a message whose signer set is pruned to the threshold
    /// assembles when exactly that set signs.
    #[tokio::test]
    async fn records_a_signer_as_a_reputation_success() {
        let leader = Keypair::new();
        let p1 = Keypair::new();
        let p2 = Keypair::new();
        let n1 = NodeId(vec![1]);
        let n2 = NodeId(vec![2]);
        let tracker = registered_tracker(&[n1.clone(), n2.clone()]).await;
        let rep1 = tracker.get_reputation(&n1).await.unwrap();
        let rep2 = tracker.get_reputation(&n2).await.unwrap();

        // The production caller prunes the message's signer set to the
        // threshold before the round (#1788) — a message with `n` required
        // signers cannot be submitted with fewer. Mirror that here: 2-of-3,
        // so the message carries leader + n1 only, and n2 is never even a
        // candidate — its silence is structurally unchargeable.
        let quorum_wallets = vec![leader.pubkey(), p1.pubkey()];
        let peers = vec![(p1.pubkey(), n1.clone())];
        let tx = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            transact_params(),
            quorum_wallets,
            &peers,
            2,
            Some(&tracker),
            |peer, request| {
                let p1 = &p1;
                async move {
                    assert_eq!(peer, NodeId(vec![1]));
                    Some(honest_response(p1, &request))
                }
            },
        )
        .await
        .expect("the round must assemble");
        assert!(tx.verify().is_ok());
        assert_eq!(
            tx.signatures.len(),
            2,
            "the pruned 2-of-3 transaction carries exactly the signers it asked"
        );

        // n1 signed; it is rewarded.
        let rep1_after = tracker.get_reputation(&n1).await.unwrap();
        assert!(
            rep1_after > rep1,
            "a co-signing validator must earn reputation: {rep1} -> {rep1_after}"
        );
        // n2 was never asked — the pruned round does not include it — so its
        // silence must NOT be charged as a refusal.
        let rep2_after = tracker.get_reputation(&n2).await.unwrap();
        assert_eq!(
            rep2_after, rep2,
            "an unasked peer must not be penalized for silence"
        );
    }
}
