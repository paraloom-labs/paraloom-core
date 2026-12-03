//! Leader-side co-signing round orchestration (#260).
//!
//! When this node reaches a transact quorum it is the settling node — the round
//! leader. [`run_cosign_round`] turns an approved settlement into a fully
//! co-signed transaction: it selects a signer subset from the approving
//! validators, rebuilds the settlement [`Message`] listing exactly that subset
//! — so every listed wallet is a required signer and every required signer has
//! signed — collects their signatures in parallel, and assembles them into one
//! transaction that satisfies the on-chain validator quorum.
//!
//! The previous behaviour demanded a signature from EVERY approving voter: one
//! offline or declining peer stalled an otherwise-quorum-approved settlement
//! indefinitely, and the gather was sequential, so slow peers also pushed the
//! round toward blockhash expiry. The subset design fixes the liveness bug —
//! only a quorum-sized set must sign — while the on-chain
//! `quorum::verify_validator_quorum` already accepts any signing subset whose
//! summed stake clears `floor(2*eligible_stake/3)+1`, so no program change is
//! needed. [`CosignQuorum`] carries that stake-weighted requirement so the
//! subset is chosen to clear the on-chain gate by construction.
//!
//! The network send is injected so the orchestration is unit-testable without a
//! swarm; the live caller wires it to `NetworkManager::send_cosign_request`.

use crate::bridge::solana::{
    assemble_transaction, build_settlement_message, cosign_assembly::signature_is_valid,
    CoSignPayload, SettlementParams, MAX_QUORUM_COSIGNERS,
};
use crate::bridge::{BridgeError, Result};
use crate::network::{CoSignRequest, CoSignResponse, SettlementKind};
use crate::types::NodeId;
use futures::prelude::*;
use solana_sdk::{
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};
use std::collections::{HashMap, HashSet};
use std::future::Future;

/// How many co-signatures a settlement needs, expressed the way the on-chain
/// program counts them.
///
/// `verify_validator_quorum` sums the stake of each distinct registered,
/// active validator that signed and requires `floor(2*eligible_stake/3)+1`,
/// where `eligible_stake` already excludes the settlement authority (the
/// leader). Mirroring that here means a round that reaches quorum off-chain
/// produces a transaction the program will accept: a head count can declare a
/// quorum whose members hold less stake than the chain demands (#611), while
/// demanding every voter lets one unresponsive peer stall settlement even
/// when the rest would clear the gate.
#[derive(Clone, Debug, Default)]
pub struct CosignQuorum {
    /// Summed stake the collected co-signers must reach, or `None` when no
    /// on-chain stake snapshot is available. In that fallback every remaining
    /// candidate must sign on each attempt — used only by unconfigured nodes
    /// and tests that never submit on-chain, where the on-chain stake gate
    /// cannot be mirrored anyway.
    pub stake_threshold: Option<u64>,
    /// On-chain stake per candidate wallet. Wallets absent from the map count
    /// as 0 stake, exactly as the program counts only registered, active
    /// `ValidatorAccount` PDAs.
    pub stakes: HashMap<Pubkey, u64>,
}

/// A candidate co-signer: its advertised settlement wallet and the libp2p
/// node to send co-sign requests to. "Willing" is only known once it actually
/// signs an attempt; until then every candidate is eligible for selection.
#[derive(Clone)]
struct WillingSigner {
    wallet: Pubkey,
    node: NodeId,
}

impl WillingSigner {
    fn stake(&self, quorum: &CosignQuorum) -> u64 {
        quorum.stakes.get(&self.wallet).copied().unwrap_or(0)
    }
}

/// How many co-sign requests are in flight at once. Each attempt fans out
/// over its selected signer set; bounding the width keeps a large validator
/// set from opening an unbounded number of libp2p streams while still
/// finishing well inside the blockhash window that the old sequential
/// 10 s-per-peer gather could blow through.
const COSIGN_ROUND_CONCURRENCY: usize = 8;

/// Cap on assembly attempts. Each failed attempt removes at least one
/// candidate, so the loop also terminates naturally; the cap bounds latency —
/// each attempt can cost one co-signature per selected peer against the
/// per-nullifier co-sign budget (#593), so it stays small.
const MAX_ASSEMBLY_ATTEMPTS: usize = 3;

/// Pick the signer set for one assembly attempt from the remaining candidates.
///
/// Stake mode: the highest-stake remaining candidates whose summed stake
/// reaches the threshold — the fewest signatures that still clears the
/// on-chain gate, so each additional required signer is one fewer way for the
/// round to fail. Peers with 0 stake are never selected: their signature
/// cannot count toward `verify_validator_quorum` anyway. Fallback mode (no
/// stake snapshot): every remaining candidate, preserving the previous
/// all-candidates semantics minus the peers that already declined.
///
/// Returns `None` when the remaining candidates cannot satisfy the quorum at
/// all, so the caller fails fast instead of collecting signatures the chain
/// would reject.
fn select_signers(
    remaining: &[WillingSigner],
    quorum: &CosignQuorum,
) -> Option<Vec<WillingSigner>> {
    match quorum.stake_threshold {
        Some(threshold) => {
            let mut ordered: Vec<WillingSigner> = remaining
                .iter()
                .filter(|w| w.stake(quorum) > 0)
                .cloned()
                .collect();
            ordered.sort_by(|a, b| b.stake(quorum).cmp(&a.stake(quorum)));
            let mut selected = Vec::new();
            let mut stake = 0u64;
            for w in ordered {
                if stake >= threshold {
                    break;
                }
                stake = stake.saturating_add(w.stake(quorum));
                selected.push(w);
            }
            if stake >= threshold && !selected.is_empty() {
                Some(selected)
            } else {
                None
            }
        }
        None => (!remaining.is_empty()).then(|| remaining.to_vec()),
    }
}

/// Extract and verify a co-sign response for `expected_wallet` over
/// `message_bytes`. Returns the raw signature on success.
fn verified_signature(
    response: Option<CoSignResponse>,
    expected_wallet: &Pubkey,
    message_bytes: &[u8],
) -> Option<Vec<u8>> {
    let response = response?;
    let sig = response.signature?;
    let responder = response.wallet_pubkey.parse::<Pubkey>().ok()?;
    if responder != *expected_wallet {
        return None;
    }
    if !signature_is_valid(expected_wallet, &sig, message_bytes) {
        log::warn!("co-sign signature from {expected_wallet} did not verify; ignoring");
        return None;
    }
    Some(sig)
}

/// Run the leader-side co-signing round and return the assembled, fully-signed
/// settlement transaction (#260).
///
/// - `leader` is this node's settlement keypair; it is the fee payer and the
///   settlement authority (its stake never counts toward the on-chain quorum,
///   and it is always a required signer of the message it assembles).
/// - `peers` are the other approving validators to request signatures from,
///   paired with the libp2p node to send to.
/// - `quorum` is the stake-weighted (or fallback head-count) requirement the
///   collected signatures must satisfy; see [`CosignQuorum`].
/// - `send` performs one co-sign request, yielding the peer's response or
///   `None` on decline/timeout.
///
/// Each attempt selects a signer subset from the candidates that have not
/// declined, rebuilds the settlement message listing exactly that subset — so
/// every listed wallet is a required signer and every required signer has
/// signed — and collects signatures in parallel. A selected peer that fails to
/// sign is dropped and the next attempt re-selects from the rest; peers that
/// were never selected stay eligible, so a single offline or declining voter
/// no longer stalls an otherwise-quorum-approved settlement.
///
/// Errors if no willing subset can satisfy the quorum, or the assembled
/// transaction fails to verify.
#[allow(clippy::too_many_arguments)]
pub async fn run_cosign_round<S, Fut>(
    leader: &Keypair,
    program_id: Pubkey,
    bridge_vault: Pubkey,
    blockhash: [u8; 32],
    request_id: &str,
    kind: SettlementKind,
    params: &SettlementParams,
    peers: &[(Pubkey, NodeId)],
    quorum: &CosignQuorum,
    send: S,
) -> Result<Transaction>
where
    S: Fn(NodeId, CoSignRequest) -> Fut,
    Fut: Future<Output = Option<CoSignResponse>>,
{
    let leader_wallet = leader.pubkey();

    // Candidate co-signer wallets bound into every payload: the leader first,
    // then each peer's advertised settlement wallet, deduplicated. Capped so
    // the message always builds under MAX_QUORUM_COSIGNERS; when stake data is
    // available the highest-stake peers are kept.
    let mut candidates: Vec<(Pubkey, NodeId)> = Vec::new();
    {
        let mut seen = HashSet::new();
        seen.insert(leader_wallet);
        for (wallet, node) in peers {
            if seen.insert(*wallet) {
                candidates.push((*wallet, node.clone()));
            }
        }
    }
    if candidates.len() + 1 > MAX_QUORUM_COSIGNERS {
        candidates.sort_by(|a, b| {
            let sa = quorum.stakes.get(&a.0).copied().unwrap_or(0);
            let sb = quorum.stakes.get(&b.0).copied().unwrap_or(0);
            sb.cmp(&sa)
        });
        candidates.truncate(MAX_QUORUM_COSIGNERS - 1);
    }

    let mut remaining: Vec<WillingSigner> = candidates
        .into_iter()
        .map(|(wallet, node)| WillingSigner { wallet, node })
        .collect();

    for _ in 0..MAX_ASSEMBLY_ATTEMPTS {
        let Some(selected) = select_signers(&remaining, quorum) else {
            break;
        };

        let signer_wallets: Vec<Pubkey> = std::iter::once(leader_wallet)
            .chain(selected.iter().map(|w| w.wallet))
            .collect();
        let payload = CoSignPayload {
            program_id: program_id.to_bytes(),
            authority: leader_wallet.to_bytes(),
            bridge_vault: bridge_vault.to_bytes(),
            blockhash,
            quorum_validators: signer_wallets.iter().map(|p| p.to_bytes()).collect(),
            params: params.clone(),
        };
        let message = build_settlement_message(&payload)?;
        let message_bytes = message.serialize();
        let own_sig = leader.sign_message(&message_bytes).as_ref().to_vec();
        let request = CoSignRequest {
            request_id: request_id.to_string(),
            kind,
            message: payload.to_bytes()?,
        };

        let responses = futures::stream::iter(selected.iter().cloned())
            .map(|w| {
                let send = &send;
                let request = request.clone();
                let message_bytes = message_bytes.clone();
                async move {
                    let response = send(w.node.clone(), request).await;
                    let sig = verified_signature(response, &w.wallet, &message_bytes)?;
                    Some((w.wallet, sig))
                }
            })
            .buffer_unordered(COSIGN_ROUND_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;

        let mut signatures: HashMap<Pubkey, Vec<u8>> = HashMap::new();
        signatures.insert(leader_wallet, own_sig);
        let mut signed_wallets = HashSet::new();
        for r in responses.into_iter().flatten() {
            signed_wallets.insert(r.0);
            signatures.insert(r.0, r.1);
        }

        let missing: Vec<Pubkey> = selected
            .iter()
            .map(|w| w.wallet)
            .filter(|w| !signed_wallets.contains(w))
            .collect();
        if missing.is_empty() {
            return assemble_transaction(message, &signatures);
        }

        log::warn!(
            "co-sign round for {request_id}: {}/{} selected signer(s) declined; retrying with the rest",
            missing.len(),
            selected.len()
        );
        // Drop only the selected peers that declined; peers that were never
        // selected stay eligible for the next attempt's re-selection.
        remaining.retain(|w| {
            !selected
                .iter()
                .any(|s| s.wallet == w.wallet && !signed_wallets.contains(&w.wallet))
        });
        if remaining.is_empty() {
            break;
        }
    }

    Err(BridgeError::Serialization(format!(
        "co-sign quorum not reached for {request_id}"
    )))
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

    fn peers_of(kps: &[Keypair]) -> Vec<(Pubkey, NodeId)> {
        kps.iter()
            .enumerate()
            .map(|(i, kp)| (kp.pubkey(), NodeId(vec![i as u8 + 1])))
            .collect()
    }

    fn send_to(
        kps: &[Keypair],
    ) -> impl Fn(NodeId, CoSignRequest) -> std::future::Ready<Option<CoSignResponse>> + '_ {
        move |peer, request| {
            let idx = peer.0[0] as usize - 1;
            std::future::ready(Some(honest_response(&kps[idx], &request)))
        }
    }

    #[tokio::test]
    async fn assembles_a_fully_co_signed_transaction() {
        let leader = Keypair::new();
        let peers_kp = [Keypair::new(), Keypair::new()];
        let peers = peers_of(&peers_kp);

        // Fallback quorum (no stake snapshot): every willing peer must sign.
        let tx = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            &transact_params(),
            &peers,
            &CosignQuorum::default(),
            send_to(&peers_kp),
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
    async fn a_declining_peer_no_longer_blocks_the_settlement() {
        let leader = Keypair::new();
        let p1 = Keypair::new();
        let p2 = Keypair::new();
        let peers = vec![
            (p1.pubkey(), NodeId(vec![1])),
            (p2.pubkey(), NodeId(vec![2])),
        ];

        // p1 never signs, so the first attempt misses it; the round retries
        // with just p2 — the settlement completes instead of stalling.
        let tx = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            &transact_params(),
            &peers,
            &CosignQuorum::default(),
            |peer, request| {
                let p2 = &p2;
                async move {
                    if peer == NodeId(vec![1]) {
                        None
                    } else {
                        Some(honest_response(p2, &request))
                    }
                }
            },
        )
        .await
        .expect("the remaining willing peer must still settle the round");

        assert!(tx.verify().is_ok());
        assert_eq!(tx.signatures.len(), 2, "leader plus the willing co-signer");
    }

    #[tokio::test]
    async fn errors_when_no_peer_is_willing() {
        let leader = Keypair::new();
        let p1 = Keypair::new();
        let peers = vec![(p1.pubkey(), NodeId(vec![1]))];

        let result = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            &transact_params(),
            &peers,
            &CosignQuorum::default(),
            |_peer, _request| async move { None },
        )
        .await;

        assert!(result.is_err(), "an unmet quorum must error, not submit");
    }

    #[tokio::test]
    async fn stake_mode_selects_only_the_signers_needed_for_the_threshold() {
        let leader = Keypair::new();
        // Three willing peers with stakes 60 / 30 / 10; threshold 50 is cleared
        // by the 60-stake peer alone, so the final message must list only it.
        let kps = [Keypair::new(), Keypair::new(), Keypair::new()];
        let peers = peers_of(&kps);
        let mut stakes = HashMap::new();
        stakes.insert(kps[0].pubkey(), 60u64);
        stakes.insert(kps[1].pubkey(), 30u64);
        stakes.insert(kps[2].pubkey(), 10u64);
        let quorum = CosignQuorum {
            stake_threshold: Some(50),
            stakes,
        };

        let tx = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            &transact_params(),
            &peers,
            &quorum,
            send_to(&kps),
        )
        .await
        .expect("round completes");

        assert!(tx.verify().is_ok());
        assert_eq!(
            tx.signatures.len(),
            2,
            "leader plus only the highest-stake co-signer the threshold needs"
        );
    }

    #[tokio::test]
    async fn stake_mode_falls_back_to_the_next_subset_when_a_signer_declines() {
        let leader = Keypair::new();
        let kps = [Keypair::new(), Keypair::new(), Keypair::new()];
        let peers = peers_of(&kps);
        // Threshold 70: the greedy pick is 60 + 50 = 110. The 60-stake peer
        // declines every request, so the round must re-select 50 + 30 = 80,
        // which still clears the gate.
        let mut stakes = HashMap::new();
        stakes.insert(kps[0].pubkey(), 60u64);
        stakes.insert(kps[1].pubkey(), 50u64);
        stakes.insert(kps[2].pubkey(), 30u64);
        let quorum = CosignQuorum {
            stake_threshold: Some(70),
            stakes,
        };

        let tx = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            &transact_params(),
            &peers,
            &quorum,
            |peer, request| {
                let kps = &kps;
                async move {
                    let idx = peer.0[0] as usize - 1;
                    if idx == 0 {
                        return None; // the highest-stake peer is offline
                    }
                    Some(honest_response(&kps[idx], &request))
                }
            },
        )
        .await
        .expect("a quorum-sized willing subset must still settle");

        assert!(tx.verify().is_ok());
        assert_eq!(
            tx.signatures.len(),
            3,
            "leader plus the two remaining co-signers"
        );
    }

    #[tokio::test]
    async fn stake_mode_errors_when_willing_stake_cannot_reach_the_threshold() {
        let leader = Keypair::new();
        let kps = [Keypair::new(), Keypair::new()];
        let peers = peers_of(&kps);
        let mut stakes = HashMap::new();
        stakes.insert(kps[0].pubkey(), 10u64);
        stakes.insert(kps[1].pubkey(), 10u64);
        let quorum = CosignQuorum {
            stake_threshold: Some(70),
            stakes,
        };

        let result = run_cosign_round(
            &leader,
            Pubkey::new_from_array([1u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
            [4u8; 32],
            "req-1",
            SettlementKind::Transact,
            &transact_params(),
            &peers,
            &quorum,
            send_to(&kps),
        )
        .await;

        assert!(
            result.is_err(),
            "insufficient willing stake must error, not submit"
        );
    }
}
