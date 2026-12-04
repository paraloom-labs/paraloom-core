//! End-to-end on-chain test for the v3 unified `transact` instruction (#350).
//!
//! Flow: initialize → init merkle tree → init validator registry → register
//! validator → fund the vault → `deposit_note` (recreates the fixture's spent
//! input note at leaf 0, so the on-chain tree reaches `FIXTURE_ROOT`) →
//! `transact` (spends that note, withdraws `|ext_amount|` net of the fee to the
//! fixed recipient, records both nullifiers, appends both output commitments).
//!
//! The `deposit_note` → `FIXTURE_ROOT` assertion is the load-bearing check that
//! the on-chain incremental tree (`solana_poseidon`) computes bit-identical
//! roots to the host circuit (`light_poseidon`) the proof was built against —
//! if the two Poseidon implementations disagreed, no v3 proof would verify.
//!
//! A second test (`transact_deposit_keeps_note_opening_private`, #1774)
//! settles a private deposit through `transact` itself (`ext_amount > 0`,
//! two dummy inputs, outputs summing to the deposit): the vault gains the
//! deposit, the two output commitments land as leaves 0 and 1, and the
//! instruction data carries none of the new notes' openings — unlike
//! `deposit_note`, which publishes `pubkey`/`blinding` in cleartext.
//!
//! Settlement is quorum-gated exactly like `withdraw` (#260). Because the
//! settling authority is excluded from its own quorum tally, an INDEPENDENT
//! registered validator (`cosigner`) must co-sign the `transact` as a
//! (wallet, PDA) pair in `remaining_accounts`; the transaction is signed by
//! both the authority and that cosigner.

use anchor_lang::prelude::*;
use anchor_lang::{InstructionData, ToAccountMetas};
use paraloom_program::merkle_tree::{IncrementalMerkleTree, TREE_DEPTH, ZERO_HASHES};
use paraloom_program::transact_fixture_data as fx;
use paraloom_program::{accounts, instruction, BridgeState, NullifierAccount, ValidatorAccount};
use solana_program_test::{processor, tokio, ProgramTest};
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    signature::{Keypair, Signer},
    transaction::Transaction,
};

/// Lamports the recipient is pre-funded with. The fixture withdraws only 500
/// lamports (units, not SOL), which is below the rent-exempt minimum, so a
/// brand-new recipient account could not be created by the payout alone; the
/// on-chain logic is identical for a mainnet-scale amount.
const RECIPIENT_PREFUND: u64 = 1_000_000_000;

mod common;
use common::{add_program_data, add_stake_mint, add_token_account, entry};

const MIN_VALIDATOR_STAKE: u64 = 1_000_000_000;

/// The 256-byte alt_bn128 wire proof from the fixture.
fn fixture_proof() -> Vec<u8> {
    let mut p = Vec::with_capacity(256);
    p.extend_from_slice(&fx::FIXTURE_PROOF_A);
    p.extend_from_slice(&fx::FIXTURE_PROOF_B);
    p.extend_from_slice(&fx::FIXTURE_PROOF_C);
    p
}

async fn send(
    banks_client: &mut solana_program_test::BanksClient,
    recent_blockhash: anchor_lang::solana_program::hash::Hash,
    signer: &Keypair,
    ix: Instruction,
) {
    let mut tx = Transaction::new_with_payer(&[ix], Some(&signer.pubkey()));
    tx.sign(&[signer], recent_blockhash);
    banks_client.process_transaction(tx).await.unwrap();
}

/// Shared on-chain setup for the `transact` e2e tests (#350, #1774):
/// initialize the bridge, the empty Merkle tree, the validator registry and
/// the quorum (settling authority + independent cosigner), open the deposit
/// cap, and fund the vault with 2 SOL. Returns the PDAs/keypairs plus the
/// banks client, payer and blockhash; the deposit/spend under test stays in
/// each test.
struct Setup {
    program_id: Pubkey,
    program_data_pda: Pubkey,
    upgrade_authority: Keypair,
    cosigner: Keypair,
    state_pda: Pubkey,
    vault_pda: Pubkey,
    tree_pda: Pubkey,
    registry_pda: Pubkey,
    validator_pda: Pubkey,
    cosigner_pda: Pubkey,
    recipient: Pubkey,
}

async fn setup() -> (
    Setup,
    solana_program_test::BanksClient,
    Keypair,
    solana_sdk::hash::Hash,
) {
    let program_id = paraloom_program::ID;
    let mut pt = ProgramTest::new("paraloom_program", program_id, processor!(entry));
    let (program_data_pda, upgrade_authority) = add_program_data(&mut pt, program_id);

    // Pre-fund the fixed recipient above the rent-exempt minimum so the tiny
    // 500-lamport payout credits an existing account rather than trying to
    // create one below rent.
    let recipient = Pubkey::new_from_array(fx::FIXTURE_RECIPIENT);
    pt.add_account(
        recipient,
        Account {
            lamports: RECIPIENT_PREFUND,
            data: vec![],
            owner: solana_sdk::system_program::ID,
            executable: false,
            rent_epoch: 0,
        },
    );

    // An independent validator that co-signs the quorum. The settling authority
    // is excluded from its own tally, so a second, unrelated validator is what
    // actually satisfies the quorum. Created before `start` so its token-stake
    // account can be baked into genesis alongside the authority's.
    let cosigner = Keypair::new();
    let stake_mint = add_stake_mint(&mut pt, Pubkey::new_unique());
    let authority_token = add_token_account(
        &mut pt,
        stake_mint,
        upgrade_authority.pubkey(),
        common::TEST_TOKEN_FUND,
    );
    let cosigner_token = add_token_account(
        &mut pt,
        stake_mint,
        cosigner.pubkey(),
        common::TEST_TOKEN_FUND,
    );
    let (mut banks_client, payer, recent_blockhash) = pt.start().await;

    let (state_pda, _) = Pubkey::find_program_address(&[b"bridge_state"], &program_id);
    let (vault_pda, _) = Pubkey::find_program_address(&[b"bridge_vault"], &program_id);
    let (tree_pda, _) = Pubkey::find_program_address(&[b"merkle_tree"], &program_id);
    let (registry_pda, _) = Pubkey::find_program_address(&[b"validator_registry"], &program_id);
    let (validator_pda, _) = Pubkey::find_program_address(
        &[b"validator", upgrade_authority.pubkey().as_ref()],
        &program_id,
    );
    let (cosigner_pda, _) =
        Pubkey::find_program_address(&[b"validator", cosigner.pubkey().as_ref()], &program_id);
    // 1. initialize the bridge state. `initial_merkle_root` is the v2 legacy
    //    root and is irrelevant to `transact`, which uses the tree account.
    send(
        &mut banks_client,
        recent_blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::Initialize {
                program_version: 1,
                initial_merkle_root: [0u8; 32],
            }
            .data(),
            accounts: accounts::Initialize {
                bridge_state: state_pda,
                authority: upgrade_authority.pubkey(),
                program_data: program_data_pda,
                system_program: solana_sdk::system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;

    // 2. initialize the on-chain incremental tree (empty).
    send(
        &mut banks_client,
        recent_blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::InitializeMerkleTree {}.data(),
            accounts: accounts::InitializeMerkleTree {
                merkle_tree: tree_pda,
                authority: upgrade_authority.pubkey(),
                program_data: program_data_pda,
                system_program: solana_sdk::system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;

    // 3. initialize the validator registry (upgrade-authority gated).
    send(
        &mut banks_client,
        recent_blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::InitializeValidatorRegistry {}.data(),
            accounts: accounts::InitializeValidatorRegistry {
                stake_mint,
                stake_token_vault: Pubkey::find_program_address(
                    &[b"stake_token_vault"],
                    &program_id,
                )
                .0,
                stake_vault_authority: Pubkey::find_program_address(
                    &[b"stake_vault_authority"],
                    &program_id,
                )
                .0,
                token_program: spl_token::id(),
                rent: solana_sdk::sysvar::rent::ID,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
                program_data: program_data_pda,
                system_program: solana_sdk::system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;

    // 3b. open the deposit cap so step 6's `deposit_note` is not rejected by the
    //     TVL cap (`initialize` leaves it at 0). The vault is pre-funded with
    //     2 SOL in step 5 before that deposit, so use an unbounded cap here —
    //     this test exercises settlement, not the cap. Cold-authority signed.
    send(
        &mut banks_client,
        recent_blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::SetDepositCap { new_cap: u64::MAX }.data(),
            accounts: accounts::SetDepositCap {
                bridge_state: state_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
            }
            .to_account_metas(None),
        },
    )
    .await;

    // 4. register the settling authority as a validator (stakes 1 SOL).
    send(
        &mut banks_client,
        recent_blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::RegisterValidator {
                token_stake_amount: paraloom_program::RECOMMENDED_MIN_TOKEN_STAKE,
                stake_amount: MIN_VALIDATOR_STAKE,
            }
            .data(),
            accounts: accounts::RegisterValidator {
                stake_mint,
                validator_account: validator_pda,
                validator_token_account: authority_token,
                stake_token_vault: Pubkey::find_program_address(
                    &[b"stake_token_vault"],
                    &program_id,
                )
                .0,
                token_program: spl_token::id(),
                validator_registry: registry_pda,
                validator: upgrade_authority.pubkey(),
                system_program: solana_sdk::system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;

    // 4b. register an INDEPENDENT validator that will co-sign the quorum. Fund it
    //     from the payer (stake + fees), then self-register it (RegisterValidator
    //     is permissionless — the validator signs for itself). This raises
    //     total_active_stake to 2 SOL; with the authority's 1 SOL excluded, the
    //     eligible stake is 1 SOL and the cosigner's 1 SOL clears the threshold.
    send(
        &mut banks_client,
        recent_blockhash,
        &payer,
        solana_sdk::system_instruction::transfer(
            &payer.pubkey(),
            &cosigner.pubkey(),
            MIN_VALIDATOR_STAKE + 100_000_000,
        ),
    )
    .await;
    send(
        &mut banks_client,
        recent_blockhash,
        &cosigner,
        Instruction {
            program_id,
            data: instruction::RegisterValidator {
                token_stake_amount: paraloom_program::RECOMMENDED_MIN_TOKEN_STAKE,
                stake_amount: MIN_VALIDATOR_STAKE,
            }
            .data(),
            accounts: accounts::RegisterValidator {
                stake_mint,
                validator_account: cosigner_pda,
                validator_token_account: cosigner_token,
                stake_token_vault: Pubkey::find_program_address(
                    &[b"stake_token_vault"],
                    &program_id,
                )
                .0,
                token_program: spl_token::id(),
                validator_registry: registry_pda,
                validator: cosigner.pubkey(),
                system_program: solana_sdk::system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;

    // 5. fund the vault with 2 SOL so it stays comfortably above rent after the
    //    withdrawal. The vault is a program-owned `SystemAccount`, so a plain
    //    system transfer tops it up; the v3 tree is untouched (funding is not a
    //    note-creating deposit).
    send(
        &mut banks_client,
        recent_blockhash,
        &payer,
        solana_sdk::system_instruction::transfer(&payer.pubkey(), &vault_pda, 2_000_000_000),
    )
    .await;

    (
        Setup {
            program_id,
            program_data_pda,
            upgrade_authority,
            cosigner,
            state_pda,
            vault_pda,
            tree_pda,
            registry_pda,
            validator_pda,
            cosigner_pda,
            recipient,
        },
        banks_client,
        payer,
        recent_blockhash,
    )
}

#[tokio::test]
async fn transact_spends_deposited_note_and_withdraws_net_of_fee() {
    let (
        Setup {
            program_id,
            upgrade_authority,
            cosigner,
            state_pda,
            vault_pda,
            tree_pda,
            registry_pda,
            validator_pda,
            cosigner_pda,
            recipient,
            ..
        },
        mut banks_client,
        payer,
        recent_blockhash,
    ) = setup().await;

    let (nf0_pda, _) =
        Pubkey::find_program_address(&[b"nullifier", &fx::FIXTURE_NULLIFIER_0], &program_id);
    let (nf1_pda, _) =
        Pubkey::find_program_address(&[b"nullifier", &fx::FIXTURE_NULLIFIER_1], &program_id);

    // 6. deposit_note the fixture's input note — this appends commitment c0 at
    //    leaf 0, so the on-chain tree root becomes exactly `FIXTURE_ROOT`.
    send(
        &mut banks_client,
        recent_blockhash,
        &payer,
        Instruction {
            program_id,
            data: instruction::DepositNote {
                amount: fx::FIXTURE_DEPOSIT_AMOUNT,
                pubkey: fx::FIXTURE_DEPOSIT_PUBKEY,
                blinding: fx::FIXTURE_DEPOSIT_BLINDING,
            }
            .data(),
            accounts: accounts::DepositNote {
                bridge_state: state_pda,
                bridge_vault: vault_pda,
                merkle_tree: tree_pda,
                depositor: payer.pubkey(),
                system_program: solana_sdk::system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;

    // The load-bearing cross-check: the on-chain tree computed the same root the
    // proof was built against. If Poseidon disagreed, this would fail here
    // rather than as an opaque "invalid proof" inside `transact`.
    let tree_raw = banks_client.get_account(tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.next_index, 1, "one note deposited");
    assert_eq!(
        tree.root,
        fx::FIXTURE_ROOT,
        "on-chain tree root must equal the host circuit root the proof proves"
    );
    assert_ne!(tree.root, ZERO_HASHES[TREE_DEPTH]);

    // 7. transact — spend the note, withdraw 500 (net of the 25 bps fee) to the
    //    recipient, record both nullifiers, append both output commitments.
    //    The authority is excluded from its own quorum, so the independent
    //    `cosigner` supplies the (wallet, PDA) pair that satisfies it; the tx is
    //    signed by both the authority (fee payer) and the cosigner.
    let transact_ix = Instruction {
        program_id,
        data: instruction::Transact {
            nullifiers: [fx::FIXTURE_NULLIFIER_0, fx::FIXTURE_NULLIFIER_1],
            output_commitments: [fx::FIXTURE_COMMITMENT_0, fx::FIXTURE_COMMITMENT_1],
            root: fx::FIXTURE_ROOT,
            ext_amount: fx::FIXTURE_EXT_AMOUNT,
            proof: fixture_proof(),
        }
        .data(),
        accounts: {
            let mut metas = accounts::Transact {
                bridge_state: state_pda,
                merkle_tree: tree_pda,
                bridge_vault: vault_pda,
                nullifier_account_0: nf0_pda,
                nullifier_account_1: nf1_pda,
                recipient,
                validator_account: validator_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
                system_program: solana_sdk::system_program::ID,
                // Withdrawal (`ext_amount < 0`): no deposit funder.
                depositor: None,
            }
            .to_account_metas(None);
            // Quorum co-signer (#260): an INDEPENDENT registered validator,
            // co-signing as a (wallet, PDA) pair. The authority's own pair is
            // not needed — it is skipped in the tally.
            metas.push(AccountMeta::new_readonly(cosigner.pubkey(), true));
            metas.push(AccountMeta::new_readonly(cosigner_pda, false));
            metas
        },
    };
    let transact_tx = Transaction::new_signed_with_payer(
        &[transact_ix],
        Some(&upgrade_authority.pubkey()),
        &[&upgrade_authority, &cosigner],
        recent_blockhash,
    );
    banks_client.process_transaction(transact_tx).await.unwrap();

    // The withdrawn amount is |ext_amount| = 500; fee = 500 * 25 / 10000 = 1.
    let gross = fx::FIXTURE_EXT_AMOUNT.unsigned_abs();
    let fee = gross * 25 / 10_000;
    let payout = gross - fee;

    // Recipient balance increased by the payout net of the fee.
    let recipient_acc = banks_client
        .get_account(recipient)
        .await
        .unwrap()
        .expect("recipient funded by transact");
    assert_eq!(
        recipient_acc.lamports,
        RECIPIENT_PREFUND + payout,
        "recipient gains |ext| - fee"
    );

    // The fee landed in the settling validator's pending_rewards.
    let val_raw = banks_client
        .get_account(validator_pda)
        .await
        .unwrap()
        .unwrap();
    let val = ValidatorAccount::try_deserialize(&mut val_raw.data.as_slice()).unwrap();
    assert_eq!(val.pending_rewards, fee);
    assert_eq!(val.successful_verifications, 1);
    // The paired total is now maintained alongside successes (was dead).
    assert_eq!(val.total_tasks_verified, 1);

    // Both input nullifiers were recorded (double-spend defense).
    for (pda, expected) in [
        (nf0_pda, fx::FIXTURE_NULLIFIER_0),
        (nf1_pda, fx::FIXTURE_NULLIFIER_1),
    ] {
        let raw = banks_client
            .get_account(pda)
            .await
            .unwrap()
            .expect("nullifier PDA must exist after transact");
        let nul = NullifierAccount::try_deserialize(&mut raw.data.as_slice()).unwrap();
        assert_eq!(nul.nullifier, expected);
        assert_eq!(nul.withdrawal_id, 1);
    }

    // Both output commitments were appended: leaf 0 (deposit) + 2 outputs = 3.
    let tree_raw = banks_client.get_account(tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.next_index, 3, "two output commitments appended");
    // The pre-append root the proof cited is still in the ring buffer.
    assert!(tree.is_known_root(fx::FIXTURE_ROOT));

    let state_raw = banks_client.get_account(state_pda).await.unwrap().unwrap();
    let state = BridgeState::try_deserialize(&mut state_raw.data.as_slice()).unwrap();
    assert_eq!(state.withdrawal_count, 1);
    // Withdrawal volume is now tracked (gross = |ext_amount|, was stuck at 0).
    assert_eq!(state.total_withdrawn, gross);
}

/// The 256-byte alt_bn128 wire proof for the deposit fixture.
fn deposit_proof() -> Vec<u8> {
    let mut p = Vec::with_capacity(256);
    p.extend_from_slice(&fx::DEPOSIT_PROOF_A);
    p.extend_from_slice(&fx::DEPOSIT_PROOF_B);
    p.extend_from_slice(&fx::DEPOSIT_PROOF_C);
    p
}

#[tokio::test]
async fn transact_deposit_keeps_note_opening_private() {
    let (
        Setup {
            program_id,
            upgrade_authority,
            cosigner,
            state_pda,
            vault_pda,
            tree_pda,
            registry_pda,
            validator_pda,
            cosigner_pda,
            recipient,
            ..
        },
        mut banks_client,
        payer,
        recent_blockhash,
    ) = setup().await;

    let (nf0_pda, _) =
        Pubkey::find_program_address(&[b"nullifier", &fx::DEPOSIT_NULLIFIER_0], &program_id);
    let (nf1_pda, _) =
        Pubkey::find_program_address(&[b"nullifier", &fx::DEPOSIT_NULLIFIER_1], &program_id);

    // The deposit: two zero-amount dummy inputs, two outputs summing to
    // `DEPOSIT_EXT_AMOUNT` (+1000), proven against the empty-tree root. The
    // instruction data must carry the output commitments — and none of the
    // output notes' openings. That is the whole fix: `deposit_note` publishes
    // `pubkey`/`blinding` in cleartext (`data[16..48]`), this path does not.
    let ix_data = instruction::Transact {
        nullifiers: [fx::DEPOSIT_NULLIFIER_0, fx::DEPOSIT_NULLIFIER_1],
        output_commitments: [fx::DEPOSIT_COMMITMENT_0, fx::DEPOSIT_COMMITMENT_1],
        root: fx::DEPOSIT_ROOT,
        ext_amount: fx::DEPOSIT_EXT_AMOUNT,
        proof: deposit_proof(),
    }
    .data();
    for opening in [
        fx::DEPOSIT_OUT_PUBKEY_0,
        fx::DEPOSIT_OUT_BLINDING_0,
        fx::DEPOSIT_OUT_PUBKEY_1,
        fx::DEPOSIT_OUT_BLINDING_1,
    ] {
        assert!(
            !ix_data.windows(32).any(|w| w == opening),
            "transact deposit instruction data must not carry the note opening"
        );
    }
    for commitment in [fx::DEPOSIT_COMMITMENT_0, fx::DEPOSIT_COMMITMENT_1] {
        assert!(
            ix_data.windows(32).any(|w| w == commitment),
            "output commitments are the only public trace of the new notes"
        );
    }

    let payer_before = banks_client
        .get_account(payer.pubkey())
        .await
        .unwrap()
        .unwrap()
        .lamports;
    let vault_before = banks_client
        .get_account(vault_pda)
        .await
        .unwrap()
        .unwrap()
        .lamports;

    // The TVL cap guards the new path exactly like `deposit_note`: with the
    // cap below the deposit the settlement must fail and leave no trace.
    send(
        &mut banks_client,
        recent_blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::SetDepositCap { new_cap: 500 }.data(),
            accounts: accounts::SetDepositCap {
                bridge_state: state_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
            }
            .to_account_metas(None),
        },
    )
    .await;
    // Fresh blockhash per transaction: the capped attempt and the real
    // deposit are byte-identical instructions, and the bank deduplicates
    // transactions by signature within a blockhash window — reusing the
    // setup blockhash would replay the capped attempt's cached failure
    // (and the reopen below is byte-identical to setup's cap-opening send).
    let blockhash = banks_client.get_latest_blockhash().await.unwrap();
    let capped_ix = Instruction {
        program_id,
        data: ix_data.clone(),
        accounts: {
            let mut metas = accounts::Transact {
                bridge_state: state_pda,
                merkle_tree: tree_pda,
                bridge_vault: vault_pda,
                nullifier_account_0: nf0_pda,
                nullifier_account_1: nf1_pda,
                recipient,
                validator_account: validator_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
                system_program: solana_sdk::system_program::ID,
                depositor: Some(payer.pubkey()),
            }
            .to_account_metas(None);
            metas.push(AccountMeta::new_readonly(cosigner.pubkey(), true));
            metas.push(AccountMeta::new_readonly(cosigner_pda, false));
            metas
        },
    };
    let capped_tx = Transaction::new_signed_with_payer(
        &[capped_ix],
        Some(&upgrade_authority.pubkey()),
        &[&upgrade_authority, &cosigner, &payer],
        blockhash,
    );
    assert!(
        banks_client.process_transaction(capped_tx).await.is_err(),
        "deposit over the cap must fail"
    );
    // A failed settlement leaves no trace: no nullifiers, no leaves.
    assert!(banks_client.get_account(nf0_pda).await.unwrap().is_none());
    let tree_raw = banks_client.get_account(tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.next_index, 0, "failed deposit appends nothing");

    // Reopen the cap and settle the deposit for real.
    let blockhash = banks_client.get_latest_blockhash().await.unwrap();
    send(
        &mut banks_client,
        blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::SetDepositCap { new_cap: u64::MAX }.data(),
            accounts: accounts::SetDepositCap {
                bridge_state: state_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
            }
            .to_account_metas(None),
        },
    )
    .await;
    let deposit_ix = Instruction {
        program_id,
        data: ix_data,
        accounts: {
            let mut metas = accounts::Transact {
                bridge_state: state_pda,
                merkle_tree: tree_pda,
                bridge_vault: vault_pda,
                nullifier_account_0: nf0_pda,
                nullifier_account_1: nf1_pda,
                recipient,
                validator_account: validator_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
                system_program: solana_sdk::system_program::ID,
                depositor: Some(payer.pubkey()),
            }
            .to_account_metas(None);
            metas.push(AccountMeta::new_readonly(cosigner.pubkey(), true));
            metas.push(AccountMeta::new_readonly(cosigner_pda, false));
            metas
        },
    };
    let blockhash = banks_client.get_latest_blockhash().await.unwrap();
    let deposit_tx = Transaction::new_signed_with_payer(
        &[deposit_ix],
        Some(&upgrade_authority.pubkey()),
        &[&upgrade_authority, &cosigner, &payer],
        blockhash,
    );
    banks_client.process_transaction(deposit_tx).await.unwrap();

    let deposit = fx::DEPOSIT_EXT_AMOUNT as u64;
    // The depositor paid exactly the deposit. The fee payer (authority) paid
    // the transaction fee, so the depositor's balance drops by the deposit
    // alone and the vault gains it.
    let payer_after = banks_client
        .get_account(payer.pubkey())
        .await
        .unwrap()
        .unwrap()
        .lamports;
    assert_eq!(payer_after, payer_before - deposit, "depositor pays the deposit");
    let vault_after = banks_client
        .get_account(vault_pda)
        .await
        .unwrap()
        .unwrap()
        .lamports;
    assert_eq!(vault_after, vault_before + deposit, "vault gains the deposit");

    // No payout: the recipient is untouched and no validator fee is taken on
    // the way in (mirroring `deposit_note`).
    let recipient_acc = banks_client
        .get_account(recipient)
        .await
        .unwrap()
        .expect("recipient funded by setup");
    assert_eq!(recipient_acc.lamports, RECIPIENT_PREFUND, "deposit pays nobody out");
    let val_raw = banks_client
        .get_account(validator_pda)
        .await
        .unwrap()
        .unwrap();
    let val = ValidatorAccount::try_deserialize(&mut val_raw.data.as_slice()).unwrap();
    assert_eq!(val.pending_rewards, 0, "no fee on deposits");
    assert_eq!(val.successful_verifications, 1);
    assert_eq!(val.total_tasks_verified, 1);

    // Both dummy nullifiers were recorded (double-spend defense still applies).
    for (pda, expected) in [
        (nf0_pda, fx::DEPOSIT_NULLIFIER_0),
        (nf1_pda, fx::DEPOSIT_NULLIFIER_1),
    ] {
        let raw = banks_client
            .get_account(pda)
            .await
            .unwrap()
            .expect("nullifier PDA must exist after transact");
        let nul = NullifierAccount::try_deserialize(&mut raw.data.as_slice()).unwrap();
        assert_eq!(nul.nullifier, expected);
        assert_eq!(nul.withdrawal_id, 1);
    }

    // Both output commitments appended as leaves 0 and 1; the empty root the
    // proof cited is still in the ring buffer.
    let tree_raw = banks_client.get_account(tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.next_index, 2, "two output commitments appended");
    assert_ne!(tree.root, ZERO_HASHES[TREE_DEPTH]);
    assert!(tree.is_known_root(fx::DEPOSIT_ROOT));

    let state_raw = banks_client.get_account(state_pda).await.unwrap().unwrap();
    let state = BridgeState::try_deserialize(&mut state_raw.data.as_slice()).unwrap();
    assert_eq!(state.withdrawal_count, 1);
    assert_eq!(state.total_deposited, deposit, "deposit counted");
    assert_eq!(state.deposit_count, 1);
    assert_eq!(state.total_withdrawn, 0);
}
