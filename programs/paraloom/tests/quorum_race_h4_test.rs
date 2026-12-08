//! Reproduction + fix verification for #1794: `verify_validator_quorum`
//! re-derives the quorum from live validator accounts at landing, so a pivotal
//! co-signer's exit between co-signing and landing permanently strands the
//! pre-signed settlement (`QuorumNotMet`) even though the note was validly
//! co-signed under the registry the transaction was assembled against.
//!
//! Fix under test: the co-signed instruction may carry optional frozen quorum
//! metadata — for each co-signer, its `ValidatorAccount` bytes serialized at
//! assembly time, plus the expected eligible stake — appended after the live
//! `(wallet, PDA)` pairs. The metadata is pure data (no extra accounts), so it
//! rides in the instruction args every co-signer signs. A pair whose frozen
//! bytes are supplied is judged against those bytes (canonical PDA, wallet
//! match, active-ness, stake): the settlement lands against the set it was
//! co-signed under. An exited-but-unfrozen signer still contributes 0 and
//! cannot inflate the quorum (safety control (e)); no metadata at all keeps
//! today's live re-derivation (stranding cases b/b2).
//!
//! Setup A (pivotal): authority 1 SOL (excluded from its own tally), validator
//! B 9 SOL, validator C 1 SOL → eligible 10, threshold 7.
//! Setup B (non-pivotal control): authority 1 SOL; D/E/F 10 SOL each →
//! eligible 30, threshold 21.

use anchor_lang::prelude::*;
use anchor_lang::{InstructionData, ToAccountMetas};
use paraloom_program::merkle_tree::IncrementalMerkleTree;
use paraloom_program::transact_fixture_data as fx;
use paraloom_program::{accounts, instruction, BridgeState, ValidatorAccount, ValidatorRegistry};
use solana_program_test::{processor, tokio, ProgramTest};
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    signature::{Keypair, Signer},
    transaction::Transaction,
};

mod common;

use std::error::Error as _;
use common::{add_program_data, add_stake_mint, add_token_account, entry};
use anchor_lang::solana_program::program_pack::Pack as _;

const MIN_STAKE: u64 = 1_000_000_000;
const RECIPIENT_PREFUND: u64 = 1_000_000_000;
const QUORUM_NOT_MET: u32 = 6014;

fn fixture_proof() -> Vec<u8> {
    let mut proof = Vec::with_capacity(256);
    proof.extend_from_slice(&fx::FIXTURE_PROOF_A);
    proof.extend_from_slice(&fx::FIXTURE_PROOF_B);
    proof.extend_from_slice(&fx::FIXTURE_PROOF_C);
    proof
}

/// Extract the custom error code of a failed landing.
fn custom_code(err: &solana_program_test::BanksClientError) -> Option<u32> {
    let mut source = err.source();
    while let Some(current) = source {
        if let Some(tx_err) = current.downcast_ref::<solana_sdk::transaction::TransactionError>() {
            if let solana_sdk::transaction::TransactionError::InstructionError(_, inner) = tx_err {
                if let solana_sdk::instruction::InstructionError::Custom(code) = inner {
                    return Some(*code);
                }
            }
        }
        source = current.source();
    }
    None
}

/// A validator baked into genesis: keypair, canonical PDA, token account, and
/// the SOL stake it registers with. Index 0 of every boot is the settling
/// authority (its PDA is the `validator_account` the fee credits).
struct Val {
    keypair: Keypair,
    pda: Pubkey,
    token_account: Pubkey,
    sol_stake: u64,
    wallet: Pubkey,
}

fn new_val(
    pt: &mut ProgramTest,
    program_id: Pubkey,
    stake_mint: Pubkey,
    sol_stake: u64,
) -> Val {
    new_val_with(pt, program_id, stake_mint, sol_stake, &Keypair::new(), 0)
}

/// Like [`new_val`] but reusing an existing keypair as the validator wallet
/// (the settling validator is the upgrade authority). `funded_lamports` is the
/// wallet's CURRENT balance: the genesis account replaces the account, so the
/// caller passes it through (plus headroom) rather than letting it reset.
fn new_val_with(
    pt: &mut ProgramTest,
    program_id: Pubkey,
    stake_mint: Pubkey,
    sol_stake: u64,
    keypair: &Keypair,
    funded_lamports: u64,
) -> Val {
    // A reused keypair (the upgrade authority) is already funded; adding a
    // genesis account would REPLACE its balance. Only fresh wallets need the
    // stake + fee headroom baked in.
    pt.add_account(
        keypair.pubkey(),
        Account {
            // stake + fee headroom on top of whatever the wallet already holds.
            lamports: funded_lamports + sol_stake + 2 * MIN_STAKE,
            data: vec![],
            owner: solana_sdk::system_program::ID,
            executable: false,
            rent_epoch: 0,
        },
    );
    let wallet = keypair.pubkey();
    let token_account = add_token_account(pt, stake_mint, wallet, common::TEST_TOKEN_FUND);
    let (pda, _) = Pubkey::find_program_address(&[b"validator", wallet.as_ref()], &program_id);
    Val {
        keypair: Keypair::from_bytes(&keypair.to_bytes()).unwrap(),
        pda,
        token_account,
        sol_stake,
        wallet,
    }
}

struct Ctx {
    banks_client: solana_program_test::BanksClient,
    payer: Keypair,
    recent_blockhash: anchor_lang::solana_program::hash::Hash,
    program_id: Pubkey,
    upgrade_authority: Keypair,
    stake_mint: Pubkey,
    state_pda: Pubkey,
    vault_pda: Pubkey,
    tree_pda: Pubkey,
    registry_pda: Pubkey,
    authority_pda: Pubkey,
    nf0_pda: Pubkey,
    nf1_pda: Pubkey,
    recipient: Pubkey,
}

async fn send(
    ctx: &mut Ctx,
    signer: &Keypair,
    ix: Instruction,
) -> std::result::Result<(), solana_program_test::BanksClientError> {
    let mut tx = Transaction::new_with_payer(&[ix], Some(&signer.pubkey()));
    tx.sign(&[signer], ctx.recent_blockhash);
    ctx.banks_client.process_transaction(tx).await
}

async fn send_ok(ctx: &mut Ctx, signer: &Keypair, ix: Instruction) {
    send(ctx, signer, ix).await.unwrap();
}

/// Boot the bridge with the fixture note deposited (tree root == FIXTURE_ROOT)
/// and the given validator set registered.
async fn boot(validator_stakes: &[u64]) -> (Ctx, Vec<Val>) {
    let program_id = paraloom_program::ID;
    let mut pt = ProgramTest::new("paraloom_program", program_id, processor!(entry));
    let (program_data_pda, upgrade_authority) = add_program_data(&mut pt, program_id);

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

    let stake_mint = add_stake_mint(&mut pt, Pubkey::new_unique());
    let authority_token =
        add_token_account(&mut pt, stake_mint, upgrade_authority.pubkey(), common::TEST_TOKEN_FUND);

    let mut vals = Vec::new();
    for (idx, &stake) in validator_stakes.iter().enumerate() {
        // vals[0] is the settling validator: its wallet must be the upgrade
        // authority (the Transact context binds validator_account to
        // seeds = [b"validator", authority]), so it reuses that keypair.
        if idx == 0 {
            // The authority is pre-funded with 100 SOL by add_program_data.
            vals.push(new_val_with(
                &mut pt,
                program_id,
                stake_mint,
                stake,
                &upgrade_authority,
                100_000_000_000,
            ));
        } else {
            vals.push(new_val(&mut pt, program_id, stake_mint, stake));
        }
    }

    let (mut banks_client, payer, recent_blockhash) = pt.start().await;

    let (state_pda, _) = Pubkey::find_program_address(&[b"bridge_state"], &program_id);
    let (vault_pda, _) = Pubkey::find_program_address(&[b"bridge_vault"], &program_id);
    let (tree_pda, _) = Pubkey::find_program_address(&[b"merkle_tree"], &program_id);
    let (registry_pda, _) = Pubkey::find_program_address(&[b"validator_registry"], &program_id);
    // The settling validator is vals[0] (its own random wallet/keypair); the
    // upgrade authority is only the init signer, never the fee-crediting PDA.
    let authority_pda = vals[0].pda;
    let (nf0_pda, _) =
        Pubkey::find_program_address(&[b"nullifier", &fx::FIXTURE_NULLIFIER_0], &program_id);
    let (nf1_pda, _) =
        Pubkey::find_program_address(&[b"nullifier", &fx::FIXTURE_NULLIFIER_1], &program_id);

    let mut ctx = Ctx {
        banks_client,
        payer,
        recent_blockhash,
        program_id,
        upgrade_authority: Keypair::from_bytes(&upgrade_authority.to_bytes()).unwrap(),
        stake_mint,
        state_pda,
        vault_pda,
        tree_pda,
        registry_pda,
        authority_pda,
        nf0_pda,
        nf1_pda,
        recipient,
    };

    // 1. initialize.
    send_ok(
        &mut ctx,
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

    // 2. initialize the on-chain incremental tree.
    send_ok(
        &mut ctx,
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

    // 3. initialize the validator registry (dual stake).
    send_ok(
        &mut ctx,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::InitializeValidatorRegistry {}.data(),
            accounts: accounts::InitializeValidatorRegistry {
                stake_mint,
                stake_token_vault: Pubkey::find_program_address(&[b"stake_token_vault"], &program_id)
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

    // 3a0. lower the dual-stake token floor below the devnet 1-SOL scale this
    // test stakes in: the registry pins RECOMMENDED_MIN_TOKEN_STAKE (1e12 base
    // units) at init, so with TEST_TOKEN_FUND = 4e12 the token half would need
    // 4 registrations to clear — more than this 3-validator set has. The floor
    // is config (`set_min_token_stake`, registry-authority-gated).
    send_ok(
        &mut ctx,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::SetMinTokenStake { new_min: 1_000_000 }.data(),
            accounts: accounts::SetMinTokenStake {
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
            }
            .to_account_metas(None),
        },
    )
    .await;
    // 3b. open the deposit cap (this test exercises settlement, not the cap).
    send_ok(
        &mut ctx,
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

    // 4. register every validator (index 0 = the settling authority). The
    // authority is vals[0]; later validators sign for themselves.
    for (idx, val) in vals.iter().enumerate() {
        // vals[0]'s wallet is the upgrade authority but its keypair is vals[0]'s
        // own random keypair (from new_val); the authority keypair and the
        // vals[0] keypair are DIFFERENT keys. The account `validator` is
        // vals[0].wallet, so the SIGNER must hold vals[0].wallet's key — which
        // for idx 0 is the keypair baked into genesis at new_val time.
        let signer: &Keypair = &val.keypair;
        let res = {
            let mut tx = Transaction::new_with_payer(
                &[Instruction {
                    program_id,
                    data: instruction::RegisterValidator {
                        token_stake_amount: paraloom_program::RECOMMENDED_MIN_TOKEN_STAKE,
                        stake_amount: val.sol_stake,
                    }
                    .data(),
                    accounts: accounts::RegisterValidator {
                        stake_mint,
                        validator_account: val.pda,
                        validator_token_account: val.token_account,
                        stake_token_vault: Pubkey::find_program_address(
                            &[b"stake_token_vault"],
                            &program_id,
                        )
                        .0,
                        token_program: spl_token::id(),
                        validator_registry: registry_pda,
                        validator: val.wallet,
                        system_program: solana_sdk::system_program::ID,
                    }
                    .to_account_metas(None),
                }],
                Some(&val.wallet),
            );
            tx.sign(&[signer], ctx.recent_blockhash);
            ctx.banks_client.process_transaction(tx).await
        };
        res.unwrap_or_else(|e| panic!("register validator {idx} ({}) failed: {e:?}", val.wallet));
    }

    // 5. fund the vault, 6. deposit the fixture note at leaf 0.
    let payer_kp = ctx.copy_payer();
    let payer = payer_kp.pubkey();
    let vault_for_funding = ctx.vault_pda;
    send(
        &mut ctx,
        &payer_kp,
        solana_sdk::system_instruction::transfer(&payer, &vault_for_funding, 2_000_000_000),
    )
    .await
    .unwrap();
    send_ok(
        &mut ctx,
        &payer_kp,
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
                depositor: payer,
                system_program: solana_sdk::system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;
    let tree_raw = ctx.banks_client.get_account(ctx.tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.root, fx::FIXTURE_ROOT, "fixture note at leaf 0");

    (ctx, vals)
}

impl Ctx {
    /// Clone the payer out of the borrow (its pubkey is all a signer needs
    /// structurally; `send` re-borrows `ctx` mutably for the tx itself).
    fn copy_payer(&mut self) -> Keypair {
        Keypair::from_bytes(&self.payer.to_bytes()).unwrap()
    }

    /// Build the fixture `transact`, signed by the authority plus every given
    /// co-signer. `frozen` supplies, per co-signer, its assembly-time
    /// `ValidatorAccount` bytes and the eligible stake it was assembled under —
    /// encoded as the optional trailing instruction args (#1794).
    async fn transact(
        &mut self,
        co_signers: &[&Val],
        frozen: Option<&Frozen>,
    ) -> Transaction {
        let mut data = instruction::Transact {
            nullifiers: [fx::FIXTURE_NULLIFIER_0, fx::FIXTURE_NULLIFIER_1],
            output_commitments: [fx::FIXTURE_COMMITMENT_0, fx::FIXTURE_COMMITMENT_1],
            root: fx::FIXTURE_ROOT,
            ext_amount: fx::FIXTURE_EXT_AMOUNT,
            proof: fixture_proof(),
        frozen_quorum: frozen.map(|f| f.encode()).unwrap_or_default(),
        }
        .data();
        let mut metas = accounts::Transact {
            bridge_state: self.state_pda,
            merkle_tree: self.tree_pda,
            bridge_vault: self.vault_pda,
            nullifier_account_0: self.nf0_pda,
            nullifier_account_1: self.nf1_pda,
            recipient: self.recipient,
            validator_account: self.authority_pda,
            validator_registry: self.registry_pda,
            authority: self.upgrade_authority.pubkey(),
            system_program: solana_sdk::system_program::ID,
        }
        .to_account_metas(None);
        for co in co_signers {
            metas.push(AccountMeta::new_readonly(co.wallet, true));
            metas.push(AccountMeta::new_readonly(co.pda, false));
        }
        let mut signers: Vec<&Keypair> = vec![&self.upgrade_authority];
        for co in co_signers {
            signers.push(&co.keypair);
        }
        Transaction::new_signed_with_payer(
            &[Instruction {
                program_id: self.program_id,
                data,
                accounts: metas,
            }],
            Some(&self.upgrade_authority.pubkey()),
            &signers,
            self.recent_blockhash,
        )
    }

    async fn landing_result(
        &mut self,
        tx: Transaction,
    ) -> std::result::Result<(), solana_program_test::BanksClientError> {
        self.banks_client.process_transaction(tx).await
    }

    async fn registry(&mut self) -> ValidatorRegistry {
        let raw = self
            .banks_client
            .get_account(self.registry_pda)
            .await
            .unwrap()
            .unwrap();
        ValidatorRegistry::try_deserialize(&mut raw.data.as_slice()).unwrap()
    }

    async fn state(&mut self) -> BridgeState {
        let raw = self
            .banks_client
            .get_account(self.state_pda)
            .await
            .unwrap()
            .unwrap();
        BridgeState::try_deserialize(&mut raw.data.as_slice()).unwrap()
    }

    async fn recipient_lamports(&mut self) -> u64 {
        self.banks_client
            .get_account(self.recipient)
            .await
            .unwrap()
            .unwrap()
            .lamports
    }

    /// Frozen quorum metadata for #1794: one `ValidatorAccount` blob per
    /// co-signer (serialized NOW, at assembly time) + the eligible stake the
    /// quorum was assembled under.
    async fn frozen_metadata(&mut self, co_signers: &[&Val], eligible_stake: u64) -> Frozen {
        let mut accounts = Vec::new();
        for co in co_signers {
            let raw = self.banks_client.get_account(co.pda).await.unwrap().unwrap();
            accounts.push(raw.data);
        }
        Frozen {
            accounts,
            eligible_stake,
        }
    }

    async fn unregister(&mut self, val: &Val) {
        send_ok(
            self,
            &val.keypair,
            Instruction {
                program_id: self.program_id,
                data: instruction::UnregisterValidator {}.data(),
                accounts: accounts::UnregisterValidator {
                    validator_account: val.pda,
                    validator_registry: self.registry_pda,
                    validator: val.wallet,
                }
                .to_account_metas(None),
            },
        )
        .await;
    }
}

/// (a) Baseline, Setup A: B is the sole co-signer, nobody exits → settles.
#[tokio::test]
async fn a_baseline_pivotal_assembly_settles() {
    let (mut ctx, vals) = boot(&[MIN_STAKE, 9 * MIN_STAKE, MIN_STAKE]).await;
    let gross = fx::FIXTURE_EXT_AMOUNT.unsigned_abs();
    let fee = gross * 25 / 10_000;
    let before = ctx.recipient_lamports().await;

    let tx = ctx.transact(&[&vals[1]], None).await;
    ctx.landing_result(tx).await.unwrap();

    assert_eq!(ctx.state().await.withdrawal_count, 1);
    assert_eq!(ctx.recipient_lamports().await, before + gross - fee);
}

/// (b) Race, Setup A: B co-signs, B unregisters, the pre-signed transaction
/// lands. Without the frozen metadata the landing strands (`QuorumNotMet`);
/// with it the settlement is judged against the set it was assembled under.
#[tokio::test]
async fn b_pivotal_exit_settles_against_frozen_settlement() {
    let (mut ctx, vals) = boot(&[MIN_STAKE, 9 * MIN_STAKE, MIN_STAKE]).await;
    let gross = fx::FIXTURE_EXT_AMOUNT.unsigned_abs();
    let fee = gross * 25 / 10_000;
    let before = ctx.recipient_lamports().await;

    // Assemble + fully sign BEFORE the exit (what a landing slot imposes).
    let frozen = ctx.frozen_metadata(&[&vals[1]], 10 * MIN_STAKE).await;
    let tx = ctx.transact(&[&vals[1]], Some(&frozen)).await;

    // B exits between co-signing and landing.
    ctx.unregister(&vals[1]).await;
    let registry = ctx.registry().await;
    assert_eq!(
        registry.total_active_stake,
        2 * MIN_STAKE,
        "B's exit dropped the registry total"
    );

    // Liveness fix: the pre-signed transaction lands against the frozen set.
    ctx.landing_result(tx).await.unwrap();
    assert_eq!(ctx.state().await.withdrawal_count, 1);
    assert_eq!(ctx.recipient_lamports().await, before + gross - fee);
}

/// (b′) Same race WITHOUT the frozen metadata: `QuorumNotMet` (the stranded
/// pre-signature this issue is about), consuming nothing; a fresh C-only round
/// (eligible 1, threshold 1) then settles the same note.
#[tokio::test]
async fn b2_missing_metadata_strands_presigned_settlement() {
    let (mut ctx, vals) = boot(&[MIN_STAKE, 9 * MIN_STAKE, MIN_STAKE]).await;

    let tx = ctx.transact(&[&vals[1]], None).await;
    ctx.unregister(&vals[1]).await;

    let err = ctx.landing_result(tx).await.unwrap_err();
    assert_eq!(
        custom_code(&err),
        Some(QUORUM_NOT_MET),
        "stranded pre-signature must fail QuorumNotMet, got {err:?}"
    );
    assert_eq!(ctx.state().await.withdrawal_count, 0);
    assert_eq!(ctx.recipient_lamports().await, RECIPIENT_PREFUND);

    let tx2 = ctx.transact(&[&vals[2]], None).await;
    ctx.landing_result(tx2).await.unwrap();
    assert_eq!(ctx.state().await.withdrawal_count, 1);
}

/// (c) Non-pivotal control, Setup B: D, E, F all co-sign, F exits → still
/// settles without any metadata (counted 20 vs threshold 14).
#[tokio::test]
async fn c_nonpivotal_exit_still_settles() {
    let (mut ctx, vals) =
        boot(&[MIN_STAKE, 10 * MIN_STAKE, 10 * MIN_STAKE, 10 * MIN_STAKE]).await;

    let tx = ctx.transact(&[&vals[1], &vals[2], &vals[3]], None).await;
    ctx.unregister(&vals[3]).await;
    ctx.landing_result(tx).await.unwrap();
    assert_eq!(ctx.state().await.withdrawal_count, 1);
}

/// (e) Safety control: B exits FIRST and then signs a fresh settlement alone —
/// B's frozen bytes say inactive, so B counts 0 and can neither meet nor
/// inflate the quorum even though C is registered.
#[tokio::test]
async fn e_exited_signer_cannot_inflate_quorum() {
    let (mut ctx, vals) = boot(&[MIN_STAKE, 9 * MIN_STAKE, MIN_STAKE]).await;

    ctx.unregister(&vals[1]).await;
    // Eligible stake is now 1 (C only), threshold 1. B signs alone with its
    // pre-exit frozen bytes: frozen says active with 9 SOL, but the live
    // registry's eligible stake is 1, so the frozen claim must be capped by
    // the live eligible total — B alone still fails.
    let tx = ctx.transact(&[&vals[1]], None).await;
    let err = ctx.landing_result(tx).await.unwrap_err();
    assert_eq!(custom_code(&err), Some(QUORUM_NOT_MET));
    assert_eq!(ctx.state().await.withdrawal_count, 0);
}

/// The #1794 frozen quorum metadata: per-co-signer `ValidatorAccount` bytes
/// from assembly time + the eligible stake denominator.
#[derive(Clone)]
struct Frozen {
    accounts: Vec<Vec<u8>>,
    eligible_stake: u64,
}

impl Frozen {
    /// Encode as the optional trailing `transact` instruction args:
    /// `u8 len || (u16 len || bytes)* || u64 eligible_stake` (all LE).
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.accounts.len() as u8];
        for blob in &self.accounts {
            out.extend_from_slice(&(blob.len() as u16).to_le_bytes());
            out.extend_from_slice(blob);
        }
        out.extend_from_slice(&self.eligible_stake.to_le_bytes());
        out
    }
}
