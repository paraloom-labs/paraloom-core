//! On-chain e2e for `transact_spl` (#779): the SPL analogue of the native
//! `transact` test. Flow: initialize -> merkle tree -> validator registry ->
//! register two validators (settling authority + independent cosigner) ->
//! init the asset vault + open its cap -> `deposit_note_spl` recreates the
//! fixture's spent note (tree reaches `SPL_FIXTURE_ROOT` and funds the vault)
//! -> `transact_spl` spends it, paying a token withdraw out of the asset vault
//! to the recipient token account and the fee to the validator's token account.
//!
//! The proof fixture is emitted by `emit_transact_spl_fixture` from the SAME
//! ceremony keys as the native fixture — only the `asset` public input differs
//! — so a green run proves the deployed transact VK verifies an SPL-asset spend
//! with no new ceremony.
//!
//! A second test (`transact_spl_deposit_keeps_note_opening_private`, #1774)
//! settles a private SPL deposit through `transact_spl` itself
//! (`ext_amount > 0`): the asset vault gains the deposit, the two output
//! commitments land as leaves 0 and 1, and the instruction data carries none
//! of the new notes' openings.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::program_pack::Pack;
use anchor_lang::{InstructionData, ToAccountMetas};
use paraloom_program::merkle_tree::{IncrementalMerkleTree, TREE_DEPTH, ZERO_HASHES};
use paraloom_program::transact_spl_fixture_data as fx;
use paraloom_program::{accounts, instruction, BridgeState, NullifierAccount};
use solana_program_test::{tokio, ProgramTest};
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    signature::{Keypair, Signer},
    system_program,
    transaction::Transaction,
};

mod common;
use common::{add_program_data, add_stake_mint, add_token_account, program_test, TEST_TOKEN_FUND};

const MIN_VALIDATOR_STAKE: u64 = 1_000_000_000;

async fn send(
    banks: &mut solana_program_test::BanksClient,
    blockhash: solana_sdk::hash::Hash,
    signer: &Keypair,
    ix: Instruction,
) {
    let mut tx = Transaction::new_with_payer(&[ix], Some(&signer.pubkey()));
    tx.sign(&[signer], blockhash);
    banks.process_transaction(tx).await.unwrap();
}

/// Bake an initialized SPL mint at a FIXED address (so it matches the fixture's
/// `SPL_FIXTURE_MINT`, whose bytes are the proof's asset field element).
fn bake_mint_at(pt: &mut ProgramTest, mint: Pubkey) {
    use anchor_lang::solana_program::program_option::COption;
    let mut data = vec![0u8; spl_token::state::Mint::LEN];
    spl_token::state::Mint {
        mint_authority: COption::Some(Pubkey::new_unique()),
        supply: 1_000_000_000_000_000,
        decimals: 0,
        is_initialized: true,
        freeze_authority: COption::None,
    }
    .pack_into_slice(&mut data);
    pt.add_account(
        mint,
        Account {
            lamports: 1_000_000_000,
            data,
            owner: spl_token::id(),
            executable: false,
            rent_epoch: 0,
        },
    );
}

/// Bake an initialized SPL token account at a FIXED address.
fn bake_token_account_at(pt: &mut ProgramTest, addr: Pubkey, mint: Pubkey, owner: Pubkey, amount: u64) {
    use anchor_lang::solana_program::program_option::COption;
    let mut data = vec![0u8; spl_token::state::Account::LEN];
    spl_token::state::Account {
        mint,
        owner,
        amount,
        delegate: COption::None,
        state: spl_token::state::AccountState::Initialized,
        is_native: COption::None,
        delegated_amount: 0,
        close_authority: COption::None,
    }
    .pack_into_slice(&mut data);
    pt.add_account(
        addr,
        Account {
            lamports: 1_000_000_000,
            data,
            owner: spl_token::id(),
            executable: false,
            rent_epoch: 0,
        },
    );
}

fn token_amount(account: &Account) -> u64 {
    spl_token::state::Account::unpack(&account.data).unwrap().amount
}

/// Shared on-chain setup for the `transact_spl` e2e tests (#779, #1774):
/// initialize the bridge, the empty Merkle tree, the validator registry and
/// the quorum (settling authority + independent cosigner), init the asset
/// vault + config and open its per-asset cap. Returns the PDAs/keypairs plus
/// the banks client and blockhash; the deposit/spend under test stays in each
/// test.
struct SplSetup {
    program_id: Pubkey,
    program_data_pda: Pubkey,
    upgrade_authority: Keypair,
    cosigner: Keypair,
    state_pda: Pubkey,
    tree_pda: Pubkey,
    registry_pda: Pubkey,
    validator_pda: Pubkey,
    cosigner_pda: Pubkey,
    asset_mint: Pubkey,
    asset_vault: Pubkey,
    asset_vault_authority: Pubkey,
    asset_config: Pubkey,
    depositor: Keypair,
    depositor_token: Pubkey,
    recipient_token: Pubkey,
    fee_token: Pubkey,
}

async fn spl_setup() -> (SplSetup, solana_program_test::BanksClient, solana_sdk::hash::Hash) {
    let program_id = paraloom_program::ID;
    let mut pt = program_test(program_id);
    let (program_data_pda, upgrade_authority) = add_program_data(&mut pt, program_id);

    // Staking mint for the registry/quorum (independent of the shielded asset).
    let stake_mint = add_stake_mint(&mut pt, Pubkey::new_unique());
    let authority_token = add_token_account(
        &mut pt,
        stake_mint,
        upgrade_authority.pubkey(),
        TEST_TOKEN_FUND,
    );
    let cosigner = Keypair::new();
    pt.add_account(
        cosigner.pubkey(),
        Account {
            lamports: 10_000_000_000,
            data: vec![],
            owner: system_program::ID,
            executable: false,
            rent_epoch: 0,
        },
    );
    let cosigner_token =
        add_token_account(&mut pt, stake_mint, cosigner.pubkey(), TEST_TOKEN_FUND);

    // The shielded SPL asset, its depositor, the payout recipient, and the fee
    // account — all keyed to the fixture's fixed mint/recipient addresses.
    let asset_mint = Pubkey::new_from_array(fx::SPL_FIXTURE_MINT);
    bake_mint_at(&mut pt, asset_mint);
    let depositor = Keypair::new();
    pt.add_account(
        depositor.pubkey(),
        Account {
            lamports: 1_000_000_000,
            data: vec![],
            owner: system_program::ID,
            executable: false,
            rent_epoch: 0,
        },
    );
    let depositor_token = add_token_account(
        &mut pt,
        asset_mint,
        depositor.pubkey(),
        fx::SPL_FIXTURE_DEPOSIT_AMOUNT,
    );
    // Payout destination at the fixture's bound token-account address.
    let recipient_token = Pubkey::new_from_array(fx::SPL_FIXTURE_RECIPIENT_TOKEN_ACCOUNT);
    bake_token_account_at(&mut pt, recipient_token, asset_mint, Pubkey::new_unique(), 0);
    // The settling validator's fee account for the withdrawn asset.
    let fee_token = add_token_account(&mut pt, asset_mint, upgrade_authority.pubkey(), 0);

    let (mut banks, _payer, blockhash) = pt.start().await;

    let (state_pda, _) = Pubkey::find_program_address(&[b"bridge_state"], &program_id);
    let (tree_pda, _) = Pubkey::find_program_address(&[b"merkle_tree"], &program_id);
    let (registry_pda, _) = Pubkey::find_program_address(&[b"validator_registry"], &program_id);
    let (validator_pda, _) = Pubkey::find_program_address(
        &[b"validator", upgrade_authority.pubkey().as_ref()],
        &program_id,
    );
    let (cosigner_pda, _) =
        Pubkey::find_program_address(&[b"validator", cosigner.pubkey().as_ref()], &program_id);
    let (asset_vault, _) =
        Pubkey::find_program_address(&[b"asset_vault", asset_mint.as_ref()], &program_id);
    let (asset_vault_authority, _) =
        Pubkey::find_program_address(&[b"asset_vault_authority"], &program_id);
    let (asset_config, _) =
        Pubkey::find_program_address(&[b"asset_config", asset_mint.as_ref()], &program_id);
    // 1. initialize bridge state.
    send(
        &mut banks,
        blockhash,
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
                system_program: system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;
    // 2. initialize the merkle tree.
    send(
        &mut banks,
        blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::InitializeMerkleTree {}.data(),
            accounts: accounts::InitializeMerkleTree {
                merkle_tree: tree_pda,
                authority: upgrade_authority.pubkey(),
                program_data: program_data_pda,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;
    // 3. initialize the validator registry.
    send(
        &mut banks,
        blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::InitializeValidatorRegistry {}.data(),
            accounts: accounts::InitializeValidatorRegistry {
                stake_mint,
                stake_token_vault: Pubkey::find_program_address(&[b"stake_token_vault"], &program_id).0,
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
                system_program: system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;
    // 4. init the asset vault + config, then open the per-asset cap.
    send(
        &mut banks,
        blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::InitAssetVault {}.data(),
            accounts: accounts::InitAssetVault {
                authority: upgrade_authority.pubkey(),
                mint: asset_mint,
                asset_vault,
                asset_vault_authority,
                asset_config,
                program_data: program_data_pda,
                token_program: spl_token::id(),
                system_program: system_program::ID,
                rent: solana_sdk::sysvar::rent::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;
    send(
        &mut banks,
        blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::SetAssetDepositCap {
                new_cap: fx::SPL_FIXTURE_DEPOSIT_AMOUNT * 10,
            }
            .data(),
            accounts: accounts::SetAssetDepositCap {
                asset_config,
                authority: upgrade_authority.pubkey(),
                program_data: program_data_pda,
            }
            .to_account_metas(None),
        },
    )
    .await;
    // 5. register the settling authority as a validator.
    send(
        &mut banks,
        blockhash,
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
                stake_token_vault: Pubkey::find_program_address(&[b"stake_token_vault"], &program_id).0,
                token_program: spl_token::id(),
                validator_registry: registry_pda,
                validator: upgrade_authority.pubkey(),
                system_program: system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;
    // 5b. register an independent cosigner validator (satisfies the quorum).
    send(
        &mut banks,
        blockhash,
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
                stake_token_vault: Pubkey::find_program_address(&[b"stake_token_vault"], &program_id).0,
                token_program: spl_token::id(),
                validator_registry: registry_pda,
                validator: cosigner.pubkey(),
                system_program: system_program::ID,
            }
            .to_account_metas(None),
        },
    )
    .await;
    (
        SplSetup {
            program_id,
            program_data_pda,
            upgrade_authority,
            cosigner,
            state_pda,
            tree_pda,
            registry_pda,
            validator_pda,
            cosigner_pda,
            asset_mint,
            asset_vault,
            asset_vault_authority,
            asset_config,
            depositor,
            depositor_token,
            recipient_token,
            fee_token,
        },
        banks,
        blockhash,
    )
}

#[tokio::test]
async fn transact_spl_settles_a_token_withdrawal() {
    let (
        SplSetup {
            program_id,
            upgrade_authority,
            cosigner,
            state_pda,
            tree_pda,
            registry_pda,
            validator_pda,
            cosigner_pda,
            asset_mint,
            asset_vault,
            asset_vault_authority,
            asset_config,
            depositor,
            depositor_token,
            recipient_token,
            fee_token,
            ..
        },
        mut banks,
        blockhash,
    ) = spl_setup().await;

    let (nf0_pda, _) = Pubkey::find_program_address(
        &[b"nullifier", fx::SPL_FIXTURE_NULLIFIER_0.as_ref()],
        &program_id,
    );
    let (nf1_pda, _) = Pubkey::find_program_address(
        &[b"nullifier", fx::SPL_FIXTURE_NULLIFIER_1.as_ref()],
        &program_id,
    );

    // 6. deposit_note_spl the fixture's input note: appends c0 at leaf 0 (tree
    //    reaches SPL_FIXTURE_ROOT) and funds the vault with the input amount.
    send(
        &mut banks,
        blockhash,
        &depositor,
        Instruction {
            program_id,
            data: instruction::DepositNoteSpl {
                amount: fx::SPL_FIXTURE_DEPOSIT_AMOUNT,
                pubkey: fx::SPL_FIXTURE_DEPOSIT_PUBKEY,
                blinding: fx::SPL_FIXTURE_DEPOSIT_BLINDING,
            }
            .data(),
            accounts: accounts::DepositNoteSpl {
                bridge_state: state_pda,
                asset_config,
                mint: asset_mint,
                asset_vault,
                depositor_token_account: depositor_token,
                merkle_tree: tree_pda,
                depositor: depositor.pubkey(),
                token_program: spl_token::id(),
            }
            .to_account_metas(None),
        },
    )
    .await;

    // Load-bearing cross-check: the on-chain tree reached the fixture root.
    let tree_raw = banks.get_account(tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.next_index, 1, "one note deposited");
    assert_eq!(
        tree.root, fx::SPL_FIXTURE_ROOT,
        "on-chain tree root must equal the host circuit root the proof proves"
    );
    let vault_before = token_amount(&banks.get_account(asset_vault).await.unwrap().unwrap());
    assert_eq!(vault_before, fx::SPL_FIXTURE_DEPOSIT_AMOUNT, "vault funded by deposit");

    // 7. transact_spl: spend the note, pay the token withdraw out of the vault.
    let transact_ix = Instruction {
        program_id,
        data: instruction::TransactSpl {
            nullifiers: [fx::SPL_FIXTURE_NULLIFIER_0, fx::SPL_FIXTURE_NULLIFIER_1],
            output_commitments: [fx::SPL_FIXTURE_COMMITMENT_0, fx::SPL_FIXTURE_COMMITMENT_1],
            root: fx::SPL_FIXTURE_ROOT,
            ext_amount: fx::SPL_FIXTURE_EXT_AMOUNT,
            proof: {
                let mut p = Vec::new();
                p.extend_from_slice(&fx::SPL_FIXTURE_PROOF_A);
                p.extend_from_slice(&fx::SPL_FIXTURE_PROOF_B);
                p.extend_from_slice(&fx::SPL_FIXTURE_PROOF_C);
                p
            },
        }
        .data(),
        accounts: {
            let mut metas = accounts::TransactSpl {
                bridge_state: state_pda,
                merkle_tree: tree_pda,
                mint: asset_mint,
                asset_vault,
                asset_vault_authority,
                recipient_token_account: recipient_token,
                fee_token_account: fee_token,
                nullifier_account_0: nf0_pda,
                nullifier_account_1: nf1_pda,
                validator_account: validator_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
                token_program: spl_token::id(),
                system_program: system_program::ID,
                // Withdrawal (`ext_amount < 0`): no deposit funder, no cap.
                asset_config: None,
                depositor: None,
                depositor_token_account: None,
            }
            .to_account_metas(None);
            metas.push(AccountMeta::new_readonly(cosigner.pubkey(), true));
            metas.push(AccountMeta::new_readonly(cosigner_pda, false));
            metas
        },
    };
    // Raise the compute-unit ceiling, exactly as the on-chain settlement path
    // prepends it (cosign_message): the Groth16 verify plus the two token CPIs
    // exceed the 200k default, which only bites under the BPF VM (native tests
    // enforce no CU limit). Without it the BPF run fails "Computational budget
    // exceeded" even though the instruction is correct.
    let transact_tx = Transaction::new_signed_with_payer(
        &[
            solana_sdk::compute_budget::ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            transact_ix,
        ],
        Some(&upgrade_authority.pubkey()),
        &[&upgrade_authority, &cosigner],
        blockhash,
    );
    banks.process_transaction(transact_tx).await.unwrap();

    let gross = fx::SPL_FIXTURE_EXT_AMOUNT.unsigned_abs();
    let fee = gross * 25 / 10_000;
    let payout = gross - fee;

    // Recipient token account received the payout net of the fee.
    let recipient_after = token_amount(&banks.get_account(recipient_token).await.unwrap().unwrap());
    assert_eq!(recipient_after, payout, "recipient token account gains |ext| - fee");
    // The fee landed in the settling validator's token account.
    let fee_after = token_amount(&banks.get_account(fee_token).await.unwrap().unwrap());
    assert_eq!(fee_after, fee, "fee paid to the validator's token account");
    // The vault paid out exactly gross.
    let vault_after = token_amount(&banks.get_account(asset_vault).await.unwrap().unwrap());
    assert_eq!(vault_before - vault_after, gross, "vault debited by gross");

    // Both input nullifiers were recorded.
    for (pda, expected) in [
        (nf0_pda, fx::SPL_FIXTURE_NULLIFIER_0),
        (nf1_pda, fx::SPL_FIXTURE_NULLIFIER_1),
    ] {
        let raw = banks.get_account(pda).await.unwrap().expect("nullifier PDA exists");
        let nul = NullifierAccount::try_deserialize(&mut raw.data.as_slice()).unwrap();
        assert_eq!(nul.nullifier, expected);
        assert_eq!(nul.withdrawal_id, 1);
    }

    // Both output commitments appended: leaf 0 (deposit) + 2 outputs = 3.
    let tree_raw = banks.get_account(tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.next_index, 3, "two output commitments appended");
    assert_ne!(tree.root, ZERO_HASHES[TREE_DEPTH]);
    assert!(tree.is_known_root(fx::SPL_FIXTURE_ROOT));

    let state_raw = banks.get_account(state_pda).await.unwrap().unwrap();
    let state = BridgeState::try_deserialize(&mut state_raw.data.as_slice()).unwrap();
    assert_eq!(state.withdrawal_count, 1);
}

/// The 256-byte alt_bn128 wire proof for the SPL deposit fixture.
fn spl_deposit_proof() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&fx::SPL_DEPOSIT_PROOF_A);
    p.extend_from_slice(&fx::SPL_DEPOSIT_PROOF_B);
    p.extend_from_slice(&fx::SPL_DEPOSIT_PROOF_C);
    p
}

#[tokio::test]
async fn transact_spl_deposit_keeps_note_opening_private() {
    let (
        SplSetup {
            program_id,
            program_data_pda,
            upgrade_authority,
            cosigner,
            state_pda,
            tree_pda,
            registry_pda,
            validator_pda,
            cosigner_pda,
            asset_mint,
            asset_vault,
            asset_vault_authority,
            asset_config,
            depositor,
            depositor_token,
            recipient_token,
            fee_token,
            ..
        },
        mut banks,
        blockhash,
    ) = spl_setup().await;

    let (nf0_pda, _) =
        Pubkey::find_program_address(&[b"nullifier", &fx::SPL_DEPOSIT_NULLIFIER_0], &program_id);
    let (nf1_pda, _) =
        Pubkey::find_program_address(&[b"nullifier", &fx::SPL_DEPOSIT_NULLIFIER_1], &program_id);

    // Same shape as the native deposit, asset = the fixture mint: the
    // instruction data must carry the output commitments and none of the
    // output notes' openings.
    let ix_data = instruction::TransactSpl {
        nullifiers: [fx::SPL_DEPOSIT_NULLIFIER_0, fx::SPL_DEPOSIT_NULLIFIER_1],
        output_commitments: [fx::SPL_DEPOSIT_COMMITMENT_0, fx::SPL_DEPOSIT_COMMITMENT_1],
        root: fx::SPL_DEPOSIT_ROOT,
        ext_amount: fx::SPL_DEPOSIT_EXT_AMOUNT,
        proof: spl_deposit_proof(),
    }
    .data();
    for opening in [
        fx::SPL_DEPOSIT_OUT_PUBKEY_0,
        fx::SPL_DEPOSIT_OUT_BLINDING_0,
        fx::SPL_DEPOSIT_OUT_PUBKEY_1,
        fx::SPL_DEPOSIT_OUT_BLINDING_1,
    ] {
        assert!(
            !ix_data.windows(32).any(|w| w == opening),
            "transact_spl deposit instruction data must not carry the note opening"
        );
    }
    for commitment in [fx::SPL_DEPOSIT_COMMITMENT_0, fx::SPL_DEPOSIT_COMMITMENT_1] {
        assert!(
            ix_data.windows(32).any(|w| w == commitment),
            "output commitments are the only public trace of the new notes"
        );
    }

    let vault_before = token_amount(&banks.get_account(asset_vault).await.unwrap().unwrap());
    assert_eq!(vault_before, 0, "vault starts empty (no deposit_note_spl ran)");
    let depositor_before =
        token_amount(&banks.get_account(depositor_token).await.unwrap().unwrap());

    // The per-asset cap guards the new path exactly like `deposit_note_spl`.
    send(
        &mut banks,
        blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::SetAssetDepositCap { new_cap: 500 }.data(),
            accounts: accounts::SetAssetDepositCap {
                asset_config,
                authority: upgrade_authority.pubkey(),
                program_data: program_data_pda,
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
    let blockhash = banks.get_latest_blockhash().await.unwrap();
    let capped_ix = Instruction {
        program_id,
        data: ix_data.clone(),
        accounts: {
            let mut metas = accounts::TransactSpl {
                bridge_state: state_pda,
                merkle_tree: tree_pda,
                mint: asset_mint,
                asset_vault,
                asset_vault_authority,
                recipient_token_account: recipient_token,
                fee_token_account: fee_token,
                nullifier_account_0: nf0_pda,
                nullifier_account_1: nf1_pda,
                validator_account: validator_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
                token_program: spl_token::id(),
                system_program: system_program::ID,
                asset_config: Some(asset_config),
                depositor: Some(depositor.pubkey()),
                depositor_token_account: Some(depositor_token),
            }
            .to_account_metas(None);
            metas.push(AccountMeta::new_readonly(cosigner.pubkey(), true));
            metas.push(AccountMeta::new_readonly(cosigner_pda, false));
            metas
        },
    };
    let capped_tx = Transaction::new_signed_with_payer(
        &[
            solana_sdk::compute_budget::ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            capped_ix,
        ],
        Some(&upgrade_authority.pubkey()),
        &[&upgrade_authority, &cosigner, &depositor],
        blockhash,
    );
    assert!(
        banks.process_transaction(capped_tx).await.is_err(),
        "deposit over the per-asset cap must fail"
    );
    assert!(banks.get_account(nf0_pda).await.unwrap().is_none());
    let tree_raw = banks.get_account(tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.next_index, 0, "failed deposit appends nothing");

    // Reopen the cap and settle the deposit for real.
    let blockhash = banks.get_latest_blockhash().await.unwrap();
    send(
        &mut banks,
        blockhash,
        &upgrade_authority,
        Instruction {
            program_id,
            data: instruction::SetAssetDepositCap {
                new_cap: fx::SPL_FIXTURE_DEPOSIT_AMOUNT * 10,
            }
            .data(),
            accounts: accounts::SetAssetDepositCap {
                asset_config,
                authority: upgrade_authority.pubkey(),
                program_data: program_data_pda,
            }
            .to_account_metas(None),
        },
    )
    .await;
    let deposit_ix = Instruction {
        program_id,
        data: ix_data,
        accounts: {
            let mut metas = accounts::TransactSpl {
                bridge_state: state_pda,
                merkle_tree: tree_pda,
                mint: asset_mint,
                asset_vault,
                asset_vault_authority,
                recipient_token_account: recipient_token,
                fee_token_account: fee_token,
                nullifier_account_0: nf0_pda,
                nullifier_account_1: nf1_pda,
                validator_account: validator_pda,
                validator_registry: registry_pda,
                authority: upgrade_authority.pubkey(),
                token_program: spl_token::id(),
                system_program: system_program::ID,
                asset_config: Some(asset_config),
                depositor: Some(depositor.pubkey()),
                depositor_token_account: Some(depositor_token),
            }
            .to_account_metas(None);
            metas.push(AccountMeta::new_readonly(cosigner.pubkey(), true));
            metas.push(AccountMeta::new_readonly(cosigner_pda, false));
            metas
        },
    };
    let blockhash = banks.get_latest_blockhash().await.unwrap();
    let deposit_tx = Transaction::new_signed_with_payer(
        &[
            solana_sdk::compute_budget::ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            deposit_ix,
        ],
        Some(&upgrade_authority.pubkey()),
        &[&upgrade_authority, &cosigner, &depositor],
        blockhash,
    );
    banks.process_transaction(deposit_tx).await.unwrap();

    let deposit = fx::SPL_DEPOSIT_EXT_AMOUNT as u64;
    // The depositor's token account paid exactly the deposit into the vault.
    let depositor_after =
        token_amount(&banks.get_account(depositor_token).await.unwrap().unwrap());
    assert_eq!(depositor_after, depositor_before - deposit, "depositor pays the deposit");
    let vault_after = token_amount(&banks.get_account(asset_vault).await.unwrap().unwrap());
    assert_eq!(vault_after, vault_before + deposit, "vault gains the deposit");

    // No payout and no fee on the way in.
    let recipient_after =
        token_amount(&banks.get_account(recipient_token).await.unwrap().unwrap());
    assert_eq!(recipient_after, 0, "deposit pays nobody out");
    let fee_after = token_amount(&banks.get_account(fee_token).await.unwrap().unwrap());
    assert_eq!(fee_after, 0, "no fee on deposits");

    // Both dummy nullifiers were recorded.
    for (pda, expected) in [
        (nf0_pda, fx::SPL_DEPOSIT_NULLIFIER_0),
        (nf1_pda, fx::SPL_DEPOSIT_NULLIFIER_1),
    ] {
        let raw = banks.get_account(pda).await.unwrap().expect("nullifier PDA exists");
        let nul = NullifierAccount::try_deserialize(&mut raw.data.as_slice()).unwrap();
        assert_eq!(nul.nullifier, expected);
        assert_eq!(nul.withdrawal_id, 1);
    }

    // Both output commitments appended as leaves 0 and 1; the empty root the
    // proof cited is still in the ring buffer.
    let tree_raw = banks.get_account(tree_pda).await.unwrap().unwrap();
    let tree = IncrementalMerkleTree::try_deserialize(&mut tree_raw.data.as_slice()).unwrap();
    assert_eq!(tree.next_index, 2, "two output commitments appended");
    assert_ne!(tree.root, ZERO_HASHES[TREE_DEPTH]);
    assert!(tree.is_known_root(fx::SPL_DEPOSIT_ROOT));

    // Per-asset accounting (SPL accounting lives in `asset_config`, mirroring
    // `deposit_note_spl`); the native `BridgeState` totals are untouched.
    let config_raw = banks.get_account(asset_config).await.unwrap().unwrap();
    let config = paraloom_program::AssetConfig::try_deserialize(&mut config_raw.data.as_slice())
        .unwrap();
    assert_eq!(config.total_deposited, deposit, "deposit counted");
    assert_eq!(config.deposit_count, 1);

    let state_raw = banks.get_account(state_pda).await.unwrap().unwrap();
    let state = BridgeState::try_deserialize(&mut state_raw.data.as_slice()).unwrap();
    assert_eq!(state.withdrawal_count, 1);
    assert_eq!(state.total_deposited, 0, "native totals untouched by an SPL deposit");
}
