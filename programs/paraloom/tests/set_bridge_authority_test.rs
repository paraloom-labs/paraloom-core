//! On-chain unit test for `set_bridge_authority` (bridge authority rotation).
//!
//! `initialize` (#204) pins the bridge authority to the program upgrade
//! authority at genesis. This rotates it to a separate operating key so the
//! upgrade authority can stay offline while a node-resident validator key
//! settles. Rotation is gated on the COLD registry authority (not the current
//! bridge authority), so the cold key manages the hot settlement key and a
//! compromised hot key cannot rotate control away. Pins: (1) the registry
//! authority can rotate it; (2) a non-authority signer is rejected by
//! `has_one = authority`.

use anchor_lang::prelude::*;
use anchor_lang::{InstructionData, ToAccountMetas};
use paraloom_program::{accounts, instruction, BridgeState};
use solana_program_test::{processor, tokio, ProgramTest};
use solana_sdk::{
    instruction::Instruction,
    signature::{Keypair, Signer},
    transaction::Transaction,
};

mod common;
use common::{add_program_data, add_stake_mint, entry};

#[tokio::test]
async fn set_bridge_authority_rotates_and_rejects_non_authority() {
    let program_id = paraloom_program::ID;
    let mut pt = ProgramTest::new("paraloom_program", program_id, processor!(entry));
    let (program_data_pda, upgrade_authority) = add_program_data(&mut pt, program_id);
    let stake_mint = add_stake_mint(&mut pt, Pubkey::new_unique());
    let (mut banks_client, payer, recent_blockhash) = pt.start().await;

    let (state_pda, _) = Pubkey::find_program_address(&[b"bridge_state"], &program_id);
    let (registry_pda, _) = Pubkey::find_program_address(&[b"validator_registry"], &program_id);

    // initialize — signed by the upgrade authority (#204); bridge_state.authority
    // becomes the upgrade authority.
    let mut tx = Transaction::new_with_payer(
        &[Instruction {
            program_id,
            data: instruction::Initialize {
                program_version: 0x0004_0000,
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
        }],
        Some(&upgrade_authority.pubkey()),
    );
    tx.sign(&[&upgrade_authority], recent_blockhash);
    banks_client.process_transaction(tx).await.unwrap();

    // initialize the validator registry — its `authority` is the cold key that
    // now gates rotation.
    let mut tx = Transaction::new_with_payer(
        &[Instruction {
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
        }],
        Some(&upgrade_authority.pubkey()),
    );
    tx.sign(&[&upgrade_authority], recent_blockhash);
    banks_client.process_transaction(tx).await.unwrap();

    // Negative: a non-authority signer cannot rotate (registry has_one = authority).
    let new_authority = Keypair::new();
    let set_ix = |signer: &Pubkey| Instruction {
        program_id,
        data: instruction::SetBridgeAuthority {
            new_authority: new_authority.pubkey(),
        }
        .data(),
        accounts: accounts::SetBridgeAuthority {
            bridge_state: state_pda,
            validator_registry: registry_pda,
            authority: *signer,
        }
        .to_account_metas(None),
    };

    let mut tx = Transaction::new_with_payer(&[set_ix(&payer.pubkey())], Some(&payer.pubkey()));
    tx.sign(&[&payer], recent_blockhash);
    let res = banks_client.process_transaction(tx).await;
    assert!(
        res.is_err(),
        "a non-authority signer must not rotate the bridge authority"
    );

    // Happy path: the cold registry authority rotates to the new key.
    let mut tx = Transaction::new_with_payer(
        &[set_ix(&upgrade_authority.pubkey())],
        Some(&upgrade_authority.pubkey()),
    );
    tx.sign(&[&upgrade_authority], recent_blockhash);
    banks_client.process_transaction(tx).await.unwrap();

    let state_raw = banks_client.get_account(state_pda).await.unwrap().unwrap();
    let state = BridgeState::try_deserialize(&mut state_raw.data.as_slice()).unwrap();
    assert_eq!(
        state.authority,
        new_authority.pubkey(),
        "bridge authority must be the rotated key"
    );
}

#[tokio::test]
async fn cosign_real_authority_flood_starves_the_leader() {
    let program_id = paraloom_program::ID;
    let mut pt = ProgramTest::new("paraloom_program", program_id, processor!(entry));
    let (program_data_pda, upgrade_authority) = add_program_data(&mut pt, program_id);
    let stake_mint = add_stake_mint(&mut pt, Pubkey::new_unique());
    let (mut banks_client, payer, recent_blockhash) = pt.start().await;

    let (state_pda, _) = Pubkey::find_program_address(&[b"bridge_state"], &program_id);
    let (registry_pda, _) = Pubkey::find_program_address(&[b"validator_registry"], &program_id);

    // Initialize the bridge and registry
    let mut tx = Transaction::new_with_payer(
        &[Instruction {
            program_id,
            data: instruction::Initialize {
                program_version: 0x0004_0000,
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
        }],
        Some(&upgrade_authority.pubkey()),
    );
    tx.sign(&[&upgrade_authority], recent_blockhash);
    banks_client.process_transaction(tx).await.unwrap();

    let mut tx = Transaction::new_with_payer(
        &[Instruction {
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
        }],
        Some(&upgrade_authority.pubkey()),
    );
    tx.sign(&[&upgrade_authority], recent_blockhash);
    banks_client.process_transaction(tx).await.unwrap();

    // Get the real bridge authority
    let state_raw = banks_client.get_account(state_pda).await.unwrap().unwrap();
    let state = BridgeState::try_deserialize(&mut state_raw.data.as_slice()).unwrap();
    let real_authority = state.authority;

    // Register a validator
    let validator = Keypair::new();
    let validator_token = Keypair::new();
    let mut tx = Transaction::new_with_payer(
        &[Instruction {
            program_id,
            data: instruction::RegisterValidator {
                stake_amount: paraloom_program::MIN_VALIDATOR_STAKE,
                token_stake_amount: paraloom_program::RECOMMENDED_MIN_TOKEN_STAKE,
            }
            .data(),
            accounts: accounts::RegisterValidator {
                stake_mint,
                validator_token_account: validator_token.pubkey(),
                stake_token_vault: Pubkey::find_program_address(
                    &[b"stake_token_vault"],
                    &program_id,
                )
                .0,
                token_program: spl_token::id(),
                validator_account: Pubkey::find_program_address(
                    &[b"validator", validator.pubkey().as_ref()],
                    &program_id,
                )
                .0,
                validator_registry: registry_pda,
                validator: validator.pubkey(),
                system_program: solana_sdk::system_program::ID,
            }
            .to_account_metas(None),
        }],
        Some(&validator.pubkey()),
    );
    tx.sign(&[&validator], recent_blockhash);
    banks_client.process_transaction(tx).await.unwrap();

    // The attacker (any registered validator) sends 4 co-sign requests
    // under the real authority, varying only the blockhash
    for i in 0..4 {
        let mut tx = Transaction::new_with_payer(
            &[Instruction {
                program_id,
                data: instruction::CosignSettlement {}.data(),
                accounts: accounts::CosignSettlement {
                    bridge_state: state_pda,
                    validator_registry: registry_pda,
                    authority: real_authority,
                    validator: validator.pubkey(),
                }
                .to_account_metas(None),
            }],
            Some(&validator.pubkey()),
        );
        // Vary the blockhash
        let mut blockhash = recent_blockhash.to_bytes();
        blockhash[0] = 0xA0 + i as u8;
        tx.signatures[0].signers[0] = &validator;
        tx.signatures[0].signature = Some(validator.sign_message(&blockhash).unwrap());
        tx.message.recent_blockhash = blockhash.into();
        banks_client.process_transaction(tx).await.unwrap();
    }

    // The legitimate leader's request is now declined
    let mut tx = Transaction::new_with_payer(
        &[Instruction {
            program_id,
            data: instruction::CosignSettlement {}.data(),
            accounts: accounts::CosignSettlement {
                bridge_state: state_pda,
                validator_registry: registry_pda,
                authority: real_authority,
                validator: validator.pubkey(),
            }
            .to_account_metas(None),
        }],
        Some(&validator.pubkey()),
    );
    let res = banks_client.process_transaction(tx).await;
    assert!(
        res.is_err(),
        "legitimate leader request must be declined after budget exhaustion"
    );
}
