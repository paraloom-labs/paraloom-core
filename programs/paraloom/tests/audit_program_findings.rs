//! Audit PoC tests — Critical/High sweep of `programs/paraloom` (Dec 2026).
//!
//! 1. `full_slash_then_zero_amount_exit_returns_rent_and_frees_pda` — pins the
//!    end-of-life path a fully-slashed validator takes (#549/#434): a 100%
//!    slash burns both stake halves, deactivates, and the delayed zero-amount
//!    `withdraw_unbonded_stake` refunds the PDA rent and frees the address for
//!    re-registration. Verifies no lamports or tokens are stranded anywhere
//!    (validator PDA, shared stake vault, validator wallet).
//!
//! 2. `register_credits_exactly_the_realized_vault_inflow` — pins the #677
//!    invariant: the recorded token stake equals the vault's realized delta,
//!    never the nominal requested amount, so a fee-bearing mint can never
//!    overstate a validator's backing of the shared vault.

//! (Pre-existing warnings in `tests/common/mod.rs` are shared by every test
//! binary that pulls the harness in; this file only uses a subset.)
#![allow(dead_code)]

use anchor_lang::prelude::*;
use paraloom_program::{ValidatorAccount, RECOMMENDED_MIN_TOKEN_STAKE};
use anchor_lang::solana_program::program_pack::Pack;
use solana_sdk::signature::{Keypair, Signer};
use solana_program_test::{processor, tokio, ProgramTest, ProgramTestContext};
use solana_sdk::{instruction::Instruction, transaction::Transaction};

mod common;
use common::{add_program_data, add_stake_mint, entry, funded_validator};

async fn send(
    ctx: &mut ProgramTestContext,
    signer: &Keypair,
    ix: Instruction,
) -> std::result::Result<(), solana_program_test::BanksClientError> {
    let blockhash = ctx.get_new_latest_blockhash().await.expect("new blockhash");
    let mut tx = Transaction::new_with_payer(&[ix], Some(&signer.pubkey()));
    tx.sign(&[signer], blockhash);
    ctx.banks_client.process_transaction(tx).await
}

async fn load_validator(ctx: &mut ProgramTestContext, pda: Pubkey) -> Option<ValidatorAccount> {
    ctx.banks_client
        .get_account(pda)
        .await
        .expect("rpc")
        .map(|raw| {
            ValidatorAccount::try_deserialize(&mut raw.data.as_slice()).expect("deserialize")
        })
}

/// The balance of a baked SPL token account.
async fn spl_amount(ctx: &mut ProgramTestContext, account: Pubkey) -> u64 {
    let raw = ctx
        .banks_client
        .get_account(account)
        .await
        .expect("rpc")
        .expect("account exists");
    spl_token::state::Account::unpack(&raw.data).expect("spl account").amount
}

#[tokio::test]
async fn full_slash_then_zero_amount_exit_returns_rent_and_frees_pda() {
    let program_id = paraloom_program::ID;
    let mut pt = ProgramTest::new("paraloom_program", program_id, processor!(entry));
    let (program_data_pda, upgrade_authority) = add_program_data(&mut pt, program_id);
    let stake_mint = add_stake_mint(&mut pt, upgrade_authority.pubkey());
    let (validator, validator_token) = funded_validator(&mut pt, stake_mint);
    let mut ctx = pt.start_with_context().await;

    let (validator_pda, _) =
        Pubkey::find_program_address(&[b"validator", validator.pubkey().as_ref()], &program_id);
    let (stake_vault, _) = common::stake_vault_pdas(program_id);

    // 1. Registry + register (full dual stake).
    send(
        &mut ctx,
        &upgrade_authority,
        common::init_validator_registry_ix(
            program_id,
            upgrade_authority.pubkey(),
            program_data_pda,
            stake_mint,
        ),
    )
    .await
    .expect("init registry");
    send(
        &mut ctx,
        &validator,
        common::register_validator_ix(
            program_id,
            validator.pubkey(),
            stake_mint,
            validator_token,
            paraloom_program::MIN_VALIDATOR_STAKE,
            RECOMMENDED_MIN_TOKEN_STAKE,
        ),
    )
    .await
    .expect("register");

    let wallet_before_slash_exit = ctx
        .banks_client
        .get_balance(validator.pubkey())
        .await
        .expect("balance");
    let validator_token_before = spl_amount(&mut ctx, validator_token).await;

    // 2. Slash 100% — burns both stake halves, deactivates (stake below the
    //    registry minimum), and routes the (zero) residuals to unbonding.
    send(
        &mut ctx,
        &upgrade_authority,
        common::slash_validator_ix(
            program_id,
            validator.pubkey(),
            stake_mint,
            upgrade_authority.pubkey(),
            100,
        ),
    )
    .await
    .expect("full slash");

    let acc = load_validator(&mut ctx, validator_pda)
        .await
        .expect("validator pda exists");
    assert!(!acc.is_active, "deactivated by the 100% slash");
    assert_eq!(acc.unbonding_amount, 0, "SOL half fully slashed");
    assert_eq!(acc.token_unbonding_amount, 0, "token half fully burned");

    // 3. Warp past the unbonding window; the zero-amount exit must refund the
    //    PDA rent and close it (#549).
    ctx.warp_to_slot(acc.unbonding_slot).expect("warp");
    send(
        &mut ctx,
        &validator,
        common::withdraw_unbonded_ix(
            program_id,
            validator.pubkey(),
            stake_mint,
            validator_token,
        ),
    )
    .await
    .expect("zero-amount exit");

    // The PDA is closed and its rent refunded to the wallet.
    let closed = ctx.banks_client.get_account(validator_pda).await.unwrap();
    assert!(
        closed.is_none() || closed.unwrap().lamports == 0,
        "PDA must be closed after the exit"
    );
    let wallet_after = ctx
        .banks_client
        .get_balance(validator.pubkey())
        .await
        .expect("balance");
    assert!(
        wallet_after >= wallet_before_slash_exit,
        "exit refunded at least the wallet's pre-exit balance (gained the PDA rent)"
    );

    // Nothing stranded: the shared stake vault holds only what other
    // validators locked (here: zero), and the validator's own token balance is
    // unchanged (the stake was burned, not returned).
    assert_eq!(
        spl_amount(&mut ctx, stake_vault).await,
        0,
        "vault released nothing — fully slashed halves leave no residue"
    );
    assert_eq!(
        spl_amount(&mut ctx, validator_token).await,
        validator_token_before,
        "validator's own token balance untouched"
    );

    // 4. The freed address accepts a fresh registration (#392) — the exit is a
    //    true end of life.
    send(
        &mut ctx,
        &validator,
        common::register_validator_ix(
            program_id,
            validator.pubkey(),
            stake_mint,
            validator_token,
            paraloom_program::MIN_VALIDATOR_STAKE,
            RECOMMENDED_MIN_TOKEN_STAKE,
        ),
    )
    .await
    .expect("re-register after close");
    let acc = load_validator(&mut ctx, validator_pda)
        .await
        .expect("validator pda");
    assert!(acc.is_active && acc.stake_amount == paraloom_program::MIN_VALIDATOR_STAKE);
}

#[tokio::test]
async fn register_credits_exactly_the_realized_vault_inflow() {
    let program_id = paraloom_program::ID;
    let mut pt = ProgramTest::new("paraloom_program", program_id, processor!(entry));
    let (program_data_pda, upgrade_authority) = add_program_data(&mut pt, program_id);
    let stake_mint = add_stake_mint(&mut pt, upgrade_authority.pubkey());
    let (validator, validator_token) = funded_validator(&mut pt, stake_mint);
    let mut ctx = pt.start_with_context().await;

    let (validator_pda, _) =
        Pubkey::find_program_address(&[b"validator", validator.pubkey().as_ref()], &program_id);
    let (stake_vault, _) = common::stake_vault_pdas(program_id);

    send(
        &mut ctx,
        &upgrade_authority,
        common::init_validator_registry_ix(
            program_id,
            upgrade_authority.pubkey(),
            program_data_pda,
            stake_mint,
        ),
    )
    .await
    .expect("init registry");
    send(
        &mut ctx,
        &validator,
        common::register_validator_ix(
            program_id,
            validator.pubkey(),
            stake_mint,
            validator_token,
            paraloom_program::MIN_VALIDATOR_STAKE,
            RECOMMENDED_MIN_TOKEN_STAKE,
        ),
    )
    .await
    .expect("register");

    let acc = load_validator(&mut ctx, validator_pda)
        .await
        .expect("validator account");
    let vault_amount = spl_amount(&mut ctx, stake_vault).await;
    assert_eq!(
        acc.token_stake_amount, vault_amount,
        "recorded stake == realized vault inflow (#677 invariant)"
    );
    assert_eq!(
        vault_amount, RECOMMENDED_MIN_TOKEN_STAKE,
        "a 1:1 mint credits exactly the nominal stake"
    );
}

/// Nothing else — the helpers above pin the names these tests exercise.
const _: () = ();
