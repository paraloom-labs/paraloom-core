//! Paraloom Solana Program
//!
//! Handles deposits into and withdrawals from the Paraloom privacy layer

use anchor_lang::prelude::*;
use anchor_lang::solana_program::bpf_loader_upgradeable;
use anchor_spl::token_interface::{
    self, Burn, Mint, TokenAccount, TokenInterface, TransferChecked,
};

mod groth16;
pub mod merkle_tree;
mod quorum;
pub mod transact_fixture_data;
pub mod transact_spl_fixture_data;
mod transact_verifier;
mod transact_vk_data;

declare_id!("8gPsRSm1CAw38mfzc1bcLMUXyFN7LnS8k6CV5hPUTWrP");

pub const MIN_VALIDATOR_STAKE: u64 = 1_000_000_000; // 1 SOL for devnet testing

/// Recommended PARALOOM-token stake floor for the dual-stake (tokenomics.mdx):
/// 1,000,000 PARALOOM = 1e12 base units at 6 decimals, roughly at parity with
/// the 1-SOL floor at launch prices. The token is slashable collateral and a
/// demand sink — a validator slot requires locking it — while the SOL stake
/// keeps the attack cost high even when the token is thin/volatile.
///
/// This constant is NOT enforced directly. The ENFORCED floor is the config
/// field [`ValidatorRegistry::min_token_stake`], set by the cold/DAO authority
/// via `set_min_token_stake` so it can track the token's price without a
/// redeploy. Both `initialize_validator_registry` and
/// `reset_validator_registry` start that field at this value, so the gate
/// begins closed and opens only when the authority lowers it on purpose —
/// unlike the deposit cap, where 0 is the closed state.
pub const RECOMMENDED_MIN_TOKEN_STAKE: u64 = 1_000_000_000_000;

/// Slots a validator's stake stays locked after it unregisters (or is slashed
/// below the minimum) before it can be withdrawn. ~1 day at ~2.5 slots/s. The
/// window keeps the stake reachable by slashing while any misbehavior it
/// co-signed can still be proven, so quorum stake is real at-risk capital and
/// not free to weaponize (register → co-sign → instantly unregister).
pub const UNBONDING_SLOTS: u64 = 216_000;

/// Upper bound on the settlement proof blob. A BN254 Groth16 proof in the
/// `alt_bn128` wire form is exactly 256 bytes (see
/// [`transact_verifier::WIRE_PROOF_LEN`]); the cap rejects oversized blobs that
/// would only bloat the transaction (flagged alongside #178).
pub const MAX_PROOF_LEN: usize = 256;

/// Withdrawal fee, in basis points of the withdrawn amount (25 bps = 0.25%).
/// The fee is credited to the validator that settles the withdrawal — the
/// signer that gathered the BFT quorum and submitted the proof — so the
/// people running the network are the people earning from it. No founder
/// account sits in the withdraw path. The fee stays in the vault and is
/// pulled out by the earner through `claim_rewards`.
pub const WITHDRAWAL_FEE_BPS: u64 = 25;

/// Verify a BPFLoaderUpgradeable `ProgramData` account's upgrade authority
/// matches `expected` (#204). Closes the init front-run race: only the wallet
/// holding the program's upgrade authority can call the `initialize_*`
/// instructions. Parses the canonical
/// `bincode(UpgradeableLoaderState::ProgramData)` layout manually so this gate
/// adds no extra dependency to the on-chain binary:
///
/// ```text
///   bytes  0..4   : u32 LE enum tag (= 3 for `ProgramData`)
///   bytes  4..12  : u64 LE slot                (unused here)
///   byte  12      : `Option<Pubkey>` discriminator (1 = Some, 0 = None)
///   bytes 13..45  : 32-byte upgrade authority pubkey (when Some)
/// ```
fn check_upgrade_authority(program_data: &UncheckedAccount, expected: &Pubkey) -> Result<()> {
    require!(
        program_data.owner == &bpf_loader_upgradeable::id(),
        BridgeError::UnauthorizedInit
    );
    let data = program_data.try_borrow_data()?;
    require!(data.len() >= 45, BridgeError::UnauthorizedInit);
    let tag = u32::from_le_bytes(data[0..4].try_into().unwrap());
    require!(tag == 3, BridgeError::UnauthorizedInit); // ProgramData variant
    require!(data[12] == 1, BridgeError::UnauthorizedInit); // Some(_)
    let authority_bytes: [u8; 32] = data[13..45].try_into().unwrap();
    let actual = Pubkey::from(authority_bytes);
    require!(&actual == expected, BridgeError::UnauthorizedInit);
    Ok(())
}

/// Reject a non-canonical nullifier encoding (audit: on-chain replay via a
/// non-injective field lift). The proof's public input is
/// `Fr::from_le_bytes_mod_order(nullifier)`, which maps both `n` and `n + p`
/// (`p` = the BN254 scalar modulus) to the same field element, while the replay
/// defence — the nullifier PDA seed — keys on the *raw* bytes. So a spent note
/// could be settled a second time under `n + p`. Requiring the raw bytes to be
/// the canonical little-endian encoding of their reduced field element restores
/// the 1:1 byte↔field correspondence the off-chain code already maintains.
fn require_canonical_nullifier(nullifier: &[u8; 32]) -> Result<()> {
    require_canonical_field(nullifier, BridgeError::NonCanonicalNullifier)
}

/// Reject a 32-byte value that is not the canonical little-endian encoding of
/// its reduced BN254 scalar field element. `Fr::from_le_bytes_mod_order` is
/// non-injective (it maps both `n` and `n + p` to the same element), so any
/// value later keyed on its raw bytes, appended to the tree, or matched against
/// a stored root must be canonical for the byte↔field correspondence the
/// off-chain verifier maintains to hold on chain as well.
fn require_canonical_field(value: &[u8; 32], error: BridgeError) -> Result<()> {
    use ark_ff::{BigInteger, PrimeField};
    let reduced = ark_bn254::Fr::from_le_bytes_mod_order(value);
    let canonical = reduced.into_bigint().to_bytes_le();
    // `require!` only accepts a literal error variant, so return explicitly to
    // let the caller pass the field-specific error code.
    if canonical.as_slice() != value.as_slice() {
        return Err(error.into());
    }
    Ok(())
}

/// Asset id of native SOL (#235): the all-zero 32 bytes. SPL assets use their
/// mint's pubkey bytes instead.
pub const NATIVE_SOL_ASSET: [u8; 32] = [0u8; 32];

/// External-data hash binding a `transact` settlement to its destination and
/// signed external amount (circuit v3, finding D). The prover computes the
/// same hash off-chain and feeds it as the `ext_data_hash` public input, so a
/// settling validator cannot redirect the payout or change the amount even
/// though it holds the settlement authority.
fn transact_ext_data_hash(recipient: &Pubkey, ext_amount: i64) -> [u8; 32] {
    anchor_lang::solana_program::hash::hashv(&[recipient.as_ref(), &ext_amount.to_le_bytes()])
        .to_bytes()
}

/// Little-endian BN254 field encoding of the signed `ext_amount`, matching the
/// circuit's `public_amount` (`sumOut - sumIn`): a withdrawal (`ext_amount <
/// 0`) encodes as `p - |ext_amount|`. Deriving `public_amount` on-chain from
/// `ext_amount` — instead of accepting it as a free argument — binds the funds
/// actually moved to the balance the owner proved. A free `public_amount`
/// would let a submitter prove a small net spend yet withdraw a larger
/// `ext_amount`, stealing the difference.
fn public_amount_bytes(ext_amount: i64) -> [u8; 32] {
    use ark_ff::{BigInteger, PrimeField};
    let magnitude = ark_bn254::Fr::from(ext_amount.unsigned_abs());
    let field = if ext_amount < 0 {
        -magnitude
    } else {
        magnitude
    };
    let mut out = [0u8; 32];
    let le = field.into_bigint().to_bytes_le();
    out[..le.len()].copy_from_slice(&le);
    out
}

#[program]
pub mod paraloom_program {
    use super::*;

    /// Initialize the bridge state.
    ///
    /// `program_version` is recorded so an L2 binary can verify it is
    /// talking to the on-chain program version it was compiled
    /// against (#69 follow-up to audit #9). Version mismatches are an
    /// L2 startup precondition; mismatched binaries refuse to send
    /// instructions rather than risk a silently incompatible call.
    pub fn initialize(
        ctx: Context<Initialize>,
        program_version: u32,
        initial_merkle_root: [u8; 32],
    ) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;
        let bridge_state = &mut ctx.accounts.bridge_state;
        bridge_state.program_version = program_version;
        bridge_state.authority = ctx.accounts.authority.key();
        bridge_state.total_deposited = 0;
        bridge_state.total_withdrawn = 0;
        bridge_state.deposit_count = 0;
        bridge_state.withdrawal_count = 0;
        bridge_state.paused = false;
        bridge_state.merkle_root = initial_merkle_root;
        // Fail closed: the pool accepts no deposits until the cold authority
        // sets a cap via `set_deposit_cap`. A fresh deploy is never silently
        // uncapped (which would be the exact unbounded-loss risk the cap
        // exists to remove).
        bridge_state.deposit_cap = 0;

        msg!(
            "Bridge initialized with merkle root, program_version={}",
            program_version
        );
        Ok(())
    }

    /// Deposit SOL and append the resulting note commitment to the on-chain
    /// tree (circuit v3, #350).
    ///
    /// Deprecated for new deposits (#1774): the note opening (`pubkey`,
    /// `blinding`) travels in cleartext instruction data, so anyone reading
    /// the transaction learns the shielded owner of every deposit — including
    /// the private-swap re-shield, whose "fresh unlinkable" address is linked
    /// straight back to the user's shielded identity. New deposits should go
    /// through [`transact`] with `ext_amount > 0`, which publishes only the
    /// two output commitments. Kept for compatibility until the wallet and
    /// relayer migrate off it; do not build new deposit flows on this.
    ///
    /// The v3 deposit: moves `amount` into the vault and appends the note
    /// commitment — computed on-chain as `Poseidon(4)([amount, pubkey, blinding,
    /// asset])` — to the program-owned Merkle tree. Computing the commitment
    /// here binds the appended leaf to the amount actually deposited, so a
    /// depositor cannot append a leaf claiming more value than it paid in. The
    /// emitted event carries the leaf index so the wallet learns where its note
    /// landed. Permissionless (the depositor's own funds), no proof or quorum —
    /// a deposit only *adds* value and creates a note the depositor controls.
    pub fn deposit_note(
        ctx: Context<DepositNote>,
        amount: u64,
        pubkey: [u8; 32],
        blinding: [u8; 32],
    ) -> Result<()> {
        require!(!ctx.accounts.bridge_state.paused, BridgeError::BridgePaused);
        require!(amount > 0, BridgeError::InvalidAmount);

        // The commitment is a Poseidon hash of `pubkey`/`blinding`, and the
        // syscall reduces any input >= the field modulus mod p. A non-canonical
        // value would hash to the same leaf as its reduced form, but the wallet
        // stores the raw bytes and later witnesses them when proving the spend,
        // so the witness would diverge from the committed leaf and the note
        // would be unspendable. Reject non-canonical inputs before hashing, at
        // parity with the checks `transact` already applies to its field inputs.
        require_canonical_field(&pubkey, BridgeError::NonCanonicalFieldElement)?;
        require_canonical_field(&blinding, BridgeError::NonCanonicalFieldElement)?;

        // TVL cap: refuse any deposit that would push the vault's *current*
        // balance past `deposit_cap`, bounding total funds-at-risk to the cap.
        // Checked against the live vault balance (not cumulative deposits) and
        // before moving funds, so a rejected deposit never touches the vault.
        // Cap starts at 0 (deposits closed) until the cold authority raises it.
        let projected_vault_balance = ctx
            .accounts
            .bridge_vault
            .lamports()
            .checked_add(amount)
            .ok_or(BridgeError::InvalidAmount)?;
        require!(
            projected_vault_balance <= ctx.accounts.bridge_state.deposit_cap,
            BridgeError::DepositCapExceeded
        );

        let transfer_ix = anchor_lang::solana_program::system_instruction::transfer(
            &ctx.accounts.depositor.key(),
            &ctx.accounts.bridge_vault.key(),
            amount,
        );
        anchor_lang::solana_program::program::invoke(
            &transfer_ix,
            &[
                ctx.accounts.depositor.to_account_info(),
                ctx.accounts.bridge_vault.to_account_info(),
                ctx.accounts.system_program.to_account_info(),
            ],
        )?;

        let commitment =
            crate::merkle_tree::commitment(amount, &pubkey, &blinding, &NATIVE_SOL_ASSET)?;
        let mut tree = ctx.accounts.merkle_tree.load_mut()?;
        let leaf_index = tree.next_index;
        tree.append(commitment)?;

        let bridge_state = &mut ctx.accounts.bridge_state;
        bridge_state.total_deposited = bridge_state
            .total_deposited
            .checked_add(amount)
            .ok_or(BridgeError::InvalidAmount)?;
        bridge_state.deposit_count = bridge_state.deposit_count.saturating_add(1);

        emit!(DepositNoteEvent {
            depositor: ctx.accounts.depositor.key(),
            amount,
            commitment,
            leaf_index,
            timestamp: Clock::get()?.unix_timestamp,
        });

        msg!("Deposit note appended at leaf {}", leaf_index);
        Ok(())
    }

    /// Unified v3 settlement: spend two input notes, create two output notes,
    /// and move `ext_amount` lamports across the pool boundary (#350).
    ///
    /// This is the circuit-v3 money path. Unlike `withdraw`/`shielded_transfer`
    /// (which advance an *off-chain* root the leader supplies), `transact`
    /// proves membership against the program's own on-chain incremental tree
    /// and appends the two output commitments itself, so the tree the proof is
    /// checked against and the tree the outputs land in are the same account —
    /// an attacker cannot cite a root the program never published (audit #1).
    ///
    /// `ext_amount` is the signed external flow: `< 0` withdraws `|ext_amount|`
    /// from the vault to `recipient` (minus the validator fee), `== 0` is a
    /// pure shielded transfer that moves no external funds, `> 0` is a private
    /// deposit (#1774): the `depositor` signer pays `ext_amount` into the vault
    /// and the proof's two output commitments are the only public trace of the
    /// new notes — the note opening (`pubkey`, `blinding`) never leaves the
    /// depositor, unlike `deposit_note`, which publishes it in cleartext
    /// instruction data. The circuit already supports this (two zero-amount
    /// dummy inputs, `public_amount = +deposit`); the program just refused it.
    ///
    /// Settlement is quorum-gated exactly like `withdraw` (#260): the signer
    /// must be a registered validator and a supermajority of validators must
    /// co-sign, passed as `(wallet, validator PDA)` pairs in
    /// `remaining_accounts`. No single key can settle alone.
    pub fn transact(
        ctx: Context<Transact>,
        nullifiers: [[u8; 32]; 2],
        output_commitments: [[u8; 32]; 2],
        root: [u8; 32],
        ext_amount: i64,
        proof: Vec<u8>,
    ) -> Result<()> {
        let bridge_state = &mut ctx.accounts.bridge_state;

        require!(!bridge_state.paused, BridgeError::BridgePaused);
        require!(!proof.is_empty(), BridgeError::InvalidProof);
        require!(proof.len() <= MAX_PROOF_LEN, BridgeError::ProofTooLarge);

        // A deposit (`ext_amount > 0`) needs its funder: the `depositor`
        // signer pays `ext_amount` into the vault (leg below). Withdrawals
        // and pure transfers need no funder, so the account stays optional
        // and existing callers pass nothing (#1774).
        if ext_amount > 0 {
            require!(
                ctx.accounts.depositor.is_some(),
                BridgeError::InvalidAmount
            );
        }

        // Both nullifiers must be canonical field elements and distinct. The
        // circuit already enforces distinctness, and the two nullifier PDAs
        // are `init`ed (so a repeat across transactions fails), but rejecting a
        // duplicate here gives a clear error instead of a PDA collision.
        require_canonical_nullifier(&nullifiers[0])?;
        require_canonical_nullifier(&nullifiers[1])?;
        require!(
            nullifiers[0] != nullifiers[1],
            BridgeError::DuplicateNullifier
        );

        // Parity with the off-chain verifier: the output commitments and the
        // tree root are BN254 field elements, so reject any non-canonical
        // encoding before it is proof-checked, appended to the tree, or matched
        // against the root ring buffer. Not security-critical on its own
        // (commitments are not PDA seeds like nullifiers, and `is_known_root`
        // already rejects an unknown root), but it fails fast and keeps the
        // on-chain input validation at parity with off-chain. (#418)
        require_canonical_field(
            &output_commitments[0],
            BridgeError::NonCanonicalFieldElement,
        )?;
        require_canonical_field(
            &output_commitments[1],
            BridgeError::NonCanonicalFieldElement,
        )?;
        require_canonical_field(&root, BridgeError::NonCanonicalFieldElement)?;

        // The proof proves the spent notes are members of `root`; that root
        // must be one the program actually published (ring buffer), so a spend
        // cannot be proven against a fabricated tree state (audit #1).
        require!(
            ctx.accounts.merkle_tree.load()?.is_known_root(root),
            BridgeError::UnknownMerkleRoot
        );

        // Bind the settlement to the recipient and signed amount (finding D),
        // and derive `public_amount` from `ext_amount` so the funds moved can
        // never exceed the balance the owner proved (see `public_amount_bytes`).
        let ext_data_hash = transact_ext_data_hash(&ctx.accounts.recipient.key(), ext_amount);
        let public_amount = public_amount_bytes(ext_amount);

        // Reject an inactive settling validator up front, before any expensive
        // work (quorum + Groth16 verify + tree appends). A deactivated or
        // compromised validator would otherwise burn ~250K CU on a settlement
        // that fails anyway at the later `is_active` gate (#594).
        require!(
            ctx.accounts.validator_account.is_active,
            BridgeError::ValidatorNotActive
        );

        // Supermajority co-sign (#260) — no single key settles.
        quorum::verify_validator_quorum(
            ctx.program_id,
            &ctx.accounts.validator_registry,
            // The settling `authority` is excluded from its own quorum, so a
            // supermajority of *independent* validator stake must co-sign.
            &ctx.accounts.authority.key(),
            if ctx.accounts.validator_account.is_active {
                ctx.accounts.validator_account.stake_amount
            } else {
                0
            },
            ctx.remaining_accounts,
        )?;

        // Verify the v3 Groth16 proof against the eight public inputs, in the
        // circuit's `new_input` order.
        require!(
            transact_verifier::verify_transact(
                &root,
                &public_amount,
                &ext_data_hash,
                &NATIVE_SOL_ASSET,
                &nullifiers[0],
                &nullifiers[1],
                &output_commitments[0],
                &output_commitments[1],
                &proof,
            ),
            BridgeError::InvalidProof
        );

        // Record both input nullifiers (double-spend defense). The PDAs are
        // `init`ed in `Transact`, so a note already spent on either the
        // `withdraw`, `shielded_transfer` or `transact` path fails here.
        let now = Clock::get()?.unix_timestamp;
        let settlement_id = bridge_state.withdrawal_count.saturating_add(1);
        let nf0 = &mut ctx.accounts.nullifier_account_0;
        nf0.nullifier = nullifiers[0];
        nf0.used_at = now;
        nf0.withdrawal_id = settlement_id;
        let nf1 = &mut ctx.accounts.nullifier_account_1;
        nf1.nullifier = nullifiers[1];
        nf1.used_at = now;
        nf1.withdrawal_id = settlement_id;

        // Append both output commitments to the on-chain tree. `root` (the
        // pre-append root the proof was checked against) is untouched; the new
        // notes extend the tree for future spends.
        let mut tree = ctx.accounts.merkle_tree.load_mut()?;
        tree.append(output_commitments[0])?;
        let new_root = tree.append(output_commitments[1])?;
        drop(tree);

        // Move external funds. `ext_amount < 0` withdraws from the vault; the
        // settling validator earns the same 25 bps fee as `withdraw`.
        // `is_active` was already checked up front (#594); the settling
        // validator is guaranteed active here.
        let validator_account = &mut ctx.accounts.validator_account;

        let mut fee = 0u64;
        if ext_amount < 0 {
            let gross = ext_amount.unsigned_abs();
            fee = gross
                .checked_mul(WITHDRAWAL_FEE_BPS)
                .and_then(|v| v.checked_div(10_000))
                .ok_or(BridgeError::InvalidAmount)?;
            let payout = gross - fee;

            // The vault is a system account and must stay rent-exempt after the
            // payout. Guard on `payout + rent_floor`, not `gross`: only `payout`
            // leaves (the fee stays), so a `gross`-only guard let the balance
            // drop to `fee` — below the rent floor — and the runtime then
            // rejected the whole transaction. Guarding on the retained balance
            // turns that spurious liveness failure into a clean InsufficientFunds
            // (paraloom-core#761).
            let vault_balance = ctx.accounts.bridge_vault.lamports();
            let rent_floor = Rent::get()?.minimum_balance(0);
            require!(
                vault_balance >= payout.saturating_add(rent_floor),
                BridgeError::InsufficientFunds
            );

            let vault_bump = ctx.bumps.bridge_vault;
            let seeds = &[b"bridge_vault".as_ref(), &[vault_bump]];
            let signer_seeds = &[&seeds[..]];
            anchor_lang::system_program::transfer(
                CpiContext::new_with_signer(
                    ctx.accounts.system_program.to_account_info(),
                    anchor_lang::system_program::Transfer {
                        from: ctx.accounts.bridge_vault.to_account_info(),
                        to: ctx.accounts.recipient.to_account_info(),
                    },
                    signer_seeds,
                ),
                payout,
            )?;
            validator_account.pending_rewards = validator_account
                .pending_rewards
                .checked_add(fee)
                .ok_or(BridgeError::InvalidAmount)?;

            // Maintain the public withdrawal-volume aggregate, mirroring
            // `total_deposited` on the deposit side. Checked, though a vault
            // balance this large is unreachable.
            bridge_state.total_withdrawn = bridge_state
                .total_withdrawn
                .checked_add(gross)
                .ok_or(BridgeError::InvalidAmount)?;
        } else if ext_amount > 0 {
            // Private deposit (#1774): move `ext_amount` lamports from the
            // `depositor` signer into the vault. The proof already binds
            // `public_amount` (= `ext_amount`, `sumOut - sumIn` over two
            // zero-amount dummy inputs), so the deposited value can never
            // exceed what the depositor paid in, and the note opening stays
            // off-chain: only the two output commitments are public. No
            // validator fee on the way in, mirroring `deposit_note`.
            let deposit = ext_amount as u64;
            let depositor = ctx
                .accounts
                .depositor
                .as_ref()
                .ok_or(BridgeError::InvalidAmount)?;

            // TVL cap, exactly like `deposit_note`: refuse any deposit that
            // would push the vault's *current* balance past `deposit_cap`.
            let projected_vault_balance = ctx
                .accounts
                .bridge_vault
                .lamports()
                .checked_add(deposit)
                .ok_or(BridgeError::InvalidAmount)?;
            require!(
                projected_vault_balance <= bridge_state.deposit_cap,
                BridgeError::DepositCapExceeded
            );

            let transfer_ix = anchor_lang::solana_program::system_instruction::transfer(
                &depositor.key(),
                &ctx.accounts.bridge_vault.key(),
                deposit,
            );
            anchor_lang::solana_program::program::invoke(
                &transfer_ix,
                &[
                    depositor.to_account_info(),
                    ctx.accounts.bridge_vault.to_account_info(),
                    ctx.accounts.system_program.to_account_info(),
                ],
            )?;

            bridge_state.total_deposited = bridge_state
                .total_deposited
                .checked_add(deposit)
                .ok_or(BridgeError::InvalidAmount)?;
            bridge_state.deposit_count = bridge_state.deposit_count.saturating_add(1);
        }

        // Every settled transact is one verified task; keep the pair
        // (`total_tasks_verified`, `successful_verifications`) both live so a
        // derived success rate is well-defined rather than dividing by zero.
        validator_account.total_tasks_verified =
            validator_account.total_tasks_verified.saturating_add(1);
        validator_account.successful_verifications =
            validator_account.successful_verifications.saturating_add(1);
        validator_account.last_active = now;
        // NOTE: this is the monotonic *settlement* counter (it seeds
        // `settlement_id` for every transact, including pure shielded transfers
        // where `ext_amount == 0`), not a count of withdrawals only.
        bridge_state.withdrawal_count = settlement_id;

        emit!(TransactEvent {
            nullifier0: nullifiers[0],
            nullifier1: nullifiers[1],
            out_commitment0: output_commitments[0],
            out_commitment1: output_commitments[1],
            new_root,
            ext_amount,
            fee,
            recipient: ctx.accounts.recipient.key(),
            timestamp: now,
            settlement_id,
        });

        msg!(
            "Transact settled: ext_amount {}, fee {} to validator {}",
            ext_amount,
            fee,
            validator_account.validator
        );
        Ok(())
    }

    /// SPL analogue of [`transact`] (#779): spend two shielded-token notes and,
    /// on a withdraw (`ext_amount < 0`), pay `mint` out of that mint's
    /// `asset_vault` instead of lamports out of `bridge_vault`. On a deposit
    /// (`ext_amount > 0`, #1774) it is the private analogue of
    /// [`deposit_note_spl`]: the `depositor` pays `ext_amount` of `mint` from
    /// its token account into the `asset_vault`, and only the two output
    /// commitments are public — the note opening never leaves the depositor.
    ///
    /// Kept as a separate instruction rather than a branch inside `transact` so
    /// the live native money path is byte-for-byte unchanged. Everything that
    /// makes settlement safe is identical: the same on-chain tree + known-root
    /// ring buffer, the same nullifier PDAs (shared `b"nullifier"` namespace, so
    /// a note cannot be double-spent across the native and SPL paths), the same
    /// supermajority quorum, and the same v3 Groth16 verifier — only the `asset`
    /// public input changes from the all-zero native asset to the mint bytes.
    /// The proof is therefore bound to this exact mint, and `asset_vault` is
    /// derived from the same `mint`, so a note can only be paid from the vault
    /// of the asset it was shielded into.
    pub fn transact_spl(
        ctx: Context<TransactSpl>,
        nullifiers: [[u8; 32]; 2],
        output_commitments: [[u8; 32]; 2],
        root: [u8; 32],
        ext_amount: i64,
        proof: Vec<u8>,
    ) -> Result<()> {
        let bridge_state = &mut ctx.accounts.bridge_state;

        require!(!bridge_state.paused, BridgeError::BridgePaused);
        require!(!proof.is_empty(), BridgeError::InvalidProof);
        require!(proof.len() <= MAX_PROOF_LEN, BridgeError::ProofTooLarge);

        // A deposit (`ext_amount > 0`) needs its funder and the per-asset
        // config for the cap: the `depositor` signer, its token account, and
        // `asset_config` (leg below). Withdrawals and pure transfers need
        // none of them, so all three stay optional (#1774).
        if ext_amount > 0 {
            require!(
                ctx.accounts.depositor.is_some()
                    && ctx.accounts.depositor_token_account.is_some()
                    && ctx.accounts.asset_config.is_some(),
                BridgeError::InvalidAmount
            );
        }

        require_canonical_nullifier(&nullifiers[0])?;
        require_canonical_nullifier(&nullifiers[1])?;
        require!(
            nullifiers[0] != nullifiers[1],
            BridgeError::DuplicateNullifier
        );
        require_canonical_field(
            &output_commitments[0],
            BridgeError::NonCanonicalFieldElement,
        )?;
        require_canonical_field(
            &output_commitments[1],
            BridgeError::NonCanonicalFieldElement,
        )?;
        require_canonical_field(&root, BridgeError::NonCanonicalFieldElement)?;

        require!(
            ctx.accounts.merkle_tree.load()?.is_known_root(root),
            BridgeError::UnknownMerkleRoot
        );

        // Bind the settlement to the recipient token account + signed amount.
        // The asset is bound separately via the `asset` public input below, and
        // the recipient token account address is mint-specific, so a proof for
        // one asset cannot redirect another's vault.
        let ext_data_hash = transact_ext_data_hash(
            &ctx.accounts.recipient_token_account.key(),
            ext_amount,
        );
        let public_amount = public_amount_bytes(ext_amount);
        let asset = crate::merkle_tree::mint_to_asset(&ctx.accounts.mint.key())?;

        require!(
            ctx.accounts.validator_account.is_active,
            BridgeError::ValidatorNotActive
        );

        quorum::verify_validator_quorum(
            ctx.program_id,
            &ctx.accounts.validator_registry,
            &ctx.accounts.authority.key(),
            if ctx.accounts.validator_account.is_active {
                ctx.accounts.validator_account.stake_amount
            } else {
                0
            },
            ctx.remaining_accounts,
        )?;

        require!(
            transact_verifier::verify_transact(
                &root,
                &public_amount,
                &ext_data_hash,
                &asset,
                &nullifiers[0],
                &nullifiers[1],
                &output_commitments[0],
                &output_commitments[1],
                &proof,
            ),
            BridgeError::InvalidProof
        );

        let now = Clock::get()?.unix_timestamp;
        let settlement_id = bridge_state.withdrawal_count.saturating_add(1);
        let nf0 = &mut ctx.accounts.nullifier_account_0;
        nf0.nullifier = nullifiers[0];
        nf0.used_at = now;
        nf0.withdrawal_id = settlement_id;
        let nf1 = &mut ctx.accounts.nullifier_account_1;
        nf1.nullifier = nullifiers[1];
        nf1.used_at = now;
        nf1.withdrawal_id = settlement_id;

        let mut tree = ctx.accounts.merkle_tree.load_mut()?;
        tree.append(output_commitments[0])?;
        let new_root = tree.append(output_commitments[1])?;
        drop(tree);

        let validator_account = &mut ctx.accounts.validator_account;

        let mut fee = 0u64;
        if ext_amount < 0 {
            let gross = ext_amount.unsigned_abs();
            fee = gross
                .checked_mul(WITHDRAWAL_FEE_BPS)
                .and_then(|v| v.checked_div(10_000))
                .ok_or(BridgeError::InvalidAmount)?;
            let payout = gross - fee;

            // Token accounts are independently rent-exempt, so unlike the native
            // vault there is no rent floor to reserve; the vault just needs the
            // gross balance.
            require!(
                ctx.accounts.asset_vault.amount >= gross,
                BridgeError::InsufficientFunds
            );

            let vault_authority_bump = ctx.bumps.asset_vault_authority;
            let seeds = &[b"asset_vault_authority".as_ref(), &[vault_authority_bump]];
            let signer_seeds = &[&seeds[..]];

            // Payout to the recipient token account (bound into the proof).
            token_interface::transfer_checked(
                CpiContext::new_with_signer(
                    ctx.accounts.token_program.to_account_info(),
                    TransferChecked {
                        from: ctx.accounts.asset_vault.to_account_info(),
                        mint: ctx.accounts.mint.to_account_info(),
                        to: ctx.accounts.recipient_token_account.to_account_info(),
                        authority: ctx.accounts.asset_vault_authority.to_account_info(),
                    },
                    signer_seeds,
                ),
                payout,
                ctx.accounts.mint.decimals,
            )?;

            // Settling-validator fee, paid in the withdrawn asset to the
            // validator's own token account (constrained to `authority` in the
            // accounts struct). The native path credits lamport `pending_rewards`
            // for a later claim; here the token fee is paid inline.
            if fee > 0 {
                token_interface::transfer_checked(
                    CpiContext::new_with_signer(
                        ctx.accounts.token_program.to_account_info(),
                        TransferChecked {
                            from: ctx.accounts.asset_vault.to_account_info(),
                            mint: ctx.accounts.mint.to_account_info(),
                            to: ctx.accounts.fee_token_account.to_account_info(),
                            authority: ctx.accounts.asset_vault_authority.to_account_info(),
                        },
                        signer_seeds,
                    ),
                    fee,
                    ctx.accounts.mint.decimals,
                )?;
            }
        } else if ext_amount > 0 {
            // Private SPL deposit (#1774): mirror `deposit_note_spl` — move
            // `ext_amount` of `mint` from the `depositor`'s token account into
            // the `asset_vault`, under the same per-asset cap and
            // fee-on-transfer guard, but with the note opening kept off-chain
            // (only the two output commitments are public). No validator fee
            // on the way in, mirroring `deposit_note_spl`.
            let deposit = ext_amount as u64;
            let config = ctx
                .accounts
                .asset_config
                .as_mut()
                .ok_or(BridgeError::InvalidAmount)?;
            let depositor = ctx
                .accounts
                .depositor
                .as_ref()
                .ok_or(BridgeError::InvalidAmount)?;
            let depositor_token_account = ctx
                .accounts
                .depositor_token_account
                .as_ref()
                .ok_or(BridgeError::InvalidAmount)?;
            // The token account is unconstrained in the struct (Anchor cannot
            // constrain one optional account against another), so pin it here:
            // it must hold this mint and belong to the depositing signer.
            require!(
                depositor_token_account.mint == ctx.accounts.mint.key(),
                BridgeError::InvalidAmount
            );
            require!(
                depositor_token_account.owner == depositor.key(),
                BridgeError::InvalidAmount
            );

            // Per-asset TVL cap, exactly like `deposit_note_spl`.
            let projected_vault_balance = ctx
                .accounts
                .asset_vault
                .amount
                .checked_add(deposit)
                .ok_or(BridgeError::InvalidAmount)?;
            require!(
                projected_vault_balance <= config.deposit_cap,
                BridgeError::DepositCapExceeded
            );

            let balance_before = ctx.accounts.asset_vault.amount;
            token_interface::transfer_checked(
                CpiContext::new(
                    ctx.accounts.token_program.to_account_info(),
                    TransferChecked {
                        from: depositor_token_account.to_account_info(),
                        mint: ctx.accounts.mint.to_account_info(),
                        to: ctx.accounts.asset_vault.to_account_info(),
                        authority: depositor.to_account_info(),
                    },
                ),
                deposit,
                ctx.accounts.mint.decimals,
            )?;

            // Reject fee-on-transfer mints, exactly like `deposit_note_spl`:
            // the vault must have received exactly `deposit`.
            ctx.accounts.asset_vault.reload()?;
            let realized = ctx
                .accounts
                .asset_vault
                .amount
                .checked_sub(balance_before)
                .ok_or(BridgeError::InvalidAmount)?;
            require!(realized == deposit, BridgeError::InvalidAmount);

            config.total_deposited = config
                .total_deposited
                .checked_add(deposit)
                .ok_or(BridgeError::InvalidAmount)?;
            config.deposit_count = config.deposit_count.saturating_add(1);
        }

        validator_account.total_tasks_verified =
            validator_account.total_tasks_verified.saturating_add(1);
        validator_account.successful_verifications =
            validator_account.successful_verifications.saturating_add(1);
        validator_account.last_active = now;
        bridge_state.withdrawal_count = settlement_id;

        emit!(TransactEvent {
            nullifier0: nullifiers[0],
            nullifier1: nullifiers[1],
            out_commitment0: output_commitments[0],
            out_commitment1: output_commitments[1],
            new_root,
            ext_amount,
            fee,
            recipient: ctx.accounts.recipient_token_account.key(),
            timestamp: now,
            settlement_id,
        });

        msg!(
            "Transact SPL settled: mint {}, ext_amount {}, fee {}",
            ctx.accounts.mint.key(),
            ext_amount,
            fee
        );
        Ok(())
    }

    /// Pause the bridge
    pub fn pause(ctx: Context<Pause>) -> Result<()> {
        let bridge_state = &mut ctx.accounts.bridge_state;
        bridge_state.paused = true;

        msg!("Bridge paused");
        Ok(())
    }

    /// Unpause the bridge
    pub fn unpause(ctx: Context<Pause>) -> Result<()> {
        let bridge_state = &mut ctx.accounts.bridge_state;
        bridge_state.paused = false;

        msg!("Bridge unpaused");
        Ok(())
    }

    /// Rotate the bridge settlement authority to a new key.
    ///
    /// `initialize` (#204) pins the bridge authority to the program's upgrade
    /// authority at genesis, to close the init front-run race. But ongoing
    /// settlement (`transact`, `has_one = authority`) is performed by a
    /// node-resident validator key — which must NOT be the upgrade authority
    /// sitting on a public
    /// host. This hands settlement control from the genesis authority to the
    /// operating validator (a staked, slashable key), keeping the upgrade
    /// authority offline. Gated on the COLD registry authority (not the current
    /// bridge authority), so the cold key always manages the hot settlement key
    /// and a compromised hot key cannot rotate control away.
    pub fn set_bridge_authority(
        ctx: Context<SetBridgeAuthority>,
        new_authority: Pubkey,
    ) -> Result<()> {
        let bridge_state = &mut ctx.accounts.bridge_state;
        let previous = bridge_state.authority;
        bridge_state.authority = new_authority;

        msg!(
            "Bridge authority rotated: {} -> {}",
            previous,
            new_authority
        );
        Ok(())
    }

    /// Set the pool deposit cap: the maximum the vault's current balance may
    /// reach via deposits.
    ///
    /// The cap bounds total funds-at-risk — under any bug the pool can lose no
    /// more than the vault can hold, and the vault can never exceed this value.
    /// It starts at 0 (deposits closed) at `initialize`, so opening the pool is
    /// a deliberate act with a chosen ceiling. The operator can raise it as a
    /// capped beta earns trust, or lower it to throttle new inflows (existing
    /// notes stay withdrawable; only new deposits are gated). Lowering below the
    /// current vault balance simply blocks further deposits until withdrawals
    /// bring the balance back under the cap.
    ///
    /// Gated on the COLD registry authority (like `pause`/`set_bridge_authority`,
    /// not the hot settlement key), so a compromise of the deliberately-hot
    /// settlement key cannot lift the loss ceiling.
    pub fn set_deposit_cap(ctx: Context<SetDepositCap>, new_cap: u64) -> Result<()> {
        let bridge_state = &mut ctx.accounts.bridge_state;
        let previous = bridge_state.deposit_cap;
        bridge_state.deposit_cap = new_cap;

        msg!("Deposit cap set: {} -> {}", previous, new_cap);
        Ok(())
    }

    /// Set the dual-stake token floor (`ValidatorRegistry.min_token_stake`): the
    /// minimum PARALOOM-token stake `register_validator` requires alongside the
    /// SOL stake.
    ///
    /// Config rather than a compile-time constant so the floor tracks the
    /// token's (volatile, thin) market price without a redeploy — raise it as
    /// the token appreciates, lower it if it falls, keeping the real cost of a
    /// validator slot roughly stable. Starts at `RECOMMENDED_MIN_TOKEN_STAKE`,
    /// so the gate is closed until it is deliberately lowered.
    ///
    /// Gated on the registry authority — the cold key today, a DAO/governance
    /// PDA once parameter control migrates to token holders.
    pub fn set_min_token_stake(ctx: Context<SetMinTokenStake>, new_min: u64) -> Result<()> {
        let registry = &mut ctx.accounts.validator_registry;
        let previous = registry.min_token_stake;
        registry.min_token_stake = new_min;

        msg!("Min token stake set: {} -> {}", previous, new_min);
        Ok(())
    }

    /// Register a validator
    pub fn register_validator(
        ctx: Context<RegisterValidator>,
        stake_amount: u64,
        token_stake_amount: u64,
    ) -> Result<()> {
        require!(
            stake_amount >= MIN_VALIDATOR_STAKE,
            BridgeError::InsufficientStake
        );
        // Dual-stake: a validator slot requires locking the token half too
        // (tokenomics.mdx). The token floor is the registry's configurable
        // `min_token_stake` (set by the cold/DAO authority so it tracks the
        // token price without a redeploy), not a compile-time constant. The SOL
        // stake keeps the attack cost high and stable; the token stake is the
        // slashable demand-sink collateral.
        require!(
            token_stake_amount >= ctx.accounts.validator_registry.min_token_stake,
            BridgeError::InsufficientTokenStake
        );

        // Move the SOL half into the validator PDA (holds the lamports directly).
        let transfer_ix = anchor_lang::solana_program::system_instruction::transfer(
            &ctx.accounts.validator.key(),
            &ctx.accounts.validator_account.to_account_info().key(),
            stake_amount,
        );
        anchor_lang::solana_program::program::invoke(
            &transfer_ix,
            &[
                ctx.accounts.validator.to_account_info(),
                ctx.accounts.validator_account.to_account_info(),
                ctx.accounts.system_program.to_account_info(),
            ],
        )?;

        let vault_before = ctx.accounts.stake_token_vault.amount;

        // Move the token half into the shared vault. The validator signs for its
        // own token account; the mint is pinned to `registry.stake_mint` by the
        // context, so no worthless substitute token can be staked.
        // `transfer_checked` (with the mint + decimals) is the Token-2022-safe
        // form and works for classic SPL tokens too — the real PARALOOM mint is
        // a Token-2022 mint (metadata extension only).
        token_interface::transfer_checked(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                TransferChecked {
                    from: ctx.accounts.validator_token_account.to_account_info(),
                    mint: ctx.accounts.stake_mint.to_account_info(),
                    to: ctx.accounts.stake_token_vault.to_account_info(),
                    authority: ctx.accounts.validator.to_account_info(),
                },
            ),
            token_stake_amount,
            ctx.accounts.stake_mint.decimals,
        )?;

        // Credit what the vault actually received, not what was asked for.
        // `transfer_checked` moves `token_stake_amount` out of the validator's
        // account, but a Token-2022 mint carrying a transfer-fee extension
        // delivers less than that to the vault. Recording the nominal figure
        // would then overstate this validator's backing, and since the vault is
        // shared the error compounds across registrations until it no longer
        // covers what the ledger says is owed. The mint is pinned and today
        // carries metadata extensions only, but nothing on chain enforces that
        // and `reset_validator_registry` can re-pin it, so the invariant is
        // held here rather than assumed of the mint (#677).
        ctx.accounts.stake_token_vault.reload()?;
        let credited_token_stake = ctx
            .accounts
            .stake_token_vault
            .amount
            .checked_sub(vault_before)
            .ok_or(BridgeError::InvalidAmount)?;

        // Re-check the floor against the realized amount. The pre-transfer
        // check above rejects an under-sized request cheaply; this one rejects
        // an under-sized *arrival*, which is the only figure that matters. The
        // transfer is undone with the rest of the transaction on failure.
        require!(
            credited_token_stake >= ctx.accounts.validator_registry.min_token_stake,
            BridgeError::InsufficientTokenStake
        );

        let validator_account = &mut ctx.accounts.validator_account;
        let validator_registry = &mut ctx.accounts.validator_registry;

        validator_account.validator = ctx.accounts.validator.key();
        validator_account.stake_amount = stake_amount;
        validator_account.reputation_score = 1000;
        validator_account.total_tasks_verified = 0;
        validator_account.successful_verifications = 0;
        validator_account.registered_at = Clock::get()?.unix_timestamp;
        validator_account.last_active = Clock::get()?.unix_timestamp;
        validator_account.is_active = true;
        validator_account.pending_rewards = 0;
        validator_account.total_earnings = 0;
        validator_account.times_slashed = 0;
        validator_account.token_stake_amount = credited_token_stake;
        validator_account.token_unbonding_amount = 0;

        validator_registry.total_validators = validator_registry.total_validators.saturating_add(1);
        validator_registry.active_validators =
            validator_registry.active_validators.saturating_add(1);
        validator_registry.total_active_stake = validator_registry
            .total_active_stake
            .saturating_add(stake_amount);

        emit!(ValidatorRegisteredEvent {
            validator: ctx.accounts.validator.key(),
            stake_amount,
            timestamp: Clock::get()?.unix_timestamp,
        });

        msg!(
            "Validator registered: {} with stake {} + token {}",
            ctx.accounts.validator.key(),
            stake_amount,
            token_stake_amount
        );
        Ok(())
    }

    /// Unregister a validator
    pub fn unregister_validator(ctx: Context<UnregisterValidator>) -> Result<()> {
        let validator_account = &mut ctx.accounts.validator_account;
        let validator_registry = &mut ctx.accounts.validator_registry;

        require!(validator_account.is_active, BridgeError::ValidatorNotActive);

        let stake_amount = validator_account.stake_amount;
        // Deactivate immediately so the validator stops counting toward the
        // settlement quorum at once (preserving the invariant
        // `total_active_stake == Σ active-PDA stake`), but do NOT return the
        // lamports yet: they enter an unbonding window during which the stake
        // is still slashable, and are released by `withdraw_unbonded_stake`
        // after `UNBONDING_SLOTS`. This makes quorum stake real at-risk capital
        // rather than something an attacker can register, co-sign with, and
        // instantly reclaim.
        let now_slot = Clock::get()?.slot;
        validator_account.is_active = false;
        validator_account.stake_amount = 0;
        validator_account.unbonding_amount = validator_account
            .unbonding_amount
            .saturating_add(stake_amount);
        validator_account.unbonding_slot = now_slot.saturating_add(UNBONDING_SLOTS);
        // The token half unbonds in lockstep with the SOL half: it stays in the
        // vault, slashable through the same window, and is released by
        // `withdraw_unbonded_stake` when `unbonding_slot` elapses.
        let token_stake = validator_account.token_stake_amount;
        validator_account.token_stake_amount = 0;
        validator_account.token_unbonding_amount = validator_account
            .token_unbonding_amount
            .saturating_add(token_stake);

        validator_registry.active_validators =
            validator_registry.active_validators.saturating_sub(1);
        validator_registry.total_active_stake = validator_registry
            .total_active_stake
            .saturating_sub(stake_amount);

        emit!(ValidatorUnregisteredEvent {
            validator: ctx.accounts.validator.key(),
            // Nothing is returned now — the stake is unbonding.
            stake_returned: 0,
            timestamp: Clock::get()?.unix_timestamp,
        });

        msg!(
            "Validator unregistered; stake unbonding until slot {}: {}",
            validator_account.unbonding_slot,
            ctx.accounts.validator.key()
        );
        Ok(())
    }

    /// Update validator reputation
    pub fn update_reputation(
        ctx: Context<UpdateReputation>,
        validator: Pubkey,
        new_reputation: u64,
    ) -> Result<()> {
        let validator_account = &mut ctx.accounts.validator_account;

        require!(
            validator_account.validator == validator,
            BridgeError::InvalidValidator
        );
        require!(validator_account.is_active, BridgeError::ValidatorNotActive);

        validator_account.reputation_score = new_reputation;
        validator_account.last_active = Clock::get()?.unix_timestamp;

        msg!(
            "Validator reputation updated: {} -> {}",
            validator,
            new_reputation
        );
        Ok(())
    }

    /// Claim pending rewards
    pub fn claim_rewards(ctx: Context<ClaimRewards>) -> Result<()> {
        // Check that the bridge is not paused (#539)
        require!(!ctx.accounts.bridge_state.paused, BridgeError::BridgePaused);

        let validator_account = &mut ctx.accounts.validator_account;

        require!(
            validator_account.pending_rewards > 0,
            BridgeError::InvalidAmount
        );

        let reward_amount = validator_account.pending_rewards;

        let vault_bump = ctx.bumps.bridge_vault;
        let seeds = &[b"bridge_vault".as_ref(), &[vault_bump]];
        let signer_seeds = &[&seeds[..]];

        anchor_lang::system_program::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.system_program.to_account_info(),
                anchor_lang::system_program::Transfer {
                    from: ctx.accounts.bridge_vault.to_account_info(),
                    to: ctx.accounts.validator.to_account_info(),
                },
                signer_seeds,
            ),
            reward_amount,
        )?;

        validator_account.pending_rewards = 0;
        validator_account.total_earnings = validator_account
            .total_earnings
            .checked_add(reward_amount)
            .ok_or(BridgeError::InvalidAmount)?;

        emit!(RewardClaimedEvent {
            validator: ctx.accounts.validator.key(),
            amount: reward_amount,
            timestamp: Clock::get()?.unix_timestamp,
        });

        msg!("Rewards claimed: {} lamports", reward_amount);
        Ok(())
    }

    /// Slash validator
    pub fn slash_validator(
        ctx: Context<SlashValidator>,
        validator: Pubkey,
        slash_percentage: u8, // 1-100
    ) -> Result<()> {
        let validator_account = &mut ctx.accounts.validator_account;

        require!(
            validator_account.validator == validator,
            BridgeError::InvalidValidator
        );
        require!(
            slash_percentage > 0 && slash_percentage <= 100,
            BridgeError::InvalidAmount
        );

        // Slash the stake that is actually at risk: the active stake for a
        // live validator, or the unbonding balance if the validator has already
        // left the active set. Basing an inactive slash on `unbonding_amount`
        // (rather than the recorded `stake_amount`, which is zeroed on exit)
        // keeps stake slashable through the unbonding window and means a
        // phantom `stake_amount` on an inactive account is never charged — so a
        // rent-only PDA cannot be made to debit more lamports than it holds.
        // `old_stake` here is the pre-slash at-risk amount: active stake for a
        // live validator, or the unbonding balance once it has left the set.
        let was_active = validator_account.is_active;
        let old_stake = if was_active {
            validator_account.stake_amount
        } else {
            validator_account.unbonding_amount
        };
        let slash_amount = (old_stake as u128 * slash_percentage as u128 / 100) as u64;
        // Slash the token half in the same proportion, off the at-risk token
        // balance (active stake for a live validator, unbonding balance once it
        // has left the set).
        let old_token = if was_active {
            validator_account.token_stake_amount
        } else {
            validator_account.token_unbonding_amount
        };
        let token_slash = (old_token as u128 * slash_percentage as u128 / 100) as u64;
        validator_account.times_slashed = validator_account.times_slashed.saturating_add(1);

        if was_active {
            validator_account.stake_amount = old_stake.saturating_sub(slash_amount);
            validator_account.token_stake_amount = old_token.saturating_sub(token_slash);
            // A slash that drops stake below the registry minimum deactivates
            // the validator: registration requires `stake >= minimum_stake`, so
            // a validator below that bar must stop settling and stop counting
            // toward the BFT quorum.
            if validator_account.stake_amount < ctx.accounts.validator_registry.minimum_stake {
                validator_account.is_active = false;
                let registry = &mut ctx.accounts.validator_registry;
                registry.active_validators = registry.active_validators.saturating_sub(1);
                registry.total_active_stake = registry.total_active_stake.saturating_sub(old_stake);
                // The unslashed remainder of BOTH collaterals would otherwise be
                // stranded — a deactivated validator cannot `unregister` — so
                // route it into unbonding, reclaimable after the delay. The
                // slashed SOL has gone to the vault and the slashed token is
                // burned below.
                let residual = validator_account.stake_amount;
                validator_account.unbonding_amount =
                    validator_account.unbonding_amount.saturating_add(residual);
                validator_account.stake_amount = 0;
                let token_residual = validator_account.token_stake_amount;
                validator_account.token_unbonding_amount = validator_account
                    .token_unbonding_amount
                    .saturating_add(token_residual);
                validator_account.token_stake_amount = 0;
                validator_account.unbonding_slot =
                    Clock::get()?.slot.saturating_add(UNBONDING_SLOTS);
            } else {
                // Still active: only the slashed portion leaves the total.
                let registry = &mut ctx.accounts.validator_registry;
                registry.total_active_stake =
                    registry.total_active_stake.saturating_sub(slash_amount);
            }
        } else {
            // Already unbonding: burn the slashed portion of the withheld stake.
            validator_account.unbonding_amount = validator_account
                .unbonding_amount
                .saturating_sub(slash_amount);
            validator_account.token_unbonding_amount = validator_account
                .token_unbonding_amount
                .saturating_sub(token_slash);
        }

        // Move the slashed SOL to the dead-end slashed-funds vault, NOT the
        // bridge vault (#728): the deposit cap is measured against the bridge
        // vault's live balance, so routing forfeited SOL there would permanently
        // eat deposit headroom with no way back out. The slashed token half is
        // burned just below; this is the SOL parallel to that.
        **validator_account
            .to_account_info()
            .try_borrow_mut_lamports()? -= slash_amount;
        **ctx
            .accounts
            .slashed_funds_vault
            .to_account_info()
            .try_borrow_mut_lamports()? += slash_amount;

        // Burn the slashed token half from the vault, signed by the vault
        // authority. Burning is the strongest deterrent, needs no destination
        // account, and works even though the real mint's authority is revoked
        // (a burn is authorised by the token account's owner, not the mint).
        if token_slash > 0 {
            let auth_bump = ctx.bumps.stake_vault_authority;
            let signer_seeds: &[&[&[u8]]] = &[&[b"stake_vault_authority", &[auth_bump]]];
            token_interface::burn(
                CpiContext::new_with_signer(
                    ctx.accounts.token_program.to_account_info(),
                    Burn {
                        mint: ctx.accounts.stake_mint.to_account_info(),
                        from: ctx.accounts.stake_token_vault.to_account_info(),
                        authority: ctx.accounts.stake_vault_authority.to_account_info(),
                    },
                    signer_seeds,
                ),
                token_slash,
            )?;
        }

        emit!(ValidatorSlashedEvent {
            validator,
            slash_amount,
            slash_percentage,
            old_stake,
            new_stake: validator_account.stake_amount,
            timestamp: Clock::get()?.unix_timestamp,
        });

        msg!(
            "Validator slashed: {} ({}% = {} lamports)",
            validator,
            slash_percentage,
            slash_amount
        );
        Ok(())
    }

    /// Initialize validator registry
    pub fn initialize_validator_registry(ctx: Context<InitializeValidatorRegistry>) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;
        let registry = &mut ctx.accounts.validator_registry;
        registry.authority = ctx.accounts.authority.key();
        registry.total_validators = 0;
        registry.active_validators = 0;
        registry.minimum_stake = MIN_VALIDATOR_STAKE;
        registry.total_active_stake = 0;
        // Pin the dual-stake token: `register_validator` only accepts this mint
        // as the token half. The shared `stake_token_vault` is created by the
        // context's `init` constraint under the `stake_vault_authority` PDA.
        registry.stake_mint = ctx.accounts.stake_mint.key();
        // Start at the recommended floor rather than at zero. Zero is not the
        // safe default it looks like: `register_validator` checks
        // `token_stake_amount >= min_token_stake`, so a floor of zero passes
        // for everyone and the dual-stake gate is open. That is the opposite
        // of the deposit cap, where zero refuses every deposit — the two look
        // alike and fail in opposite directions. The authority lowers or
        // raises this deliberately via `set_min_token_stake`.
        registry.min_token_stake = RECOMMENDED_MIN_TOKEN_STAKE;

        msg!(
            "Validator registry initialized (stake_mint {})",
            registry.stake_mint
        );
        Ok(())
    }

    /// Create the shared dual-stake token vault for a registry that predates the
    /// dual-stake fields.
    ///
    /// `initialize_validator_registry` creates `stake_token_vault` inline, but a
    /// registry initialized by the pre-dual-stake program has no vault and its
    /// PDA already exists, so `initialize_validator_registry` can never run again
    /// to create one. Without the vault, `register_validator` cannot lock the
    /// token half and every dual-stake registration fails. This is the migration
    /// counterpart, gated to the upgrade authority like the other `initialize_*`:
    /// it creates the vault once, under the same `stake_vault_authority` PDA and
    /// `stake_token_vault` seeds `register_validator`/`slash`/`withdraw` expect.
    ///
    /// `stake_mint` must be the same mint `reset_validator_registry` pins into the
    /// registry — `register_validator` transfers the token half into this vault
    /// with `transfer_checked`, which requires the vault, the validator's token
    /// account, and the registry's pinned mint to all agree.
    pub fn init_stake_token_vault(ctx: Context<InitStakeTokenVault>) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;
        msg!(
            "Stake token vault initialized (mint {})",
            ctx.accounts.stake_mint.key()
        );
        Ok(())
    }

    /// Initialize a per-asset shielded-token vault for `mint` (#779).
    ///
    /// Creates the program-owned `TokenAccount` PDA (`seeds = [b"asset_vault",
    /// mint]`), owned by the shared `asset_vault_authority` PDA that signs token
    /// outflows on an SPL `transact` withdraw, plus the `AssetConfig` PDA that
    /// holds this mint's fail-closed deposit cap and accounting.
    /// `deposit_note_spl` funds the vault.
    ///
    /// Upgrade-authority-gated: the operator enables a mint for shielding by
    /// creating its vault (a curated start; it can be opened permissionless
    /// later). The cap starts at 0 — closed — so no SPL can be deposited until
    /// `set_asset_deposit_cap` opens it, mirroring the native `deposit_cap`
    /// default. Purely additive — native SOL is untouched and keeps using
    /// `bridge_vault`.
    pub fn init_asset_vault(ctx: Context<InitAssetVault>) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;

        let config = &mut ctx.accounts.asset_config;
        config.mint = ctx.accounts.mint.key();
        config.deposit_cap = 0;
        config.total_deposited = 0;
        config.deposit_count = 0;
        config.bump = ctx.bumps.asset_config;

        msg!("Asset vault initialized (mint {})", ctx.accounts.mint.key());
        Ok(())
    }

    /// Raise (or lower) the per-asset SPL deposit cap for `mint` (#779).
    ///
    /// The SPL analogue of `set_deposit_cap`: bounds funds-at-risk for one
    /// shielded token to a chosen ceiling on the vault's live token balance.
    /// Upgrade-authority-gated and starts at 0, so a mint is inert until the
    /// cold authority deliberately opens it.
    pub fn set_asset_deposit_cap(ctx: Context<SetAssetDepositCap>, new_cap: u64) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;
        let config = &mut ctx.accounts.asset_config;
        let previous = config.deposit_cap;
        config.deposit_cap = new_cap;
        msg!(
            "Asset deposit cap for mint {} set {} -> {}",
            config.mint,
            previous,
            new_cap
        );
        Ok(())
    }

    /// Shield an SPL token into a note (#779): the asset-aware analogue of
    /// [`deposit_note`]. Moves `amount` of `mint` from the depositor into that
    /// mint's `asset_vault` and appends a commitment whose `asset` field is the
    /// mint bytes (not the all-zero native asset), so the note is spendable by
    /// the same asset-aware `transact` circuit.
    ///
    /// Deprecated for new deposits (#1774), same reason as [`deposit_note`]:
    /// the note opening (`pubkey`, `blinding`) travels in cleartext
    /// instruction data. New SPL deposits should go through
    /// [`transact_spl`] with `ext_amount > 0`, which publishes only the two
    /// output commitments. Kept for compatibility until the wallet and
    /// relayer migrate off it; do not build new deposit flows on this.
    ///
    /// Fail-closed like the native path: refuses when the bridge is paused and
    /// when the deposit would push the vault's live token balance past this
    /// mint's `deposit_cap` (which starts at 0). Fee-on-transfer mints are
    /// rejected — the realized received amount must equal `amount`, or the
    /// committed note would out-value the vault and the wallet's client-side
    /// commitment (which hashes `amount`) would not match the leaf.
    pub fn deposit_note_spl(
        ctx: Context<DepositNoteSpl>,
        amount: u64,
        pubkey: [u8; 32],
        blinding: [u8; 32],
    ) -> Result<()> {
        require!(!ctx.accounts.bridge_state.paused, BridgeError::BridgePaused);
        require!(amount > 0, BridgeError::InvalidAmount);
        require_canonical_field(&pubkey, BridgeError::NonCanonicalFieldElement)?;
        require_canonical_field(&blinding, BridgeError::NonCanonicalFieldElement)?;

        // Per-asset TVL cap, checked against the vault's *live* token balance
        // before moving funds, exactly like the native path checks lamports.
        let projected_vault_balance = ctx
            .accounts
            .asset_vault
            .amount
            .checked_add(amount)
            .ok_or(BridgeError::InvalidAmount)?;
        require!(
            projected_vault_balance <= ctx.accounts.asset_config.deposit_cap,
            BridgeError::DepositCapExceeded
        );

        // Move the tokens in. `transfer_checked` is the Token-2022-safe form.
        let balance_before = ctx.accounts.asset_vault.amount;
        token_interface::transfer_checked(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                TransferChecked {
                    from: ctx.accounts.depositor_token_account.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    to: ctx.accounts.asset_vault.to_account_info(),
                    authority: ctx.accounts.depositor.to_account_info(),
                },
            ),
            amount,
            ctx.accounts.mint.decimals,
        )?;

        // Reject fee-on-transfer mints: the vault must have received exactly
        // `amount`, or the note (which commits `amount`) would over-value the
        // vault. Reload to read the realized post-transfer balance.
        ctx.accounts.asset_vault.reload()?;
        let realized = ctx
            .accounts
            .asset_vault
            .amount
            .checked_sub(balance_before)
            .ok_or(BridgeError::InvalidAmount)?;
        require!(realized == amount, BridgeError::InvalidAmount);

        let asset = crate::merkle_tree::mint_to_asset(&ctx.accounts.mint.key())?;
        let commitment = crate::merkle_tree::commitment(amount, &pubkey, &blinding, &asset)?;
        let mut tree = ctx.accounts.merkle_tree.load_mut()?;
        let leaf_index = tree.next_index;
        tree.append(commitment)?;

        let config = &mut ctx.accounts.asset_config;
        config.total_deposited = config
            .total_deposited
            .checked_add(amount)
            .ok_or(BridgeError::InvalidAmount)?;
        config.deposit_count = config.deposit_count.saturating_add(1);

        emit!(DepositNoteSplEvent {
            depositor: ctx.accounts.depositor.key(),
            mint: ctx.accounts.mint.key(),
            amount,
            commitment,
            leaf_index,
            timestamp: Clock::get()?.unix_timestamp,
        });

        msg!(
            "SPL deposit note appended at leaf {} (mint {})",
            leaf_index,
            ctx.accounts.mint.key()
        );
        Ok(())
    }

    /// Grow a `BridgeState` account created before the `deposit_cap` field to the
    /// current layout.
    ///
    /// The TVL cap (#642) appended `deposit_cap` to `BridgeState`, but a bridge
    /// initialized by an earlier program has the shorter account, and Anchor
    /// `Account<BridgeState>` deserialization now needs the full length — so
    /// after this redeploy every `transact`/`deposit_note`/`pause`/
    /// `set_deposit_cap` (all of which deserialize `BridgeState`) aborts
    /// `AccountDidNotDeserialize` until the account is grown. `set_deposit_cap`
    /// itself can't do the grow (it takes `Account<BridgeState>`, which fails to
    /// deserialize the short account first), so this is a dedicated
    /// upgrade-authority-gated migration, mirroring `reset_validator_registry`.
    ///
    /// The extra bytes are zero-filled, so `deposit_cap` starts at 0 — the
    /// closed, safe default (every deposit refused) that `initialize` also uses.
    /// Open it deliberately afterward with `set_deposit_cap`.
    pub fn migrate_bridge_state(ctx: Context<MigrateBridgeState>) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;

        let bridge_ai = ctx.accounts.bridge_state.to_account_info();

        // Confirm the pinned PDA really is a BridgeState before reshaping it.
        {
            let data = bridge_ai.try_borrow_data()?;
            require!(data.len() >= 8, BridgeError::UnauthorizedInit);
            require!(
                data[0..8] == *BridgeState::DISCRIMINATOR,
                BridgeError::UnauthorizedInit
            );
        }

        let new_len = 8 + BridgeState::INIT_SPACE;
        if bridge_ai.data_len() < new_len {
            let rent = Rent::get()?;
            let min_balance = rent.minimum_balance(new_len);
            let current = bridge_ai.lamports();
            if min_balance > current {
                let delta = min_balance - current;
                let ix = anchor_lang::solana_program::system_instruction::transfer(
                    &ctx.accounts.authority.key(),
                    &bridge_ai.key(),
                    delta,
                );
                anchor_lang::solana_program::program::invoke(
                    &ix,
                    &[
                        ctx.accounts.authority.to_account_info(),
                        bridge_ai.clone(),
                        ctx.accounts.system_program.to_account_info(),
                    ],
                )?;
            }
            bridge_ai.resize(new_len)?;
        }

        msg!(
            "BridgeState migrated to {} bytes (deposit_cap starts 0)",
            new_len
        );
        Ok(())
    }

    /// Initialize the on-chain commitment Merkle tree (circuit v3, #350).
    ///
    /// Creates the program-owned tree account and seeds it with the empty-tree
    /// state. Gated to the program's upgrade authority, like the other
    /// `initialize_*` instructions (#204). After this the `transact` path
    /// appends output commitments and recomputes the root on-chain, so no
    /// settled transaction can install an attacker-chosen root.
    pub fn initialize_merkle_tree(ctx: Context<InitializeMerkleTree>) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;
        ctx.accounts.merkle_tree.load_init()?.initialize()?;
        msg!("Merkle tree initialized");
        Ok(())
    }

    /// Migrate and reset the validator registry for the ceremony-key redeploy.
    ///
    /// The registry PDA deployed before the stake-weighted quorum (#329) is 8
    /// bytes shorter than the current [`ValidatorRegistry`] layout, so the
    /// redeployed program cannot even load it as a typed account. This
    /// one-shot instruction — gated to the program's upgrade authority, like
    /// [`initialize`] (#204) — grows the PDA to the current size and rebuilds
    /// its counters from EXACTLY the active validator accounts passed in
    /// `remaining_accounts`: the real co-signer set for the redeployed program.
    /// Stale registrations are dropped simply by not being passed, so the
    /// stake-weighted quorum denominator reflects only validators that actually
    /// co-sign. Validator stake and the validator PDAs themselves are untouched.
    ///
    /// The account is taken untyped ([`UncheckedAccount`]) precisely because
    /// the pre-migration bytes do not deserialize into the current struct; its
    /// address is pinned by the seeds constraint and its identity re-checked
    /// against the `ValidatorRegistry` discriminator in the body.
    ///
    /// PRECONDITION — pass every currently-active validator PDA. An `is_active`
    /// PDA left out of `remaining_accounts` is NOT deactivated here; it stays
    /// active on-chain but uncounted, which drives the stake-weighted quorum
    /// denominator stale-low and, if that orphan later co-signs, trips the
    /// `counted_stake <= eligible_stake` check (settlement bricks — fail-closed,
    /// never a theft). Completeness cannot be enforced on-chain (the program
    /// cannot enumerate all PDAs), so it is the upgrade authority's
    /// responsibility; reconcile any active-but-excluded PDA with
    /// [`deactivate_validator`] before relying on the rebuilt denominator.
    pub fn reset_validator_registry(
        ctx: Context<ResetValidatorRegistry>,
        stake_mint: Pubkey,
        // The number of active validators the caller asserts it is resetting to.
        // Solana cannot enumerate every `[b"validator", *]` PDA on-chain, so the
        // program cannot prove the `remaining_accounts` list is complete
        // (#739/#741). This turns a silently-short list into a hard failure: the
        // rebuilt active count must equal what the caller declared. It is a real
        // check only when this number is sourced independently of the account
        // list (e.g. the operator's own roster / an off-chain enumeration), not
        // derived from the same list — otherwise a bug that drops accounts from
        // both cancels out.
        expected_active_validators: u64,
    ) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;

        let registry_ai = ctx.accounts.validator_registry.to_account_info();

        // Confirm the pinned PDA actually is a ValidatorRegistry, so a wrong
        // account cannot be reshaped into one.
        {
            let data = registry_ai.try_borrow_data()?;
            require!(data.len() >= 8, BridgeError::UnauthorizedInit);
            require!(
                data[0..8] == *ValidatorRegistry::DISCRIMINATOR,
                BridgeError::UnauthorizedInit
            );
        }

        // Grow to the current layout, topping up rent for the extra bytes.
        let new_len = 8 + ValidatorRegistry::INIT_SPACE;
        let rent = Rent::get()?;
        let min_balance = rent.minimum_balance(new_len);
        let current = registry_ai.lamports();
        if min_balance > current {
            let delta = min_balance - current;
            let ix = anchor_lang::solana_program::system_instruction::transfer(
                &ctx.accounts.authority.key(),
                &registry_ai.key(),
                delta,
            );
            anchor_lang::solana_program::program::invoke(
                &ix,
                &[
                    ctx.accounts.authority.to_account_info(),
                    registry_ai.clone(),
                    ctx.accounts.system_program.to_account_info(),
                ],
            )?;
        }
        registry_ai.resize(new_len)?;

        // Rebuild counters from the passed active validator PDAs.
        let mut total_active_stake: u64 = 0;
        let mut active: u64 = 0;
        let mut seen: Vec<Pubkey> = Vec::new();
        for acc in ctx.remaining_accounts.iter() {
            require!(acc.owner == &crate::ID, BridgeError::UnauthorizedInit);
            let data = acc.try_borrow_data()?;
            require!(data.len() >= 8, BridgeError::UnauthorizedInit);
            require!(
                data[0..8] == *ValidatorAccount::DISCRIMINATOR,
                BridgeError::UnauthorizedInit
            );
            let validator = ValidatorAccount::try_deserialize(&mut &data[..])?;
            // The PDA must be the canonical account for the key it claims.
            let (expected, _) = Pubkey::find_program_address(
                &[b"validator", validator.validator.as_ref()],
                &crate::ID,
            );
            require!(&expected == acc.key, BridgeError::UnauthorizedInit);
            require!(validator.is_active, BridgeError::UnauthorizedInit);
            // Reject a PDA passed twice so it cannot double-count into the stake
            // total and inflate the quorum denominator.
            require!(!seen.contains(acc.key), BridgeError::UnauthorizedInit);
            seen.push(*acc.key);
            total_active_stake = total_active_stake.saturating_add(validator.stake_amount);
            active = active.saturating_add(1);
        }

        // Fail loudly on a short list rather than silently understating the
        // quorum denominator. `active` counts exactly the PDAs that passed the
        // per-account checks above (a non-active or non-canonical PDA reverts,
        // it is never skipped), so this rejects a `remaining_accounts` list that
        // carries fewer validators than the caller declared.
        require!(
            active == expected_active_validators,
            BridgeError::RegistryResetCountMismatch
        );

        // Write the rebuilt registry.
        let registry = ValidatorRegistry {
            authority: ctx.accounts.authority.key(),
            total_validators: active,
            active_validators: active,
            minimum_stake: MIN_VALIDATOR_STAKE,
            total_active_stake,
            // Re-pin the dual-stake mint on the ceremony-redeploy migration. The
            // pre-migration registry predates this field, so it is supplied
            // explicitly rather than read from the grown bytes. The shared
            // `stake_token_vault` is created once by `initialize_validator_registry`
            // (or a dedicated vault-init on the redeploy runbook).
            stake_mint,
            // Re-establish the recommended floor, not an open gate. The
            // pre-migration registry predates this field so there is nothing
            // to carry over, and resetting to zero would leave the dual-stake
            // gate open for the whole window between the redeploy and whenever
            // someone remembers `set_min_token_stake` — with registration
            // permissionless, that window is exploitable. Starting closed
            // means a forgotten step costs a rejected registration rather
            // than a validator slot bought with no token stake.
            min_token_stake: RECOMMENDED_MIN_TOKEN_STAKE,
        };
        let mut data = registry_ai.try_borrow_mut_data()?;
        let mut cursor = std::io::Cursor::new(&mut data[..]);
        registry.try_serialize(&mut cursor)?;

        msg!(
            "Validator registry reset: {} active validators, {} total stake",
            active,
            total_active_stake
        );
        // Structured event so off-chain monitors can alert on an unexpected
        // change to the quorum denominator (#743).
        emit!(RegistryResetEvent {
            authority: ctx.accounts.authority.key(),
            active_validators: active,
            total_active_stake,
            timestamp: Clock::get()?.unix_timestamp,
        });
        Ok(())
    }

    /// Deactivate a single validator so it can no longer be counted toward the
    /// settlement quorum, keeping the registry invariant
    /// `total_active_stake == Σ active-PDA stake` intact. Admin-only (the
    /// registry authority). This reconciles validators dropped from the active
    /// set — e.g. `is_active` PDAs left behind by an earlier
    /// `reset_validator_registry` that rebuilt the counters but did not
    /// deactivate the excluded accounts, which would otherwise still clear a
    /// stale-low quorum denominator. It does not move the staked lamports; those
    /// are returned through `unregister_validator`.
    pub fn deactivate_validator(ctx: Context<DeactivateValidator>) -> Result<()> {
        let was_active = ctx.accounts.validator_account.is_active;
        let stake = ctx.accounts.validator_account.stake_amount;
        let who = ctx.accounts.validator_account.validator;
        if was_active {
            let now_slot = Clock::get()?.slot;
            let v = &mut ctx.accounts.validator_account;
            v.is_active = false;
            // Route the stake into unbonding rather than stranding it: a
            // deactivated validator can't `unregister` (that requires
            // is_active), so without this its lamports would have no exit and be
            // frozen forever. Reclaimable via `withdraw_unbonded_stake` after
            // the delay, same as unregister.
            v.unbonding_amount = v.unbonding_amount.saturating_add(stake);
            v.unbonding_slot = now_slot.saturating_add(UNBONDING_SLOTS);
            v.stake_amount = 0;
            let registry = &mut ctx.accounts.validator_registry;
            registry.total_active_stake = registry.total_active_stake.saturating_sub(stake);
            registry.active_validators = registry.active_validators.saturating_sub(1);
        }
        msg!("Validator deactivated: {}", who);
        Ok(())
    }

    /// Withdraw stake that has finished unbonding. Self-signed; returns the
    /// withheld `unbonding_amount` from the validator PDA to the wallet once
    /// `unbonding_slot` has passed. The registry counters were already updated
    /// when the stake left the active set (unregister / deactivating slash), so
    /// this only moves lamports.
    ///
    /// This is the validator's true end of life, so the PDA is `close`d here:
    /// its rent is refunded to the wallet and the `[b"validator", wallet]`
    /// address is freed, so the same wallet can `register_validator` again later
    /// (#392 — the `init` in `RegisterValidator` would otherwise fail with
    /// `AccountAlreadyInUse` against the leftover husk, and its rent stayed
    /// locked). Only reachable once the stake has unbonded, which only happens
    /// after the validator has left the active set. A 100% slash can burn the
    /// full unbonding balance before withdrawal; in that rent-only exit state,
    /// the same delayed withdraw path is still allowed so the PDA can close.
    pub fn withdraw_unbonded_stake(ctx: Context<WithdrawUnbondedStake>) -> Result<()> {
        let validator_account = &mut ctx.accounts.validator_account;
        let amount = validator_account.unbonding_amount;
        let zero_amount_exit_close = amount == 0
            && !validator_account.is_active
            && validator_account.stake_amount == 0
            && validator_account.unbonding_slot > 0;
        require!(
            amount > 0 || zero_amount_exit_close,
            BridgeError::NothingUnbonding
        );
        require!(
            Clock::get()?.slot >= validator_account.unbonding_slot,
            BridgeError::UnbondingNotElapsed
        );
        // The account is `close`d at the end of this instruction (its rent goes
        // to the validator), which drops `pending_rewards` along with it. Refuse
        // to close while rewards are unclaimed so the exit flow cannot silently
        // forfeit earned settlement fees (#434) — `claim_rewards` is callable
        // even for an inactive validator, so the exit order is: unregister →
        // claim_rewards → withdraw_unbonded_stake.
        require!(
            validator_account.pending_rewards == 0,
            BridgeError::PendingRewardsUnclaimed
        );
        // The staked lamports live in the PDA itself; `unbonding_amount` is
        // always the delta above the account's rent-exempt minimum, so this
        // debit cannot drop the PDA below rent exemption.
        **validator_account
            .to_account_info()
            .try_borrow_mut_lamports()? -= amount;
        **ctx
            .accounts
            .validator
            .to_account_info()
            .try_borrow_mut_lamports()? += amount;
        validator_account.unbonding_amount = 0;

        // Return the token half from the shared vault, signed by the
        // vault-authority PDA. Released together with the SOL unbonding, once
        // the same window has elapsed.
        let token_amount = validator_account.token_unbonding_amount;
        validator_account.token_unbonding_amount = 0;
        if token_amount > 0 {
            let auth_bump = ctx.bumps.stake_vault_authority;
            let signer_seeds: &[&[&[u8]]] = &[&[b"stake_vault_authority", &[auth_bump]]];
            token_interface::transfer_checked(
                CpiContext::new_with_signer(
                    ctx.accounts.token_program.to_account_info(),
                    TransferChecked {
                        from: ctx.accounts.stake_token_vault.to_account_info(),
                        mint: ctx.accounts.stake_mint.to_account_info(),
                        to: ctx.accounts.validator_token_account.to_account_info(),
                        authority: ctx.accounts.stake_vault_authority.to_account_info(),
                    },
                    signer_seeds,
                ),
                token_amount,
                ctx.accounts.stake_mint.decimals,
            )?;
        }

        emit!(UnbondedStakeWithdrawnEvent {
            validator: validator_account.validator,
            amount,
            timestamp: Clock::get()?.unix_timestamp,
        });
        msg!(
            "Unbonded stake withdrawn: {} ({} lamports)",
            validator_account.validator,
            amount
        );
        Ok(())
    }

    /// One-time migration: grow an existing `ValidatorAccount` PDA to the
    /// current layout. The added unbonding fields zero-fill (resize clears the
    /// tail), which reads as "nothing pending". Upgrade-authority gated (#204),
    /// mirroring the registry migration; idempotent (a no-op once the account
    /// is already the new size).
    pub fn migrate_validator_account(
        ctx: Context<MigrateValidatorAccount>,
        _validator: Pubkey,
    ) -> Result<()> {
        check_upgrade_authority(&ctx.accounts.program_data, &ctx.accounts.authority.key())?;
        let ai = ctx.accounts.validator_account.to_account_info();
        {
            let data = ai.try_borrow_data()?;
            require!(data.len() >= 8, BridgeError::UnauthorizedInit);
            require!(
                data[0..8] == *ValidatorAccount::DISCRIMINATOR,
                BridgeError::UnauthorizedInit
            );
        }
        let new_len = 8 + ValidatorAccount::INIT_SPACE;
        let old_len = ai.data_len();
        if old_len < new_len {
            let rent = Rent::get()?;
            // Top up the INCREMENTAL rent for the added bytes, unconditionally.
            // A `min_balance(new_len) > current` guard never fires on a staked
            // PDA (the stake dwarfs the rent delta), which would leave the
            // account funded only to the OLD rent floor once the stake is
            // withdrawn — reverting a later `withdraw_unbonded_stake` or a full
            // slash for dropping below rent-exemption. Adding the delta keeps
            // the stake fully withdrawable on top of the new rent floor.
            let extra_rent = rent
                .minimum_balance(new_len)
                .saturating_sub(rent.minimum_balance(old_len));
            if extra_rent > 0 {
                let ix = anchor_lang::solana_program::system_instruction::transfer(
                    &ctx.accounts.authority.key(),
                    &ai.key(),
                    extra_rent,
                );
                anchor_lang::solana_program::program::invoke(
                    &ix,
                    &[
                        ctx.accounts.authority.to_account_info(),
                        ai.clone(),
                        ctx.accounts.system_program.to_account_info(),
                    ],
                )?;
            }
            ai.resize(new_len)?;
        }
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + BridgeState::INIT_SPACE,
        seeds = [b"bridge_state"],
        bump
    )]
    pub bridge_state: Account<'info, BridgeState>,

    #[account(mut)]
    pub authority: Signer<'info>,

    /// Program's BPFLoaderUpgradeable `ProgramData` account (#204). Binds
    /// `initialize` to the program's upgrade authority — without this gate
    /// anyone could win the race between `program deploy` and the first
    /// `initialize` call and permanently become `bridge_state.authority`
    /// (no `set_authority` instruction exists). The seeds constraint pins
    /// this account to the canonical PDA derived under BPFLoaderUpgradeable;
    /// the upgrade-authority match is verified inside the instruction body
    /// via [`check_upgrade_authority`].
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct DepositNote<'info> {
    #[account(mut, seeds = [b"bridge_state"], bump)]
    pub bridge_state: Account<'info, BridgeState>,

    #[account(mut, seeds = [b"bridge_vault"], bump)]
    pub bridge_vault: SystemAccount<'info>,

    #[account(mut, seeds = [b"merkle_tree"], bump)]
    pub merkle_tree: AccountLoader<'info, crate::merkle_tree::IncrementalMerkleTree>,

    #[account(mut)]
    pub depositor: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ResetValidatorRegistry<'info> {
    /// The registry PDA. Taken untyped because the pre-migration bytes are a
    /// byte shorter than the current `ValidatorRegistry` and would fail typed
    /// deserialization; the body reallocs it and re-checks its discriminator.
    ///
    /// CHECK: address pinned by seeds; identity + realloc validated in the body.
    #[account(mut, seeds = [b"validator_registry"], bump)]
    pub validator_registry: UncheckedAccount<'info>,

    #[account(mut)]
    pub authority: Signer<'info>,

    /// Upgrade-authority gate (#204), same as `Initialize` /
    /// `InitializeValidatorRegistry`.
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

/// Accounts for [`transact_spl`] — the SPL-token settlement path (#779). Mirrors
/// [`Transact`] but pays a token withdraw out of the per-mint `asset_vault`
/// instead of lamports out of `bridge_vault`.
#[derive(Accounts)]
#[instruction(nullifiers: [[u8; 32]; 2])]
pub struct TransactSpl<'info> {
    #[account(mut, seeds = [b"bridge_state"], bump, has_one = authority)]
    pub bridge_state: Account<'info, BridgeState>,

    #[account(mut, seeds = [b"merkle_tree"], bump)]
    pub merkle_tree: AccountLoader<'info, merkle_tree::IncrementalMerkleTree>,

    /// The mint being withdrawn; its bytes are the proof's `asset` public input.
    ///
    /// Boxed (like the token accounts below) to keep the `TransactSpl` context
    /// off the BPF stack: unboxed, the four extra InterfaceAccounts push the
    /// generated `try_accounts` frame past the 4 KB limit and settlement fails
    /// on-chain with a stack access violation (#779).
    pub mint: Box<InterfaceAccount<'info, Mint>>,

    /// Per-mint token vault the payout leaves from.
    #[account(
        mut,
        seeds = [b"asset_vault", mint.key().as_ref()],
        bump,
        token::mint = mint,
    )]
    pub asset_vault: Box<InterfaceAccount<'info, TokenAccount>>,

    /// PDA authority that signs the vault outflow.
    ///
    /// CHECK: address pinned by seeds; only used as the vault's token authority.
    #[account(seeds = [b"asset_vault_authority"], bump)]
    pub asset_vault_authority: UncheckedAccount<'info>,

    /// Payout destination, bound into the proof via `ext_data_hash` so the
    /// settling validator cannot redirect it.
    #[account(mut, token::mint = mint)]
    pub recipient_token_account: Box<InterfaceAccount<'info, TokenAccount>>,

    /// The settling validator's token account for `mint`, where the fee is
    /// paid. Constrained to the `authority` signer so the fee cannot be diverted.
    #[account(mut, token::mint = mint, token::authority = authority)]
    pub fee_token_account: Box<InterfaceAccount<'info, TokenAccount>>,

    #[account(
        init,
        payer = authority,
        space = 8 + NullifierAccount::INIT_SPACE,
        seeds = [b"nullifier", nullifiers[0].as_ref()],
        bump
    )]
    pub nullifier_account_0: Account<'info, NullifierAccount>,

    #[account(
        init,
        payer = authority,
        space = 8 + NullifierAccount::INIT_SPACE,
        seeds = [b"nullifier", nullifiers[1].as_ref()],
        bump
    )]
    pub nullifier_account_1: Account<'info, NullifierAccount>,

    #[account(mut, seeds = [b"validator", authority.key().as_ref()], bump)]
    pub validator_account: Account<'info, ValidatorAccount>,

    #[account(seeds = [b"validator_registry"], bump)]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    #[account(mut)]
    pub authority: Signer<'info>,

    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,

    /// Per-asset config for a private SPL deposit (`ext_amount > 0`, #1774):
    /// the deposit cap and the deposit accounting live here. Optional so
    /// withdrawals and pure transfers keep their existing account list.
    #[account(mut, seeds = [b"asset_config", mint.key().as_ref()], bump = asset_config.bump)]
    pub asset_config: Option<Account<'info, AssetConfig>>,

    /// Funder of a private SPL deposit (`ext_amount > 0`, #1774). Optional;
    /// see `asset_config`. `mut`: the deposit leg debits this account via
    /// its token account (see the `mut` note on `Transact::depositor`).
    #[account(mut)]
    pub depositor: Option<Signer<'info>>,

    /// Token account a private SPL deposit is funded from (`ext_amount > 0`,
    /// #1774). Mint + owner are validated in the handler: Anchor cannot
    /// constrain one optional account against another. Optional; see
    /// `asset_config`. `mut`: the deposit leg debits this account.
    #[account(mut)]
    pub depositor_token_account: Option<Box<InterfaceAccount<'info, TokenAccount>>>,
}

#[derive(Accounts)]
#[instruction(nullifiers: [[u8; 32]; 2])]
pub struct Transact<'info> {
    // `has_one = authority` binds settlement to the bridge authority /
    // consensus leader, exactly as `Withdraw` does (#178).
    #[account(
        mut,
        seeds = [b"bridge_state"],
        bump,
        has_one = authority
    )]
    pub bridge_state: Account<'info, BridgeState>,

    /// The on-chain incremental tree the proof proves membership against and
    /// the two output commitments are appended to (#350).
    #[account(
        mut,
        seeds = [b"merkle_tree"],
        bump
    )]
    pub merkle_tree: AccountLoader<'info, merkle_tree::IncrementalMerkleTree>,

    #[account(
        mut,
        seeds = [b"bridge_vault"],
        bump
    )]
    pub bridge_vault: SystemAccount<'info>,

    /// First input nullifier. Shares the `b"nullifier"` namespace with
    /// `withdraw`/`shielded_transfer`, so `init` fails on a replay across any
    /// spend path.
    #[account(
        init,
        payer = authority,
        space = 8 + NullifierAccount::INIT_SPACE,
        seeds = [b"nullifier", nullifiers[0].as_ref()],
        bump
    )]
    pub nullifier_account_0: Account<'info, NullifierAccount>,

    /// Second input nullifier (a random dummy when only one real note is
    /// spent).
    #[account(
        init,
        payer = authority,
        space = 8 + NullifierAccount::INIT_SPACE,
        seeds = [b"nullifier", nullifiers[1].as_ref()],
        bump
    )]
    pub nullifier_account_1: Account<'info, NullifierAccount>,

    /// Destination for a withdrawal (`ext_amount < 0`). Bound into the proof
    /// via `ext_data_hash`, so the settling validator cannot redirect it.
    #[account(mut)]
    pub recipient: SystemAccount<'info>,

    /// The settling validator's account, bound by seeds to the `authority`
    /// signer: only a registered validator can settle, and the fee is credited
    /// here (mirrors `Withdraw`).
    #[account(
        mut,
        seeds = [b"validator", authority.key().as_ref()],
        bump
    )]
    pub validator_account: Account<'info, ValidatorAccount>,

    /// Validator registry; sets the quorum threshold (#260). Settlement must be
    /// co-signed by a supermajority, passed as `(wallet, validator PDA)` pairs
    /// in `remaining_accounts`.
    #[account(seeds = [b"validator_registry"], bump)]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    #[account(mut)]
    pub authority: Signer<'info>,

    pub system_program: Program<'info, System>,

    /// Funder of a private deposit (`ext_amount > 0`, #1774). Optional so
    /// withdrawals and pure transfers — which need no funder — keep their
    /// existing account list: pass `None` there, `Some(depositor)` for a
    /// deposit. Must be last: Anchor optional accounts are only valid at the
    /// end of the struct. `mut`: the deposit leg debits this account, so it
    /// must arrive writable — Anchor marks optional accounts readonly unless
    /// `mut` is set, and the system-transfer CPI would otherwise fail with
    /// a privilege-escalation error.
    #[account(mut)]
    pub depositor: Option<Signer<'info>>,
}

#[derive(Accounts)]
pub struct Pause<'info> {
    #[account(
        mut,
        seeds = [b"bridge_state"],
        bump
    )]
    pub bridge_state: Account<'info, BridgeState>,

    // Freeze/rotate power is gated on the COLD registry authority, NOT the hot
    // `bridge_state.authority` (the node-resident settlement key). Settlement
    // (`transact`) stays bound to the hot key but is quorum-gated; pause/unpause
    // and rotation are not quorum-gated, so a compromise of the deliberately-hot
    // key must not be able to freeze the bridge or rotate itself in. Requiring
    // the cold authority keeps those capabilities off the settlement host.
    #[account(
        seeds = [b"validator_registry"],
        bump,
        has_one = authority
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SetBridgeAuthority<'info> {
    #[account(
        mut,
        seeds = [b"bridge_state"],
        bump
    )]
    pub bridge_state: Account<'info, BridgeState>,

    // Rotation is a cold-authority operation (see `Pause`): the cold registry
    // authority manages the hot settlement key, so a compromised hot key cannot
    // rotate control away and lock out recovery.
    #[account(
        seeds = [b"validator_registry"],
        bump,
        has_one = authority
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SetDepositCap<'info> {
    #[account(
        mut,
        seeds = [b"bridge_state"],
        bump
    )]
    pub bridge_state: Account<'info, BridgeState>,

    // Cold-authority gated (see `Pause`): raising the loss ceiling must stay
    // off the hot settlement host, so a compromised settlement key cannot lift
    // the cap and enlarge the funds it can reach.
    #[account(
        seeds = [b"validator_registry"],
        bump,
        has_one = authority
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SetMinTokenStake<'info> {
    // Gated on the registry authority (the cold key today, a DAO/governance PDA
    // once parameter control migrates to token holders).
    #[account(
        mut,
        seeds = [b"validator_registry"],
        bump,
        has_one = authority
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct InitializeValidatorRegistry<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + ValidatorRegistry::INIT_SPACE,
        seeds = [b"validator_registry"],
        bump
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    #[account(mut)]
    pub authority: Signer<'info>,

    /// The SPL mint fixed as the dual-stake token half (recorded in
    /// `registry.stake_mint`). A devnet mock mint in rehearsal, the real
    /// PARALOOM mint at mainnet.
    pub stake_mint: InterfaceAccount<'info, Mint>,

    /// Shared vault holding every validator's locked token stake, owned by the
    /// `stake_vault_authority` PDA. Created here once; `register_validator`
    /// transfers into it and `withdraw`/`slash` move out under the PDA signer.
    #[account(
        init,
        payer = authority,
        seeds = [b"stake_token_vault"],
        bump,
        token::mint = stake_mint,
        token::authority = stake_vault_authority,
        token::token_program = token_program,
    )]
    pub stake_token_vault: InterfaceAccount<'info, TokenAccount>,

    /// PDA that owns `stake_token_vault`; signs token outflows on withdraw/slash.
    ///
    /// CHECK: address pinned by seeds; used only as the vault's token authority.
    #[account(seeds = [b"stake_vault_authority"], bump)]
    pub stake_vault_authority: UncheckedAccount<'info>,

    /// Same upgrade-authority gate as `Initialize` (#204) — closes the init
    /// front-run race for the validator registry.
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,

    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

/// Accounts for [`init_stake_token_vault`] — the dual-stake vault migration for a
/// registry that predates the vault. Mirrors the vault-creation half of
/// [`InitializeValidatorRegistry`] (same seeds, same authority PDA, same
/// interface token program) but takes no `validator_registry`, so it runs
/// against a registry whose PDA already exists.
#[derive(Accounts)]
pub struct InitStakeTokenVault<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    /// The dual-stake mint the vault holds. Must match the mint
    /// `reset_validator_registry` pins into the registry.
    pub stake_mint: InterfaceAccount<'info, Mint>,

    /// Shared vault holding every validator's locked token stake, owned by the
    /// `stake_vault_authority` PDA. Same seeds `register_validator` derives.
    #[account(
        init,
        payer = authority,
        seeds = [b"stake_token_vault"],
        bump,
        token::mint = stake_mint,
        token::authority = stake_vault_authority,
        token::token_program = token_program,
    )]
    pub stake_token_vault: InterfaceAccount<'info, TokenAccount>,

    /// PDA that owns `stake_token_vault`; signs token outflows on withdraw/slash.
    ///
    /// CHECK: address pinned by seeds; used only as the vault's token authority.
    #[account(seeds = [b"stake_vault_authority"], bump)]
    pub stake_vault_authority: UncheckedAccount<'info>,

    /// Upgrade-authority gate (#204), same as the other `initialize_*`.
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,

    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

/// Accounts for [`init_asset_vault`] — a per-asset shielded-token vault (#779).
/// Mirrors [`InitStakeTokenVault`] but keyed by `mint`, so there is one vault
/// per shielded SPL asset.
#[derive(Accounts)]
pub struct InitAssetVault<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    /// The SPL mint this vault holds shielded balances of.
    pub mint: InterfaceAccount<'info, Mint>,

    /// Per-asset vault: one program-owned `TokenAccount` PDA per mint, owned by
    /// the shared `asset_vault_authority`. `deposit_note_spl` funds it; an SPL
    /// `transact` withdraw pays out of it.
    #[account(
        init,
        payer = authority,
        seeds = [b"asset_vault", mint.key().as_ref()],
        bump,
        token::mint = mint,
        token::authority = asset_vault_authority,
        token::token_program = token_program,
    )]
    pub asset_vault: InterfaceAccount<'info, TokenAccount>,

    /// PDA that owns every asset vault; signs token outflows on an SPL withdraw.
    ///
    /// CHECK: address pinned by seeds; used only as the vaults' token authority.
    #[account(seeds = [b"asset_vault_authority"], bump)]
    pub asset_vault_authority: UncheckedAccount<'info>,

    /// Per-asset config: fail-closed deposit cap (starts 0) plus accounting.
    #[account(
        init,
        payer = authority,
        space = AssetConfig::SPACE,
        seeds = [b"asset_config", mint.key().as_ref()],
        bump,
    )]
    pub asset_config: Account<'info, AssetConfig>,

    /// Upgrade-authority gate (#204), same as the other `initialize_*`.
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,

    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

/// Accounts for [`set_asset_deposit_cap`] — open/adjust one mint's SPL cap.
#[derive(Accounts)]
pub struct SetAssetDepositCap<'info> {
    #[account(mut, seeds = [b"asset_config", asset_config.mint.as_ref()], bump = asset_config.bump)]
    pub asset_config: Account<'info, AssetConfig>,

    #[account(mut)]
    pub authority: Signer<'info>,

    /// Upgrade-authority gate (#204).
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,
}

/// Accounts for [`deposit_note_spl`] — shield an SPL token into a note (#779).
#[derive(Accounts)]
pub struct DepositNoteSpl<'info> {
    /// Read only for the global `paused` flag; SPL accounting lives in
    /// `asset_config`, so `BridgeState` is never mutated here.
    #[account(seeds = [b"bridge_state"], bump)]
    pub bridge_state: Account<'info, BridgeState>,

    #[account(mut, seeds = [b"asset_config", mint.key().as_ref()], bump = asset_config.bump)]
    pub asset_config: Account<'info, AssetConfig>,

    pub mint: InterfaceAccount<'info, Mint>,

    #[account(
        mut,
        seeds = [b"asset_vault", mint.key().as_ref()],
        bump,
        token::mint = mint,
    )]
    pub asset_vault: InterfaceAccount<'info, TokenAccount>,

    #[account(
        mut,
        token::mint = mint,
        token::authority = depositor,
    )]
    pub depositor_token_account: InterfaceAccount<'info, TokenAccount>,

    #[account(mut, seeds = [b"merkle_tree"], bump)]
    pub merkle_tree: AccountLoader<'info, crate::merkle_tree::IncrementalMerkleTree>,

    #[account(mut)]
    pub depositor: Signer<'info>,

    pub token_program: Interface<'info, TokenInterface>,
}

/// Accounts for [`migrate_bridge_state`] — grow a pre-`deposit_cap` BridgeState.
/// Uses `UncheckedAccount` (not `Account<BridgeState>`) because the whole point
/// is that the short account no longer deserializes; the handler checks the
/// discriminator by hand before resizing, like `reset_validator_registry`.
#[derive(Accounts)]
pub struct MigrateBridgeState<'info> {
    /// CHECK: discriminator-checked and resized in the handler; cannot be
    /// `Account<BridgeState>` because the pre-migration account is too short to
    /// deserialize.
    #[account(mut, seeds = [b"bridge_state"], bump)]
    pub bridge_state: UncheckedAccount<'info>,

    #[account(mut)]
    pub authority: Signer<'info>,

    /// Upgrade-authority gate (#204), same as the other migrations.
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitializeMerkleTree<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + crate::merkle_tree::MERKLE_TREE_SIZE,
        seeds = [b"merkle_tree"],
        bump
    )]
    pub merkle_tree: AccountLoader<'info, crate::merkle_tree::IncrementalMerkleTree>,

    #[account(mut)]
    pub authority: Signer<'info>,

    /// Upgrade-authority gate (#204), same as the other `initialize_*`.
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RegisterValidator<'info> {
    #[account(
        init,
        payer = validator,
        space = 8 + ValidatorAccount::INIT_SPACE,
        seeds = [b"validator", validator.key().as_ref()],
        bump
    )]
    pub validator_account: Account<'info, ValidatorAccount>,

    #[account(
        mut,
        seeds = [b"validator_registry"],
        bump
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    #[account(mut)]
    pub validator: Signer<'info>,

    /// The dual-stake mint (pinned to the registry's), needed for the
    /// `transfer_checked` into the vault.
    #[account(address = validator_registry.stake_mint)]
    pub stake_mint: InterfaceAccount<'info, Mint>,

    /// The validator's token account holding the token stake to lock. Its mint
    /// must be the registry's pinned `stake_mint` and it must be owned by the
    /// registering validator.
    #[account(
        mut,
        token::mint = validator_registry.stake_mint,
        token::authority = validator,
    )]
    pub validator_token_account: InterfaceAccount<'info, TokenAccount>,

    /// Shared token-stake vault (destination for the locked token half).
    #[account(
        mut,
        seeds = [b"stake_token_vault"],
        bump,
    )]
    pub stake_token_vault: InterfaceAccount<'info, TokenAccount>,

    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UnregisterValidator<'info> {
    #[account(
        mut,
        seeds = [b"validator", validator.key().as_ref()],
        bump,
        has_one = validator
    )]
    pub validator_account: Account<'info, ValidatorAccount>,

    #[account(
        mut,
        seeds = [b"validator_registry"],
        bump
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    #[account(mut)]
    pub validator: Signer<'info>,
}

#[derive(Accounts)]
pub struct UpdateReputation<'info> {
    #[account(
        mut,
        seeds = [b"validator", validator_account.validator.as_ref()],
        bump
    )]
    pub validator_account: Account<'info, ValidatorAccount>,

    #[account(
        seeds = [b"validator_registry"],
        bump,
        has_one = authority
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct ClaimRewards<'info> {
    #[account(seeds = [b"bridge_state"], bump)]
    pub bridge_state: Account<'info, BridgeState>,

    #[account(
        mut,
        seeds = [b"validator", validator.key().as_ref()],
        bump,
        has_one = validator
    )]
    pub validator_account: Account<'info, ValidatorAccount>,

    #[account(
        mut,
        seeds = [b"bridge_vault"],
        bump
    )]
    pub bridge_vault: SystemAccount<'info>,

    #[account(mut)]
    pub validator: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct DeactivateValidator<'info> {
    #[account(
        mut,
        seeds = [b"validator", validator_account.validator.as_ref()],
        bump
    )]
    pub validator_account: Account<'info, ValidatorAccount>,

    #[account(
        mut,
        seeds = [b"validator_registry"],
        bump,
        has_one = authority
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct WithdrawUnbondedStake<'info> {
    #[account(
        mut,
        seeds = [b"validator", validator.key().as_ref()],
        bump,
        has_one = validator,
        close = validator
    )]
    pub validator_account: Account<'info, ValidatorAccount>,

    #[account(mut)]
    pub validator: Signer<'info>,

    /// The dual-stake mint (the vault's), needed for the `transfer_checked`
    /// return.
    #[account(address = stake_token_vault.mint)]
    pub stake_mint: InterfaceAccount<'info, Mint>,

    /// Destination for the returned token stake — the validator's own token
    /// account, of the same mint the vault holds.
    #[account(
        mut,
        constraint = validator_token_account.mint == stake_token_vault.mint,
        token::authority = validator,
    )]
    pub validator_token_account: InterfaceAccount<'info, TokenAccount>,

    #[account(
        mut,
        seeds = [b"stake_token_vault"],
        bump,
    )]
    pub stake_token_vault: InterfaceAccount<'info, TokenAccount>,

    /// CHECK: PDA that owns the vault; pinned by seeds, signs the token return.
    #[account(seeds = [b"stake_vault_authority"], bump)]
    pub stake_vault_authority: UncheckedAccount<'info>,

    pub token_program: Interface<'info, TokenInterface>,
}

#[derive(Accounts)]
#[instruction(validator: Pubkey)]
pub struct MigrateValidatorAccount<'info> {
    /// The validator PDA to grow. Untyped because pre-migration bytes are
    /// shorter than the current `ValidatorAccount`; the body re-checks the
    /// discriminator and reallocs.
    ///
    /// CHECK: address pinned by seeds; identity + realloc validated in the body.
    #[account(mut, seeds = [b"validator", validator.as_ref()], bump)]
    pub validator_account: UncheckedAccount<'info>,

    #[account(mut)]
    pub authority: Signer<'info>,

    /// Upgrade-authority gate (#204), same as the registry migration.
    ///
    /// CHECK: validated by seeds + `check_upgrade_authority` body call.
    #[account(
        seeds = [crate::ID.as_ref()],
        bump,
        seeds::program = bpf_loader_upgradeable::id(),
    )]
    pub program_data: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SlashValidator<'info> {
    #[account(
        mut,
        seeds = [b"validator", validator_account.validator.as_ref()],
        bump
    )]
    pub validator_account: Account<'info, ValidatorAccount>,

    /// Dead-end vault for slashed SOL, kept OUT of `bridge_vault` so it never
    /// counts against the deposit cap (#728). The cap is measured against the
    /// live `bridge_vault` balance, and slashed SOL routed there would sit
    /// forever with no withdrawal path, permanently eroding the deposit headroom
    /// meant for real user liabilities. Slashed SOL is forfeited by design (the
    /// token half is burned), so this is a holding PDA parallel to that burn; a
    /// later governed sweep to a treasury can spend it without ever touching the
    /// deposit/withdrawal-critical `bridge_vault`.
    ///
    /// CHECK: lamport sink pinned by seeds; only credited here.
    #[account(mut, seeds = [b"slashed_funds_vault"], bump)]
    pub slashed_funds_vault: UncheckedAccount<'info>,

    #[account(
        mut,
        seeds = [b"validator_registry"],
        bump,
        has_one = authority
    )]
    pub validator_registry: Account<'info, ValidatorRegistry>,

    /// The dual-stake mint (pinned to the registry's), needed to burn the
    /// slashed token half from the vault.
    #[account(
        mut,
        address = validator_registry.stake_mint
    )]
    pub stake_mint: InterfaceAccount<'info, Mint>,

    #[account(
        mut,
        seeds = [b"stake_token_vault"],
        bump,
    )]
    pub stake_token_vault: InterfaceAccount<'info, TokenAccount>,

    /// CHECK: PDA that owns the vault; pinned by seeds, signs the token burn.
    #[account(seeds = [b"stake_vault_authority"], bump)]
    pub stake_vault_authority: UncheckedAccount<'info>,

    pub token_program: Interface<'info, TokenInterface>,

    pub authority: Signer<'info>,
}

#[account]
#[derive(InitSpace)]
pub struct BridgeState {
    /// Semver-encoded program version: major(8) | minor(8) | patch(8) |
    /// reserved(8). v0.4.0 → 0x00040000. Placed first so the L2 can
    /// read it from the raw account at a fixed offset (8 + 0..4) after
    /// Anchor's 8-byte account discriminator, without deserialising
    /// the rest of the struct.
    pub program_version: u32,
    pub authority: Pubkey,
    pub total_deposited: u64,
    pub total_withdrawn: u64,
    pub deposit_count: u64,
    pub withdrawal_count: u64,
    pub paused: bool,
    /// DEPRECATED / RESERVED. The legacy off-chain-root shielded path
    /// (`update_merkle_root` / `withdraw` / `shielded_transfer`) was removed;
    /// all shielded settlement now goes through `transact`, which proves
    /// membership against the program-owned incremental `merkle_tree` account
    /// and its `is_known_root` ring buffer. This field is written only once, at
    /// `initialize`, and read nowhere. It is retained solely to keep the
    /// `BridgeState` account layout byte-compatible with already-deployed
    /// state; do not reintroduce a reader.
    pub merkle_root: [u8; 32],
    /// Maximum the vault's **current** lamport balance may reach via deposits
    /// (the TVL cap). Bounds total funds-at-risk: no bug can lose more than the
    /// vault can hold, and `deposit_note` refuses any deposit that would push
    /// the live balance past this. It is the *current* value, not cumulative
    /// deposits, so withdrawals free headroom and the ceiling tracks live TVL.
    /// Initialised to `0` (deposits closed) — the cold authority opens the pool
    /// to a chosen ceiling via `set_deposit_cap`. Appended last to keep the
    /// fixed `program_version` offset the L2 reads unchanged.
    pub deposit_cap: u64,
}

/// Per-asset SPL shielding config (#779): one PDA per enabled mint, holding a
/// fail-closed deposit cap plus accounting. The SPL parallel to `BridgeState`'s
/// native `deposit_cap`/`total_deposited`/`deposit_count`, kept separate so the
/// native lamport path's byte layout and semantics are untouched.
#[account]
pub struct AssetConfig {
    /// The mint this config governs (redundant with the PDA seed; stored so
    /// `SetAssetDepositCap` can re-derive the seed without a mint account).
    pub mint: Pubkey,
    /// Ceiling on the vault's **current** token balance; deposits closed at 0.
    pub deposit_cap: u64,
    /// Cumulative shielded into this asset (informational, like the native one).
    pub total_deposited: u64,
    pub deposit_count: u64,
    pub bump: u8,
}

impl AssetConfig {
    /// 8 discriminator + 32 mint + 8 cap + 8 total + 8 count + 1 bump.
    pub const SPACE: usize = 8 + 32 + 8 + 8 + 8 + 1;
}

#[account]
#[derive(InitSpace)]
pub struct NullifierAccount {
    pub nullifier: [u8; 32],
    pub used_at: i64,
    pub withdrawal_id: u64,
}

#[account]
#[derive(InitSpace)]
pub struct ValidatorRegistry {
    pub authority: Pubkey,
    pub total_validators: u64,
    pub active_validators: u64,
    pub minimum_stake: u64,
    /// Sum of `stake_amount` over all currently-active validators. The BFT
    /// quorum is weighted by this (a supermajority of stake, not of head count)
    /// so a permissionless registry cannot be Sybil-forged with many tiny
    /// validators. Maintained on register / unregister / slash.
    pub total_active_stake: u64,
    /// The SPL mint that `register_validator` accepts as the token half of the
    /// dual-stake. Pinned here (set at `initialize_validator_registry`) so a
    /// validator cannot substitute a worthless token: register validates the
    /// staked token account's mint against this. A devnet mock mint in
    /// rehearsal, the real PARALOOM mint at mainnet — swapping is a config
    /// change. Appended last to keep the existing field offsets unchanged.
    pub stake_mint: Pubkey,
    /// The enforced token-stake floor for the dual-stake: `register_validator`
    /// requires `token_stake_amount >= min_token_stake`. Config (settable by the
    /// cold/DAO authority via `set_min_token_stake`) so it tracks the token's
    /// price without a redeploy. Both `initialize_validator_registry` and
    /// `reset_validator_registry` start it at [`RECOMMENDED_MIN_TOKEN_STAKE`]:
    /// zero would mean every registration clears the gate, so the gate opens
    /// only when the authority lowers it on purpose.
    pub min_token_stake: u64,
}

#[account]
#[derive(InitSpace)]
pub struct ValidatorAccount {
    pub validator: Pubkey,
    pub stake_amount: u64,
    pub reputation_score: u64,
    pub total_tasks_verified: u64,
    pub successful_verifications: u64,
    pub registered_at: i64,
    pub last_active: i64,
    pub is_active: bool,
    pub pending_rewards: u64,
    pub total_earnings: u64,
    pub times_slashed: u64,
    /// Lamports withheld after `unregister_validator` or a deactivating slash,
    /// pending release by `withdraw_unbonded_stake` (0 when nothing is pending).
    pub unbonding_amount: u64,
    /// Earliest slot at which withheld `unbonding_amount` may be withdrawn.
    pub unbonding_slot: u64,
    /// The validator's locked PARALOOM-token stake (the dual-stake token half),
    /// held in the shared `stake_token_vault` and accounted here. Parallels
    /// `stake_amount`: set on register, moved to `token_unbonding_amount` on
    /// unregister, slashed (burned from the vault) alongside the SOL stake.
    pub token_stake_amount: u64,
    /// Token stake withheld in the vault after unregister/deactivating-slash,
    /// released to the validator by `withdraw_unbonded_stake` once the same
    /// `unbonding_slot` elapses. Parallels `unbonding_amount` for the token.
    pub token_unbonding_amount: u64,
}

/// Emitted by `deposit_note` (circuit v3): the appended note commitment and its
/// tree position, so the wallet learns where its note landed.
#[event]
pub struct DepositNoteEvent {
    pub depositor: Pubkey,
    pub amount: u64,
    pub commitment: [u8; 32],
    pub leaf_index: u64,
    pub timestamp: i64,
}

#[event]
pub struct DepositNoteSplEvent {
    pub depositor: Pubkey,
    pub mint: Pubkey,
    pub amount: u64,
    pub commitment: [u8; 32],
    pub leaf_index: u64,
    pub timestamp: i64,
}

#[event]
pub struct TransactEvent {
    pub nullifier0: [u8; 32],
    pub nullifier1: [u8; 32],
    pub out_commitment0: [u8; 32],
    pub out_commitment1: [u8; 32],
    pub new_root: [u8; 32],
    pub ext_amount: i64,
    pub fee: u64,
    pub recipient: Pubkey,
    pub timestamp: i64,
    pub settlement_id: u64,
}

#[event]
pub struct ValidatorRegisteredEvent {
    pub validator: Pubkey,
    pub stake_amount: u64,
    pub timestamp: i64,
}

#[event]
pub struct ValidatorUnregisteredEvent {
    pub validator: Pubkey,
    pub stake_returned: u64,
    pub timestamp: i64,
}

#[event]
pub struct UnbondedStakeWithdrawnEvent {
    pub validator: Pubkey,
    pub amount: u64,
    pub timestamp: i64,
}

#[event]
pub struct RegistryResetEvent {
    pub authority: Pubkey,
    pub active_validators: u64,
    pub total_active_stake: u64,
    pub timestamp: i64,
}

#[event]
pub struct ValidatorSlashedEvent {
    pub validator: Pubkey,
    pub slash_amount: u64,
    pub slash_percentage: u8,
    pub old_stake: u64,
    pub new_stake: u64,
    pub timestamp: i64,
}

#[event]
pub struct RewardClaimedEvent {
    pub validator: Pubkey,
    pub amount: u64,
    pub timestamp: i64,
}

#[error_code]
pub enum BridgeError {
    #[msg("Bridge is paused")]
    BridgePaused,

    #[msg("Invalid amount")]
    InvalidAmount,

    #[msg("Invalid proof")]
    InvalidProof,

    #[msg("Proof exceeds maximum length")]
    ProofTooLarge,

    #[msg("Insufficient funds in bridge")]
    InsufficientFunds,

    #[msg("Nullifier already used")]
    NullifierAlreadyUsed,

    #[msg("Insufficient stake amount")]
    InsufficientStake,

    #[msg("Validator not active")]
    ValidatorNotActive,

    #[msg("Invalid validator")]
    InvalidValidator,

    #[msg("Withdrawal request expired (current slot > expiration_slot)")]
    WithdrawalExpired,

    #[msg("Duplicate input nullifier in transfer")]
    DuplicateNullifier,

    #[msg("Nullifier is not a canonical field element (>= BN254 scalar modulus)")]
    NonCanonicalNullifier,

    #[msg("Value is not a canonical field element (>= BN254 scalar modulus)")]
    NonCanonicalFieldElement,

    #[msg("Initialize signer must be the program's upgrade authority")]
    UnauthorizedInit,

    #[msg("Validator quorum not met for settlement")]
    QuorumNotMet,

    #[msg("Unbonding period has not elapsed yet")]
    UnbondingNotElapsed,

    #[msg("No unbonding stake is pending withdrawal")]
    NothingUnbonding,

    #[msg("Claim pending rewards before withdrawing unbonded stake (the account is closed on withdraw)")]
    PendingRewardsUnclaimed,

    #[msg("Merkle root is not in the on-chain root history")]
    UnknownMerkleRoot,

    #[msg("Deposit would push the vault balance past the deposit cap")]
    DepositCapExceeded,

    #[msg("Token stake is below the minimum required for the dual-stake")]
    InsufficientTokenStake,

    #[msg("Registry reset rebuilt fewer active validators than the caller declared (incomplete remaining_accounts list)")]
    RegistryResetCountMismatch,
}
