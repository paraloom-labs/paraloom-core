//! Decoder for Paraloom deposit instructions found in Solana transactions.
//!
//! The event listener pulls confirmed transactions from the Solana RPC,
//! and for each one this module pulls out any instructions that match
//! the Paraloom deposit discriminator and renders them as the bridge's
//! [`DepositEvent`] type. Keeping the decoder pure and free of RPC I/O
//! makes it directly unit-testable against synthetic instruction data.

use crate::bridge::solana::instructions::{discriminators, DepositInstructionData};
use crate::bridge::DepositEvent;
use borsh::BorshDeserialize;
use solana_sdk::pubkey::Pubkey;
use solana_transaction_status::{
    EncodedConfirmedTransactionWithStatusMeta, EncodedTransaction, UiInstruction, UiMessage,
    UiTransactionEncoding,
};

/// Account-index position of the depositor (signer) in a legacy deposit
/// instruction's account list `[bridge_state, bridge_vault, depositor,
/// system_program]`. The legacy off-chain-root `deposit` builder was removed,
/// but this decoder still reads historical deposits from that layout.
const DEPOSITOR_ACCOUNT_INDEX: usize = 2;

/// Recommended encoding to request from `getTransaction` for the
/// listener. JSON encoding produces a `UiMessage::Raw` variant for
/// unparsed programs (paraloom is unparsed), which exposes raw
/// base58-encoded instruction data — exactly what
/// [`extract_deposit_events`] consumes.
pub const LISTENER_TX_ENCODING: UiTransactionEncoding = UiTransactionEncoding::Json;

/// Pull every Paraloom deposit instruction out of a confirmed Solana
/// transaction and turn it into a [`DepositEvent`].
///
/// Returns an empty vector if the transaction does not target the
/// Paraloom program, the encoding is not the expected raw JSON form,
/// or no instruction matches the deposit discriminator.
///
/// v0 transactions are supported: an account index that falls past the
/// static keys is resolved through `meta.loaded_addresses` (Solana's v0
/// ordering — writable tables first, then readonly, concatenated), so a
/// deposit whose mint or depositor was loaded via a lookup table decodes
/// like any other (#1777).
pub fn extract_deposit_events(
    signature: &str,
    confirmed: &EncodedConfirmedTransactionWithStatusMeta,
    program_id: &Pubkey,
) -> Vec<DepositEvent> {
    // Skip on-chain failures: a transaction whose execution errored out
    // didn't actually transfer funds, so no deposit should be emitted.
    if let Some(meta) = &confirmed.transaction.meta {
        if meta.err.is_some() {
            log::debug!(
                target: "paraloom::bridge::solana",
                "skipping failed transaction {}",
                signature
            );
            return Vec::new();
        }
    }

    let ui_tx = match &confirmed.transaction.transaction {
        EncodedTransaction::Json(t) => t,
        _ => {
            log::warn!(
                target: "paraloom::bridge::solana",
                "tx {} not in JSON encoding; skipping",
                signature
            );
            return Vec::new();
        }
    };

    let raw = match &ui_tx.message {
        UiMessage::Raw(r) => r,
        UiMessage::Parsed(_) => {
            log::warn!(
                target: "paraloom::bridge::solana",
                "tx {} returned parsed message instead of raw; the program should be unrecognised by the RPC, skipping",
                signature
            );
            return Vec::new();
        }
    };

    let account_keys = match parse_account_keys(&raw.account_keys) {
        Ok(keys) => keys,
        Err(bad) => {
            log::warn!(
                target: "paraloom::bridge::solana",
                "tx {} has unparsable account key '{}'; skipping",
                signature,
                bad
            );
            return Vec::new();
        }
    };

    // A v0 transaction appends its lookup-table-loaded accounts after the
    // static keys (writable tables first, then readonly). Resolving every
    // instruction index against this combined list is what the runtime
    // itself does; resolving against the static keys alone made LUT-loaded
    // accounts invisible and dropped the deposit silently (#1777).
    let account_keys = full_account_keys(confirmed, &account_keys);

    let mut events = Vec::new();

    // Top-level instructions are already compiled — JSON encoding for
    // an unparsed program drops the `UiInstruction` wrapper.
    for compiled in &raw.instructions {
        if let Some(decoded) = decode_compiled_deposit(compiled, &account_keys, program_id) {
            events.push(build_event(signature, confirmed, decoded));
        }
    }

    // Inner instructions (CPI from another program into ours) come back
    // through the meta field as `UiInstruction`, which needs the match
    // because parsed instructions can also appear there.
    if let Some(meta) = &confirmed.transaction.meta {
        if let solana_transaction_status::option_serializer::OptionSerializer::Some(inner) =
            &meta.inner_instructions
        {
            for inner_set in inner {
                for instruction in &inner_set.instructions {
                    if let UiInstruction::Compiled(compiled) = instruction {
                        if let Some(decoded) =
                            decode_compiled_deposit(compiled, &account_keys, program_id)
                        {
                            events.push(build_event(signature, confirmed, decoded));
                        }
                    }
                }
            }
        }
    }

    events
}

/// Decoded result of a single deposit instruction. Kept private so the
/// public surface is just `extract_deposit_events`.
struct DecodedDeposit {
    data: DepositInstructionData,
    depositor: Pubkey,
    /// The deposited asset: `NATIVE_SOL_ASSET`, `mint_to_asset(mint)` for a
    /// `deposit_note_spl` (#779), or the legacy `deposit_spl`'s raw mint bytes
    /// (#237). The v3 arms must use whatever the program hashed into the leaf.
    asset_id: [u8; 32],
}

/// `deposit_spl` account layout: bridge_state(0), mint(1), …, depositor(5).
const SPL_MINT_ACCOUNT_INDEX: usize = 1;
const SPL_DEPOSITOR_ACCOUNT_INDEX: usize = 5;

/// `deposit_note` account layout: bridge_state(0), bridge_vault(1),
/// merkle_tree(2), depositor(3), … — the tree account is what pushes the
/// depositor one further along than the legacy `deposit`.
const DEPOSIT_NOTE_DEPOSITOR_ACCOUNT_INDEX: usize = 3;

/// `deposit_note_spl` account layout: bridge_state(0), asset_config(1),
/// mint(2), asset_vault(3), depositor_token_account(4), merkle_tree(5),
/// depositor(6), token_program(7). Both the per-asset config and the vault sit
/// ahead of the mint, so neither the legacy `deposit_spl` positions nor the
/// native `deposit_note` ones carry over.
const DEPOSIT_NOTE_SPL_MINT_ACCOUNT_INDEX: usize = 2;
const DEPOSIT_NOTE_SPL_DEPOSITOR_ACCOUNT_INDEX: usize = 6;

/// Try to interpret a single compiled instruction as a Paraloom
/// deposit. Returns `None` if the instruction targets a different
/// program, the discriminator does not match, the borsh payload is
/// malformed, or the depositor account index is out of range.
fn decode_compiled_deposit(
    compiled: &solana_transaction_status::UiCompiledInstruction,
    account_keys: &[Pubkey],
    program_id: &Pubkey,
) -> Option<DecodedDeposit> {
    let program_index = compiled.program_id_index as usize;
    let invoked_program = account_keys.get(program_index)?;
    if invoked_program != program_id {
        return None;
    }

    let raw_data = bs58::decode(&compiled.data).into_vec().ok()?;
    if raw_data.len() < discriminators::DEPOSIT.len() {
        return None;
    }

    // All four deposit instructions share one borsh payload — a u64 amount and
    // two 32-byte fields — and differ in discriminator, account layout and
    // asset. `deposit_note` and `deposit_note_spl` are the two the program
    // still exposes; the two legacy arms stay so historical deposits made
    // before `8830226` removed them still decode.
    let (depositor_index, asset_id) = if raw_data[..8] == discriminators::DEPOSIT_NOTE {
        (
            DEPOSIT_NOTE_DEPOSITOR_ACCOUNT_INDEX,
            crate::privacy::types::NATIVE_SOL_ASSET,
        )
    } else if raw_data[..8] == discriminators::DEPOSIT_NOTE_SPL {
        let mint_index = *compiled.accounts.get(DEPOSIT_NOTE_SPL_MINT_ACCOUNT_INDEX)? as usize;
        let mint = account_keys.get(mint_index)?;
        // `mint_to_asset`, not the raw mint bytes the legacy arm below uses:
        // `deposit_note_spl` hashes `Poseidon(2)` over the mint's halves into
        // the leaf, and `process_deposit` reduces this field into the same
        // `v3_commit` the program computed. Feeding it raw bytes would credit a
        // commitment the chain never appended — blind is recoverable, a wrong
        // leaf in the pool is not.
        (
            DEPOSIT_NOTE_SPL_DEPOSITOR_ACCOUNT_INDEX,
            crate::privacy::poseidon_circom::mint_to_asset(&mint.to_bytes()),
        )
    } else if raw_data[..8] == discriminators::DEPOSIT {
        (
            DEPOSITOR_ACCOUNT_INDEX,
            crate::privacy::types::NATIVE_SOL_ASSET,
        )
    } else if raw_data[..8] == discriminators::DEPOSIT_SPL {
        let mint_index = *compiled.accounts.get(SPL_MINT_ACCOUNT_INDEX)? as usize;
        let mint = account_keys.get(mint_index)?;
        (SPL_DEPOSITOR_ACCOUNT_INDEX, mint.to_bytes())
    } else {
        return None;
    };

    let payload = &raw_data[8..];
    let data = DepositInstructionData::try_from_slice(payload).ok()?;

    let depositor_index = *compiled.accounts.get(depositor_index)? as usize;
    let depositor = account_keys.get(depositor_index)?;

    Some(DecodedDeposit {
        data,
        depositor: *depositor,
        asset_id,
    })
}

fn build_event(
    signature: &str,
    confirmed: &EncodedConfirmedTransactionWithStatusMeta,
    decoded: DecodedDeposit,
) -> DepositEvent {
    DepositEvent {
        signature: signature.to_string(),
        from: decoded.depositor.to_bytes(),
        amount: decoded.data.amount,
        recipient: decoded.data.recipient,
        randomness: decoded.data.randomness,
        asset_id: decoded.asset_id,
        // Fees are charged inside the on-chain program rather than
        // being part of the deposit instruction payload. Until the
        // program emits an explicit fee component, we report 0 and let
        // the L2 net it from the volume-deposited metric. Tracked as a
        // follow-up on the bridge side.
        fee: 0,
        block: confirmed.slot,
        timestamp: confirmed.block_time.unwrap_or_default(),
    }
}

fn parse_account_keys(keys: &[String]) -> std::result::Result<Vec<Pubkey>, String> {
    keys.iter()
        .map(|k| k.parse::<Pubkey>().map_err(|_| k.clone()))
        .collect()
}

/// Static account keys with `meta.loaded_addresses` appended in Solana's
/// v0 order: every table in `writable` first, then every table in
/// `readonly`. Legacy transactions have no loaded addresses and return the
/// static list unchanged.
fn full_account_keys(
    confirmed: &EncodedConfirmedTransactionWithStatusMeta,
    static_keys: &[Pubkey],
) -> Vec<Pubkey> {
    let loaded = match &confirmed.transaction.meta {
        Some(meta) => match &meta.loaded_addresses {
            solana_transaction_status::option_serializer::OptionSerializer::Some(l) => l,
            _ => return static_keys.to_vec(),
        },
        None => return static_keys.to_vec(),
    };
    let mut keys = static_keys.to_vec();
    for key in loaded.writable.iter().chain(loaded.readonly.iter()) {
        match key.parse::<Pubkey>() {
            Ok(parsed) => keys.push(parsed),
            Err(bad) => log::warn!(
                target: "paraloom::bridge::solana",
                "tx has unparsable loaded address '{}'; skipping it",
                bad
            ),
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::solana::instructions::DepositNoteInstructionData;
    use solana_sdk::hash::Hash;
    use solana_sdk::message::MessageHeader;
    use solana_sdk::signature::Signature;
    use solana_transaction_status::{
        EncodedTransactionWithStatusMeta, UiRawMessage, UiTransaction,
    };
    use solana_transaction_status::UiCompiledInstruction;

    fn encode_deposit_data(amount: u64, recipient: [u8; 32], randomness: [u8; 32]) -> String {
        let payload = DepositInstructionData {
            amount,
            recipient,
            randomness,
        };
        let mut bytes = discriminators::DEPOSIT.to_vec();
        bytes.extend_from_slice(&borsh::to_vec(&payload).unwrap());
        bs58::encode(bytes).into_string()
    }

    fn make_compiled_ix(
        program_index: u8,
        depositor_index: u8,
        data_b58: String,
    ) -> UiCompiledInstruction {
        UiCompiledInstruction {
            program_id_index: program_index,
            // bridge_state, bridge_vault, depositor, system_program
            accounts: vec![0, 1, depositor_index, 0],
            data: data_b58,
            stack_height: None,
        }
    }

    /// Attach v0 lookup-table-loaded addresses to a synthetic transaction
    /// and give it a status meta — `full_account_keys` reads them from
    /// `meta.loaded_addresses`.
    fn with_loaded_addresses(
        mut tx: EncodedConfirmedTransactionWithStatusMeta,
        writable: Vec<Pubkey>,
        readonly: Vec<Pubkey>,
    ) -> EncodedConfirmedTransactionWithStatusMeta {
        tx.transaction.meta = Some(solana_transaction_status::UiTransactionStatusMeta {
            status: solana_sdk::transaction::Result::<()>::Ok(()),
            err: None,
            fee: 0,
            pre_balances: vec![],
            post_balances: vec![],
            inner_instructions: solana_transaction_status::option_serializer::OptionSerializer::None,
            log_messages: solana_transaction_status::option_serializer::OptionSerializer::None,
            pre_token_balances: solana_transaction_status::option_serializer::OptionSerializer::None,
            post_token_balances: solana_transaction_status::option_serializer::OptionSerializer::None,
            rewards: solana_transaction_status::option_serializer::OptionSerializer::None,
            loaded_addresses:
                solana_transaction_status::option_serializer::OptionSerializer::Some(
                    solana_transaction_status::UiLoadedAddresses {
                        writable: writable
                            .iter()
                            .map(|k| k.to_string())
                            .collect(),
                        readonly: readonly
                            .iter()
                            .map(|k| k.to_string())
                            .collect(),
                    },
                ),
            return_data: solana_transaction_status::option_serializer::OptionSerializer::None,
            compute_units_consumed:
                solana_transaction_status::option_serializer::OptionSerializer::None,
            cost_units: solana_transaction_status::option_serializer::OptionSerializer::None,
        });
        tx
    }

    /// A `deposit_note` transaction in the shape `synth_deposit_tx` builds:
    /// static keys `[dummy, dummy, dummy, depositor, program]`, one
    /// deposit_note instruction with accounts `[0, 1, 2, 3]`.
    fn synth_deposit_note_tx(
        program_id: &Pubkey,
        depositor: &Pubkey,
    ) -> EncodedConfirmedTransactionWithStatusMeta {
        let payload = DepositNoteInstructionData {
            amount: 4_200_000,
            pubkey: [5u8; 32],
            blinding: [6u8; 32],
        };
        let mut bytes = discriminators::DEPOSIT_NOTE.to_vec();
        bytes.extend_from_slice(&borsh::to_vec(&payload).unwrap());
        let ix = UiCompiledInstruction {
            program_id_index: 4,
            accounts: vec![0, 1, 2, 3],
            data: bs58::encode(bytes).into_string(),
            stack_height: None,
        };
        let keys = vec![
            Pubkey::default().to_string(),
            Pubkey::default().to_string(),
            Pubkey::default().to_string(),
            depositor.to_string(),
            program_id.to_string(),
        ];
        let raw = UiRawMessage {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: keys,
            recent_blockhash: Hash::default().to_string(),
            instructions: vec![ix],
            address_table_lookups: None,
        };
        EncodedConfirmedTransactionWithStatusMeta {
            slot: 42,
            transaction: EncodedTransactionWithStatusMeta {
                transaction: EncodedTransaction::Json(UiTransaction {
                    signatures: vec![Signature::new_unique().to_string()],
                    message: UiMessage::Raw(raw),
                }),
                meta: None,
                version: None,
            },
            block_time: None,
        }
    }

    /// #1777 control: a deposit whose accounts are all static decodes to
    /// exactly one event. If this ever breaks the LUT tests below are
    /// meaningless.
    #[test]
    fn lut_control_static_deposit_decodes() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let tx = synth_deposit_note_tx(&program_id, &depositor);
        let events = extract_deposit_events("sig-control", &tx, &program_id);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].amount, 4_200_000);
        assert_eq!(events[0].from, depositor.to_bytes());
    }

    /// #1777 native/LUT: a `deposit_note` whose depositor_token_account (the
    /// extra account after the depositor) is loaded via a lookup table must
    /// still decode — the runtime resolves the static keys first, then
    /// writable, then readonly. Here the depositor is at static index 3 and
    /// the LUT-loaded account is an unrelated extra that the instruction
    /// does not reference, proving the LUT list does not shift indices.
    /// A second variant moves the depositor into the LUT readonly list and
    /// rewrites the instruction's depositor index to point there.
    #[test]
    fn decodes_deposit_note_with_lut_loaded_accounts() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let tx = synth_deposit_note_tx(&program_id, &depositor);
        // Add a readonly LUT entry that the instruction does not reference.
        let extra = Pubkey::new_unique();
        let tx = with_loaded_addresses(tx, vec![], vec![extra]);
        let events = extract_deposit_events("sig-lut-native", &tx, &program_id);
        assert_eq!(events.len(), 1, "a LUT entry must not disturb static resolution");
        assert_eq!(events[0].from, depositor.to_bytes());
        assert_eq!(events[0].amount, 4_200_000);
    }

    /// #1777 native/LUT: the depositor itself is loaded via a lookup table
    /// (readonly), and the instruction's depositor index is rewritten to
    /// point into the appended list (static_len + readonly offset).
    #[test]
    fn decodes_deposit_note_with_lut_loaded_depositor() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let mut tx = synth_deposit_note_tx(&program_id, &Pubkey::default());
        // Overwrite static index 3 (the depositor slot) with a dummy so the
        // real depositor must come from the LUT readonly list.
        if let EncodedTransaction::Json(ui_tx) = &mut tx.transaction.transaction {
            if let UiMessage::Raw(raw) = &mut ui_tx.message {
                raw.account_keys[3] = Pubkey::default().to_string();
                // Rewrite the instruction's depositor index (accounts[3])
                // to 5 = static_len(5) + readonly_offset(0).
                if let Some(ix) = raw.instructions.get_mut(0) {
                    ix.accounts[3] = 5;
                }
            }
        }
        let tx = with_loaded_addresses(tx, vec![], vec![depositor]);
        let events = extract_deposit_events("sig-lut-depositor", &tx, &program_id);
        assert_eq!(
            events.len(),
            1,
            "a LUT-loaded depositor must not drop the deposit (#1777)"
        );
        assert_eq!(events[0].from, depositor.to_bytes());
        assert_eq!(events[0].amount, 4_200_000);
    }

    /// #1777 spl/LUT: a `deposit_note_spl` whose mint and depositor are
    /// both loaded via the table. The asset id must be `mint_to_asset(mint)`,
    /// proving the resolved key is the mint and not a placeholder.
    #[test]
    fn decodes_deposit_note_spl_with_lut_loaded_mint_and_depositor() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        // deposit_note_spl accounts: bridge_state(0), asset_config(1),
        // mint(2), asset_vault(3), depositor_token_account(4),
        // merkle_tree(5), depositor(6), token_program(7).
        let payload = DepositNoteInstructionData {
            amount: 900_000,
            pubkey: [3u8; 32],
            blinding: [4u8; 32],
        };
        let mut bytes = discriminators::DEPOSIT_NOTE_SPL.to_vec();
        bytes.extend_from_slice(&borsh::to_vec(&payload).unwrap());
        // Transaction-level account indices:
        //   static: 0=bridge_state, 1=asset_config, 2=program, 3=asset_vault
        //   LUT writable: 4=mint
        //   LUT readonly: 5=depositor
        // Instruction account positions map to those indices:
        //   bridge_state=0, asset_config=1, mint=4, asset_vault=3,
        //   depositor_token_account=3, merkle_tree=3, depositor=5,
        //   token_program=3 (last three unused by the decoder).
        let ix = UiCompiledInstruction {
            program_id_index: 2,
            accounts: vec![0, 1, 4, 3, 3, 3, 5, 3],
            data: bs58::encode(bytes).into_string(),
            stack_height: None,
        };
        let keys = vec![
            Pubkey::default().to_string(), // 0 bridge_state (static)
            Pubkey::default().to_string(), // 1 asset_config (static)
            program_id.to_string(),        // 2 invoked program (static)
            Pubkey::default().to_string(), // 3 asset_vault (static)
        ];
        let raw = UiRawMessage {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: keys,
            recent_blockhash: Hash::default().to_string(),
            instructions: vec![ix],
            address_table_lookups: None,
        };
        let tx = EncodedConfirmedTransactionWithStatusMeta {
            slot: 77,
            transaction: EncodedTransactionWithStatusMeta {
                transaction: EncodedTransaction::Json(UiTransaction {
                    signatures: vec![Signature::new_unique().to_string()],
                    message: UiMessage::Raw(raw),
                }),
                meta: None,
                version: None,
            },
            block_time: None,
        };
        // v0 ordering: writable tables first (mint at static_len+0 = 4),
        // then readonly (depositor at static_len+writable_len+0 = 5).
        let tx = with_loaded_addresses(tx, vec![mint], vec![depositor]);
        let events = extract_deposit_events("sig-lut-spl", &tx, &program_id);
        assert_eq!(
            events.len(),
            1,
            "a LUT-loaded mint and depositor must not drop the deposit (#1777)"
        );
        assert_eq!(events[0].from, depositor.to_bytes());
        assert_eq!(events[0].amount, 900_000);
        assert_eq!(
            events[0].asset_id,
            crate::privacy::poseidon_circom::mint_to_asset(&mint.to_bytes()),
            "the asset id must hash the LUT-loaded mint"
        );
    }

    #[test]
    fn decodes_a_well_formed_deposit() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let extra = Pubkey::new_unique();

        let account_keys = vec![extra, extra, depositor, program_id];

        let amount = 1_000_000u64;
        let recipient = [7u8; 32];
        let randomness = [9u8; 32];
        let ix = make_compiled_ix(3, 2, encode_deposit_data(amount, recipient, randomness));

        let decoded = decode_compiled_deposit(&ix, &account_keys, &program_id)
            .expect("well-formed deposit must decode");
        assert_eq!(decoded.data.amount, amount);
        assert_eq!(decoded.data.recipient, recipient);
        assert_eq!(decoded.data.randomness, randomness);
        assert_eq!(decoded.depositor, depositor);
        assert_eq!(decoded.asset_id, crate::privacy::types::NATIVE_SOL_ASSET);
    }

    /// `deposit_note` is the only deposit instruction the program still
    /// exposes — `8830226` removed the other two — so a decoder that cannot
    /// read it cannot see any deposit at all. It went unread for nineteen
    /// days; this is the test that would have caught it.
    #[test]
    fn decodes_a_deposit_note() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let other = Pubkey::new_unique();

        // deposit_note accounts: bridge_state(0), bridge_vault(1),
        // merkle_tree(2), depositor(3) — one further along than the legacy
        // layout, because of the tree account.
        let account_keys = vec![other, other, other, depositor, program_id];

        let amount = 2_500_000u64;
        let pubkey = [11u8; 32];
        let blinding = [13u8; 32];
        let payload = DepositNoteInstructionData {
            amount,
            pubkey,
            blinding,
        };
        let mut bytes = discriminators::DEPOSIT_NOTE.to_vec();
        bytes.extend_from_slice(&borsh::to_vec(&payload).unwrap());

        let ix = UiCompiledInstruction {
            program_id_index: 4,
            accounts: vec![0, 1, 2, 3],
            data: bs58::encode(bytes).into_string(),
            stack_height: None,
        };

        let decoded = decode_compiled_deposit(&ix, &account_keys, &program_id)
            .expect("deposit_note must decode");
        assert_eq!(decoded.data.amount, amount);
        // The payloads share a layout; `pubkey`/`blinding` arrive in the
        // fields v1 called `recipient`/`randomness`.
        assert_eq!(decoded.data.recipient, pubkey);
        assert_eq!(decoded.data.randomness, blinding);
        assert_eq!(decoded.depositor, depositor);
        assert_eq!(decoded.asset_id, crate::privacy::types::NATIVE_SOL_ASSET);
    }

    /// `deposit_note_spl` is the SPL half of the v3 deposit surface, and it
    /// went unread the same way `deposit_note` did (#689): the discriminator
    /// simply had no arm, so every SPL deposit fell out of
    /// `extract_deposit_events` and the pool never saw the leaf.
    ///
    /// The assert that matters is the last one. The legacy `deposit_spl` arm
    /// keys the asset as the raw mint bytes, and reusing that here would decode
    /// fine, credit a commitment, and be wrong — so this pins the asset to
    /// `mint_to_asset` *and* to not being the raw bytes.
    #[test]
    fn decodes_a_deposit_note_spl() {
        let program_id = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let other = Pubkey::new_unique();

        // deposit_note_spl accounts: bridge_state(0), asset_config(1), mint(2),
        // asset_vault(3), depositor_token_account(4), merkle_tree(5),
        // depositor(6), token_program(7).
        let account_keys = vec![
            other, other, mint, other, other, other, depositor, other, program_id,
        ];

        let amount = 5_000_000u64;
        let pubkey = [11u8; 32];
        let blinding = [13u8; 32];
        let payload = DepositNoteInstructionData {
            amount,
            pubkey,
            blinding,
        };
        let mut bytes = discriminators::DEPOSIT_NOTE_SPL.to_vec();
        bytes.extend_from_slice(&borsh::to_vec(&payload).unwrap());

        let ix = UiCompiledInstruction {
            program_id_index: 8,
            accounts: vec![0, 1, 2, 3, 4, 5, 6, 7],
            data: bs58::encode(bytes).into_string(),
            stack_height: None,
        };

        let decoded = decode_compiled_deposit(&ix, &account_keys, &program_id)
            .expect("deposit_note_spl must decode");
        assert_eq!(decoded.data.amount, amount);
        assert_eq!(decoded.data.recipient, pubkey);
        assert_eq!(decoded.data.randomness, blinding);
        assert_eq!(decoded.depositor, depositor);
        assert_eq!(
            decoded.asset_id,
            crate::privacy::poseidon_circom::mint_to_asset(&mint.to_bytes())
        );
        assert_ne!(
            decoded.asset_id,
            mint.to_bytes(),
            "the v3 SPL arm must not reuse the legacy raw-mint asset"
        );
    }

    #[test]
    fn decodes_a_well_formed_spl_deposit() {
        // deposit_spl shares the payload but uses the SPL account layout
        // (mint @ index 1, depositor @ index 5) and binds the mint as asset_id.
        let program_id = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        // account_keys: program@0, mint@2, depositor@7.
        let account_keys = vec![
            program_id, other, mint, other, other, other, other, depositor,
        ];

        let amount = 5_000u64;
        let recipient = [3u8; 32];
        let randomness = [4u8; 32];
        let payload = DepositInstructionData {
            amount,
            recipient,
            randomness,
        };
        let mut bytes = discriminators::DEPOSIT_SPL.to_vec();
        bytes.extend_from_slice(&borsh::to_vec(&payload).unwrap());
        let ix = UiCompiledInstruction {
            program_id_index: 0,
            // deposit_spl ix accounts: position 1 = mint(key 2), position 5 = depositor(key 7).
            accounts: vec![1, 2, 3, 4, 5, 7, 1, 1, 1],
            data: bs58::encode(bytes).into_string(),
            stack_height: None,
        };

        let decoded = decode_compiled_deposit(&ix, &account_keys, &program_id)
            .expect("well-formed SPL deposit must decode");
        assert_eq!(decoded.data.amount, amount);
        assert_eq!(decoded.depositor, depositor);
        assert_eq!(decoded.asset_id, mint.to_bytes());
    }

    #[test]
    fn ignores_instructions_for_other_programs() {
        let program_id = Pubkey::new_unique();
        let other_program = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();

        // program_index points at a different program; even with valid
        // deposit-shaped data we must not pick it up.
        let account_keys = vec![other_program, other_program, depositor, other_program];
        let ix = make_compiled_ix(3, 2, encode_deposit_data(1, [0u8; 32], [0u8; 32]));

        assert!(decode_compiled_deposit(&ix, &account_keys, &program_id).is_none());
    }

    #[test]
    fn ignores_wrong_discriminator() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let account_keys = vec![program_id, program_id, depositor, program_id];

        // Build a buffer that targets the program but starts with a
        // non-deposit discriminator instead.
        let mut bytes = discriminators::SET_BRIDGE_AUTHORITY.to_vec();
        bytes.extend_from_slice(&[0u8; 16]);
        let ix = make_compiled_ix(3, 2, bs58::encode(bytes).into_string());

        assert!(decode_compiled_deposit(&ix, &account_keys, &program_id).is_none());
    }

    #[test]
    fn ignores_truncated_payload() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let account_keys = vec![program_id, program_id, depositor, program_id];

        // Discriminator only — borsh deserialize must fail and the
        // decoder must report None rather than panicking.
        let bytes = discriminators::DEPOSIT.to_vec();
        let ix = make_compiled_ix(3, 2, bs58::encode(bytes).into_string());

        assert!(decode_compiled_deposit(&ix, &account_keys, &program_id).is_none());
    }

    #[test]
    fn ignores_garbage_base58() {
        let program_id = Pubkey::new_unique();
        let depositor = Pubkey::new_unique();
        let account_keys = vec![program_id, program_id, depositor, program_id];

        // '0OIl' are explicitly excluded from the bitcoin base58
        // alphabet, so this string fails to decode at the bs58 layer.
        let ix = make_compiled_ix(3, 2, "0OIl".to_string());

        assert!(decode_compiled_deposit(&ix, &account_keys, &program_id).is_none());
    }

    #[test]
    fn ignores_out_of_range_account_indices() {
        let program_id = Pubkey::new_unique();
        let account_keys = vec![program_id, program_id, program_id, program_id];

        // depositor index 99 is out of range; decoder must return None
        // rather than indexing past the end of `accounts`.
        let ix = UiCompiledInstruction {
            program_id_index: 3,
            accounts: vec![0, 1, 99],
            data: encode_deposit_data(1, [0u8; 32], [0u8; 32]),
            stack_height: None,
        };

        assert!(decode_compiled_deposit(&ix, &account_keys, &program_id).is_none());
    }
}
