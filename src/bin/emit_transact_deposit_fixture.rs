//! Dev tool: emit private-deposit proof fixtures for the v3 transact circuit
//! (#1774).
//!
//! A deposit through `transact` (`ext_amount > 0`) is two zero-amount dummy
//! inputs plus two real outputs summing to the deposit, so `public_amount =
//! +deposit` and only the output commitments are public — the note opening
//! (`pubkey`, `blinding`) never leaves the depositor, unlike `deposit_note`,
//! which publishes it in cleartext instruction data. The circuit already
//! supports this shape (`circuits.rs: deposit_satisfies`); this bin proves it
//! against the ceremony verifying key so the on-chain e2e tests can settle a
//! real deposit through `transact` / `transact_spl`.
//!
//! Emits two fixtures, one per asset:
//! - native SOL (`DEPOSIT_*` → `transact_fixture_data.rs`): outputs 700 + 300,
//!   `ext_amount = +1000`, recipient `[3u8; 32]`, root = the empty-tree root
//!   (dummy inputs skip membership, and the empty root is seeded into the
//!   on-chain root history at tree init).
//! - SPL (`SPL_DEPOSIT_*` → `transact_spl_fixture_data.rs`): same shape, asset
//!   = the fixture mint bytes (`[0x11; 32]`), recipient = the fixture payout
//!   token account (`[0x22; 32]`).
//!
//! Requires the ceremony keys at `keys/transact_v3_proving.key` /
//! `keys/transact_v3_verifying.key` (see `ceremony/transact/RUNBOOK.md`:
//! download `paraloom_final.zkey` from the v0.6.0 release, `snarkjs zkey
//! export json`, then `zkey_json_to_arkworks`). Unlike the spend emitters it
//! will NOT generate fresh keys if they are missing — a fresh setup would
//! silently orphan the on-chain VK constants.
//!
//! `cargo run --release --bin emit_transact_deposit_fixture`

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use paraloom::privacy::circuits::{Groth16ProofSystem, TransactCircuitV3, TX_LEVELS};
use paraloom::privacy::onchain_verifier::{fr_to_be, proof_to_wire, verify, WireVerifyingKey};
use paraloom::privacy::poseidon_circom::{
    v3_commit, v3_merkle_pair, v3_nullifier, v3_pubkey, v3_signature,
};

fn fr_to_le(f: &Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    let le = f.into_bigint().to_bytes_le();
    out[..le.len().min(32)].copy_from_slice(&le[..le.len().min(32)]);
    out
}

fn rust_bytes(name: &str, b: &[u8]) {
    print!("pub const {name}: [u8; {}] = [", b.len());
    for (i, x) in b.iter().enumerate() {
        if i % 16 == 0 {
            print!("\n    ");
        }
        print!("{x},");
    }
    println!("\n];");
}

/// Empty-subtree hashes under the v3 Merkle hash.
fn zeros() -> Vec<Fr> {
    let mut z = vec![Fr::from(0u64)];
    for k in 0..TX_LEVELS {
        z.push(v3_merkle_pair(z[k], z[k]));
    }
    z
}

/// SHA-256 of `recipient || ext_amount.to_le_bytes()` — the same bytes the
/// on-chain `transact_ext_data_hash` computes, so the fixture's
/// `ext_data_hash` matches what the program derives at settlement.
fn transact_ext_data_hash(recipient: &[u8; 32], ext_amount: i64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(recipient);
    hasher.update(ext_amount.to_le_bytes());
    hasher.finalize().into()
}

struct DepositFixture {
    root: [u8; 32],
    public_amount: [u8; 32],
    ext_data_hash: [u8; 32],
    asset: [u8; 32],
    nullifier_0: [u8; 32],
    nullifier_1: [u8; 32],
    commitment_0: [u8; 32],
    commitment_1: [u8; 32],
    // The output notes' openings. NOT part of the proof — exported so the
    // on-chain test can assert the `transact` instruction data carries none
    // of them (the leak #1774 removes).
    out_pubkey_0: [u8; 32],
    out_pubkey_1: [u8; 32],
    out_blinding_0: [u8; 32],
    out_blinding_1: [u8; 32],
    proof_a: Vec<u8>,
    proof_b: Vec<u8>,
    proof_c: Vec<u8>,
}

fn build_deposit(
    pk: &ark_groth16::ProvingKey<ark_bn254::Bn254>,
    vk: &ark_groth16::VerifyingKey<ark_bn254::Bn254>,
    asset: Fr,
    recipient: [u8; 32],
    ext_amount: i64,
    out_amounts: [u64; 2],
    dummy_sks: [u64; 2],
    out_sks: [u64; 2],
) -> DepositFixture {
    // Two zero-amount dummy inputs: membership is skipped for them, so the
    // root is the empty-tree root and the paths are all-zero.
    let z = zeros();
    let root_fr = *z.last().unwrap();
    let dummy_path: Vec<[u8; 32]> = z[..TX_LEVELS].iter().map(fr_to_le).collect();

    let mut nullifiers = Vec::new();
    let mut in_amounts = Vec::new();
    let mut in_privkeys = Vec::new();
    let mut in_blindings = Vec::new();
    let mut in_leaf_indices = Vec::new();
    let mut in_paths = Vec::new();
    for (i, sk) in dummy_sks.iter().enumerate() {
        let sk_fr = Fr::from(*sk);
        let bl = Fr::from((11 + i) as u64);
        let pk_fr = v3_pubkey(sk_fr);
        let c = v3_commit(Fr::from(0u64), pk_fr, bl, asset);
        let sig = v3_signature(sk_fr, c, Fr::from(0u64));
        nullifiers.push(fr_to_le(&v3_nullifier(c, Fr::from(0u64), sig)));
        in_amounts.push(Some(0u64));
        in_privkeys.push(Some(fr_to_le(&sk_fr)));
        in_blindings.push(Some(fr_to_le(&bl)));
        in_leaf_indices.push(Some(0u64));
        in_paths.push(Some(dummy_path.clone()));
    }

    let mut commitments = Vec::new();
    let mut out_pubkeys = Vec::new();
    let mut out_blindings = Vec::new();
    for (i, amount) in out_amounts.iter().enumerate() {
        let opk = v3_pubkey(Fr::from(out_sks[i]));
        let obl = Fr::from((21 + i) as u64);
        commitments.push(fr_to_le(&v3_commit(
            Fr::from(*amount),
            opk,
            obl,
            asset,
        )));
        out_pubkeys.push(Some(fr_to_le(&opk)));
        out_blindings.push(Some(fr_to_le(&obl)));
    }

    // public_amount = Σout − Σin = the deposit (inputs sum to zero).
    let public_amount = Fr::from(out_amounts[0] + out_amounts[1]);
    let ext_data_hash = transact_ext_data_hash(&recipient, ext_amount);

    let out_pubkey_arr = [out_pubkeys[0].unwrap(), out_pubkeys[1].unwrap()];
    let out_blinding_arr = [out_blindings[0].unwrap(), out_blindings[1].unwrap()];

    let circuit = TransactCircuitV3 {
        root: Some(fr_to_le(&root_fr)),
        public_amount: Some(fr_to_le(&public_amount)),
        ext_data_hash: Some(ext_data_hash),
        asset_id: Some(fr_to_le(&asset)),
        input_nullifiers: nullifiers.iter().map(|n| Some(*n)).collect(),
        output_commitments: commitments.iter().map(|c| Some(*c)).collect(),
        in_amounts,
        in_privkeys,
        in_blindings,
        in_leaf_indices,
        in_paths,
        out_amounts: out_amounts.iter().map(|a| Some(*a)).collect(),
        out_pubkeys,
        out_blindings,
    };

    let mut rng = ark_std::rand::thread_rng();
    let proof = Groth16ProofSystem::prove(pk, circuit, &mut rng).expect("prove deposit");

    let wvk = WireVerifyingKey::from_arkworks(vk);
    let wp = proof_to_wire(&proof);
    let pis = [
        fr_to_be(&root_fr),
        fr_to_be(&public_amount),
        fr_to_be(&Fr::from_le_bytes_mod_order(&ext_data_hash)),
        fr_to_be(&asset),
        fr_to_be(&Fr::from_le_bytes_mod_order(&nullifiers[0])),
        fr_to_be(&Fr::from_le_bytes_mod_order(&nullifiers[1])),
        fr_to_be(&Fr::from_le_bytes_mod_order(&commitments[0])),
        fr_to_be(&Fr::from_le_bytes_mod_order(&commitments[1])),
    ];
    assert_eq!(wvk.ic.len(), 9, "transact v3 VK must have 9 IC points");
    assert!(
        verify(&wp, &pis, &wvk.as_verifying_key()),
        "emitted deposit fixture must verify through alt_bn128"
    );

    DepositFixture {
        root: fr_to_le(&root_fr),
        public_amount: fr_to_le(&public_amount),
        ext_data_hash,
        asset: fr_to_le(&asset),
        nullifier_0: nullifiers[0],
        nullifier_1: nullifiers[1],
        commitment_0: commitments[0],
        commitment_1: commitments[1],
        out_pubkey_0: out_pubkey_arr[0],
        out_pubkey_1: out_pubkey_arr[1],
        out_blinding_0: out_blinding_arr[0],
        out_blinding_1: out_blinding_arr[1],
        proof_a: wp.a.to_vec(),
        proof_b: wp.b.to_vec(),
        proof_c: wp.c.to_vec(),
    }
}

fn print_fixture(prefix: &str, f: &DepositFixture) {
    rust_bytes(&format!("{prefix}ROOT"), &f.root);
    rust_bytes(&format!("{prefix}PUBLIC_AMOUNT"), &f.public_amount);
    rust_bytes(&format!("{prefix}EXT_DATA_HASH"), &f.ext_data_hash);
    rust_bytes(&format!("{prefix}ASSET_ID"), &f.asset);
    rust_bytes(&format!("{prefix}NULLIFIER_0"), &f.nullifier_0);
    rust_bytes(&format!("{prefix}NULLIFIER_1"), &f.nullifier_1);
    rust_bytes(&format!("{prefix}COMMITMENT_0"), &f.commitment_0);
    rust_bytes(&format!("{prefix}COMMITMENT_1"), &f.commitment_1);
    // Openings: for the test's "instruction data carries no opening" check.
    rust_bytes(&format!("{prefix}OUT_PUBKEY_0"), &f.out_pubkey_0);
    rust_bytes(&format!("{prefix}OUT_PUBKEY_1"), &f.out_pubkey_1);
    rust_bytes(&format!("{prefix}OUT_BLINDING_0"), &f.out_blinding_0);
    rust_bytes(&format!("{prefix}OUT_BLINDING_1"), &f.out_blinding_1);
    rust_bytes(&format!("{prefix}PROOF_A"), &f.proof_a);
    rust_bytes(&format!("{prefix}PROOF_B"), &f.proof_b);
    rust_bytes(&format!("{prefix}PROOF_C"), &f.proof_c);
}

fn main() {
    use ark_serialize::CanonicalDeserialize;

    let pk_path = std::env::var("TRANSACT_V3_PROVING_KEY")
        .unwrap_or_else(|_| "keys/transact_v3_proving.key".to_string());
    let vk_path = std::env::var("TRANSACT_V3_VERIFYING_KEY")
        .unwrap_or_else(|_| "keys/transact_v3_verifying.key".to_string());
    assert!(
        std::path::Path::new(&pk_path).exists() && std::path::Path::new(&vk_path).exists(),
        "ceremony keys missing at {pk_path} / {vk_path}: download paraloom_final.zkey \
         from the v0.6.0 release, `snarkjs zkey export json`, then \
         `zkey_json_to_arkworks` (see ceremony/transact/RUNBOOK.md). Refusing to \
         generate fresh keys: that would orphan the on-chain VK constants."
    );
    let pk_bytes = std::fs::read(&pk_path).expect("read transact v3 proving key");
    let vk_bytes = std::fs::read(&vk_path).expect("read transact v3 verifying key");
    let pk = ark_groth16::ProvingKey::<ark_bn254::Bn254>::deserialize_compressed(&pk_bytes[..])
        .expect("deserialize proving key");
    let vk = ark_groth16::VerifyingKey::<ark_bn254::Bn254>::deserialize_compressed(&vk_bytes[..])
        .expect("deserialize verifying key");
    eprintln!("loaded ceremony keys from {pk_path}");

    // Sanity: the loaded VK must be the one the program embeds, or the emitted
    // proofs will not verify on-chain. Compare the printed IC points against
    // programs/paraloom/src/transact_vk_data.rs (emitted from the same keys).
    let wvk = WireVerifyingKey::from_arkworks(&vk);
    println!("// ===== transact v3 verifying key (loaded, must match transact_vk_data.rs) =====");
    rust_bytes("VK_ALPHA_G1", &wvk.alpha);
    rust_bytes("VK_BETA_G2", &wvk.beta);
    rust_bytes("VK_GAMMA_G2", &wvk.gamma);
    rust_bytes("VK_DELTA_G2", &wvk.delta);
    for (i, ic) in wvk.ic.iter().enumerate() {
        rust_bytes(&format!("VK_IC_{i}"), ic);
    }

    // Native SOL deposit: outputs 700 + 300, ext_amount = +1000.
    const EXT_AMOUNT: i64 = 1000;
    const RECIPIENT: [u8; 32] = [3u8; 32];
    let native = build_deposit(
        &pk,
        &vk,
        Fr::from(0u64),
        RECIPIENT,
        EXT_AMOUNT,
        [700, 300],
        [71, 72],
        [81, 82],
    );
    println!("\n// ===== native transact deposit fixture (ext_amount = +1000) =====");
    print_fixture("DEPOSIT_", &native);
    println!("pub const DEPOSIT_EXT_AMOUNT: i64 = {EXT_AMOUNT};");
    rust_bytes("DEPOSIT_RECIPIENT", &RECIPIENT);

    // SPL deposit: same shape, asset = the SPL fixture mint bytes.
    const SPL_MINT: [u8; 32] = [0x11; 32];
    const SPL_RECIPIENT_TOKEN_ACCOUNT: [u8; 32] = [0x22; 32];
    // Asset id = Poseidon(2) over the mint's two 16-byte little-endian
    // halves, matching the on-chain `merkle_tree::mint_to_asset` (see
    // `emit_transact_spl_fixture`): a raw mint pubkey is usually
    // non-canonical (>= p), so the halves are hashed into a canonical id.
    let spl_asset = {
        let mint_lo = Fr::from_le_bytes_mod_order(&SPL_MINT[..16]);
        let mint_hi = Fr::from_le_bytes_mod_order(&SPL_MINT[16..]);
        v3_merkle_pair(mint_lo, mint_hi)
    };
    let spl = build_deposit(
        &pk,
        &vk,
        spl_asset,
        SPL_RECIPIENT_TOKEN_ACCOUNT,
        EXT_AMOUNT,
        [700, 300],
        [73, 74],
        [83, 84],
    );
    println!("\n// ===== SPL transact_spl deposit fixture (ext_amount = +1000) =====");
    print_fixture("SPL_DEPOSIT_", &spl);
    println!("pub const SPL_DEPOSIT_EXT_AMOUNT: i64 = {EXT_AMOUNT};");
    rust_bytes("SPL_DEPOSIT_RECIPIENT_TOKEN_ACCOUNT", &SPL_RECIPIENT_TOKEN_ACCOUNT);
}
