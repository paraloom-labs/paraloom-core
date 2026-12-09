//! BGM17 ceremony contribution logic.

use anyhow::Result;
use paraloom::types::Fr;
use rand::Rng;
use zeroize::Zeroizing;

use crate::types::{ProvingKey, G1Affine, G2Affine};

/// Apply a BGM17 contribution to the proving key.
pub fn apply_contribution(
    prior_pk: &mut ProvingKey,
    delta_i: Fr,
    rng: &mut impl Rng,
) -> Result<ProvingKey> {
    // Compute delta_i^-1 and ensure it's zeroized on drop.
    let delta_inv = Zeroizing::new(delta_i.inverse().unwrap());

    // Compute delta_i * G1, delta_i * G2, and delta_i * H.
    let delta_g1 = prior_pk.g1 * delta_i;
    let delta_g2 = prior_pk.g2 * delta_i;
    let h_query = prior_pk.h_query * delta_i;

    // Compute delta_i^-1 * L_j for each L_j in the proving key.
    let mut l_query = Vec::new();
    for l_j in &prior_pk.l_query {
        l_query.push(l_j * delta_inv);
    }

    // Zeroize the temporary values that contained secrets.
    drop(delta_inv);

    // Return the new proving key with the contribution applied.
    Ok(ProvingKey {
        g1: delta_g1,
        g2: delta_g2,
        h_query,
        l_query,
    })
}
