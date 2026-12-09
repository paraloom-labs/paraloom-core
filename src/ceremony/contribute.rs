//! Apply one BGM17 contribution to the ceremony's proving key and transcript.

use std::path::Path;

use anyhow::Result;
use paraloom::types::{CircuitId, NodeId};
use rand::Rng;
use zeroize::Zeroizing;

use crate::ceremony::{apply_contribution, read_transcript, write_transcript, ContributionRecord};
use crate::types::ProvingKey;

/// Apply one contribution to the ceremony's proving key and transcript.
///
/// The contributor's secret scalar `delta_i` is wrapped in `Zeroizing` to ensure
/// its memory is zeroed after use. It does not outlive the stack frame.
pub fn contribute(
    prior_pk: ProvingKey,
    prior_transcript: Option<&Path>,
    circuit: CircuitId,
    initial_srs_hash: [u8; 64],
    contributor: NodeId,
    attestation: String,
    rng: &mut impl Rng,
) -> Result<(ProvingKey, Vec<ContributionRecord>)> {
    // Sample the contributor's secret scalar and ensure it's zeroized on drop.
    let delta_i = Zeroizing::new(crate::types::Fr::rand(rng));

    let (mut new_pk, mut transcript) = match prior_transcript {
        Some(path) => {
            let mut transcript = read_transcript(path)?;
            let new_pk = apply_contribution(&mut prior_pk, *delta_i, rng)?;
            transcript.push(ContributionRecord {
                circuit,
                contributor,
                attestation,
                delta_hash: delta_i.hash(),
            });
            (new_pk, transcript)
        }
        None => {
            let mut transcript = Vec::new();
            transcript.push(ContributionRecord {
                circuit,
                contributor,
                attestation,
                delta_hash: delta_i.hash(),
            });
            let new_pk = apply_contribution(&mut prior_pk, *delta_i, rng)?;
            (new_pk, transcript)
        }
    };

    write_transcript(&transcript, "transcript.tmp")?;
    Ok((new_pk, transcript))
}
