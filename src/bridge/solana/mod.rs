//! Solana bridge implementation

pub(crate) mod cosign_assembly;
mod cosign_message;
mod decoder;
mod instructions;
mod keypair;
mod listener;
mod program;
pub mod rpc;
#[cfg(test)]
mod test_support;

pub use cosign_assembly::{assemble_transaction, gather_signatures};
pub use cosign_message::{build_settlement_message, CoSignPayload, SettlementParams};
pub use instructions::{
    create_deactivate_validator_instruction, create_deposit_note_instruction,
    create_init_stake_token_vault_instruction, create_initialize_instruction,
    create_initialize_merkle_tree_instruction, create_initialize_validator_registry_instruction,
    create_migrate_bridge_state_instruction, create_migrate_validator_account_instruction,
    create_pause_instruction, create_register_validator_instruction,
    create_reset_validator_registry_instruction, create_set_bridge_authority_instruction,
    create_set_deposit_cap_instruction, create_transact_instruction, create_unpause_instruction,
    create_unregister_validator_instruction, create_withdraw_unbonded_stake_instruction,
    derive_asset_vault, derive_asset_vault_authority, derive_associated_token_address,
    derive_bridge_state, derive_bridge_vault, derive_nullifier_account, derive_program_data,
    derive_stake_token_vault, derive_validator_account, derive_validator_registry,
    DepositInstructionData, SPL_ASSOCIATED_TOKEN_ACCOUNT_PROGRAM_ID, SPL_TOKEN_2022_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
};
pub use keypair::{load_keypair_from_file, pubkey_from_file};
pub use listener::EventListener;
pub use program::ProgramInterface;
pub use rpc::{BridgeRpc, RealBridgeRpc};

use crate::bridge::{BridgeConfig, BridgeStats, Result};
use crate::privacy::ShieldedPool;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Solana bridge managing deposits and settlement submission.
pub struct SolanaBridge {
    /// Event listener for deposits
    listener: EventListener,

    /// Program interface
    program: ProgramInterface,

    /// Bridge statistics
    #[allow(dead_code)]
    stats: Arc<RwLock<BridgeStats>>,
}

impl SolanaBridge {
    /// Create a new Solana bridge
    pub fn new(
        config: BridgeConfig,
        pool: Arc<ShieldedPool>,
        stats: Arc<RwLock<BridgeStats>>,
    ) -> Result<Self> {
        // One RpcClient instance shared across listener / program /
        // submitter via the BridgeRpc trait.
        let rpc: Arc<dyn BridgeRpc> = Arc::new(RealBridgeRpc::new(Arc::new(
            RpcClient::new_with_commitment(
                config.solana_rpc_url.clone(),
                CommitmentConfig::confirmed(),
            ),
        )));
        let program = ProgramInterface::new(config.clone(), Arc::clone(&rpc))?;
        let listener =
            EventListener::new(config.clone(), Arc::clone(&rpc), pool, Arc::clone(&stats));

        Ok(Self {
            listener,
            program,
            stats,
        })
    }

    /// Start bridge services
    pub async fn start(&mut self) -> Result<()> {
        // Fail closed (#804): before advertising readiness, the bridge must
        // prove that the deployed program is the version this binary was
        // compiled against. An enabled node must refuse to start against an
        // undeployed, uninitialized, or version-mismatched program instead of
        // silently starting the listener against it.
        self.program.verify_program_version().await?;

        log::info!("Starting Solana bridge event listener...");
        self.listener.start().await?;

        log::info!("Solana bridge ready");
        Ok(())
    }

    /// Stop bridge services
    pub async fn stop(&mut self) -> Result<()> {
        log::info!("Stopping Solana bridge...");
        self.listener.stop().await?;

        Ok(())
    }

    /// Latest blockhash for a node-assembled co-signed settlement tx (#260).
    pub async fn latest_blockhash(&self) -> Result<[u8; 32]> {
        self.program.latest_blockhash().await
    }

    /// Current slot, for deriving a settlement's expiration window.
    pub async fn current_slot(&self) -> Result<u64> {
        self.program.get_slot().await
    }

    /// Whether a nullifier's PDA already exists on chain (#703).
    pub async fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.program.is_nullifier_spent(nullifier).await
    }

    /// Active validators' on-chain stakes (wallet → lamports), for the consensus
    /// stake reconciler.
    pub async fn list_validator_stakes(&self) -> Result<Vec<(solana_sdk::pubkey::Pubkey, u64)>> {
        self.program.list_validator_stakes().await
    }

    pub async fn registry_total_active_stake(&self) -> Result<u64> {
        self.program.registry_total_active_stake().await
    }

    /// Submit a pre-assembled, co-signed settlement transaction (#260).
    pub async fn submit_signed_transaction(
        &self,
        transaction: &solana_sdk::transaction::Transaction,
    ) -> Result<String> {
        self.program.submit_signed_transaction(transaction).await
    }

    /// Get program interface
    pub fn program(&self) -> &ProgramInterface {
        &self.program
    }
}
