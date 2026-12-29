//! Keypair management for bridge authority
//!
//! Loads and manages the bridge authority keypair for signing transactions

use crate::bridge::{BridgeError, Result};
use solana_sdk::signature::Keypair;
use std::fs;
use std::path::Path;

/// Load keypair from file
pub fn load_keypair_from_file(path: &str) -> Result<Keypair> {
    let path = Path::new(path);

    if !path.exists() {
        return Err(BridgeError::ConfigError(format!(
            "Keypair file not found: {}",
            path.display()
        )));
    }

    let file_contents = fs::read_to_string(path)
        .map_err(|e| BridgeError::ConfigError(format!("Failed to read keypair file: {}", e)))?;

    // Parse JSON format keypair
    let bytes: Vec<u8> = serde_json::from_str(&file_contents)
        .map_err(|e| BridgeError::ConfigError(format!("Failed to parse keypair JSON: {}", e)))?;

    Keypair::try_from(bytes.as_slice()).map_err(|e| {
        BridgeError::ConfigError(format!("Failed to create keypair from bytes: {}", e))
    })
}

/// Load just the public key (base58) from a keypair file, so a validator can
/// advertise the wallet it co-signs settlement with (#260) without exposing the
/// secret elsewhere.
pub fn pubkey_from_file(path: &str) -> Result<String> {
    use solana_sdk::signature::Signer;
    Ok(load_keypair_from_file(path)?.pubkey().to_string())
}

/// Generate a new keypair (for testing)
#[cfg(test)]
pub fn generate_keypair() -> Keypair {
    Keypair::new()
}

/// Save keypair to file in JSON format
#[allow(dead_code)]
pub fn save_keypair_to_file(keypair: &Keypair, path: &str) -> Result<()> {
    use std::io::Write;

    let bytes = keypair.to_bytes();
    let json = serde_json::to_string(&bytes.to_vec())
        .map_err(|e| BridgeError::ConfigError(format!("Failed to serialize keypair: {}", e)))?;

    // The file holds the secret key — it must be owner-only (0600) BEFORE
    // any secret bytes reach disk (#1844 R3-8). Writing first and chmod'ing
    // after leaves a world-readable window at the process umask, and a
    // failed chmod left the full secret on disk at umask permissions. So:
    // create/truncate, restrict the mode on the open file, then write; on
    // any error after creation, remove the partial file.
    let write_secret = || -> std::io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        // `mode` only applies on creation; an existing file keeps its old
        // permissions, so tighten explicitly — still before writing.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(json.as_bytes())?;
        file.sync_all()
    };
    if let Err(e) = write_secret() {
        let _ = fs::remove_file(path);
        return Err(BridgeError::ConfigError(format!(
            "Failed to write keypair file: {}",
            e
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::signature::Signer;
    use tempfile::NamedTempFile;

    #[test]
    fn test_keypair_save_and_load() {
        let keypair = generate_keypair();
        let pubkey = keypair.pubkey();

        // Create temp file
        let temp_file = NamedTempFile::new().unwrap();
        let path = temp_file.path().to_str().unwrap();

        // Save keypair
        save_keypair_to_file(&keypair, path).unwrap();

        // The saved secret-key file must be owner-only (0600), never
        // world/group-readable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "keypair file must be 0600, got {:o}",
                mode & 0o777
            );
        }

        // Load keypair
        let loaded = load_keypair_from_file(path).unwrap();

        // Verify they match
        assert_eq!(pubkey, loaded.pubkey());
    }

    /// #1844 R3-8: overwriting a pre-existing world-readable file must still
    /// end owner-only — the mode is tightened before the secret is written,
    /// not chmod'ed after.
    #[cfg(unix)]
    #[test]
    fn test_save_over_loose_file_ends_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let temp_file = NamedTempFile::new().unwrap();
        let path = temp_file.path().to_str().unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        save_keypair_to_file(&generate_keypair(), path).unwrap();
        let mode = fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "got {:o}", mode & 0o777);
    }

    #[test]
    fn test_load_nonexistent_file() {
        let result = load_keypair_from_file("/nonexistent/path/keypair.json");
        assert!(result.is_err());
    }
}
