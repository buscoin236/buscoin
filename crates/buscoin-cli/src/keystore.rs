use argon2::{Algorithm, Argon2, Params, Version};
use buscoin_core::address::{
    decode_address_any_network, decode_address_for_network, encode_address_for_network,
};
use buscoin_core::crypto::{KeyMaterial, KeySeed};
use buscoin_core::params::Network;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use clap::ValueEnum;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

pub const KEYSTORE_VERSION: u32 = 2;
pub const ARGON2_M_COST_KIB: u32 = 65_536; // 64 MiB
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KeystoreTier {
    Standard,
    Vault,
}

impl KeystoreTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Vault => "vault",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "standard" => Some(Self::Standard),
            "vault" => Some(Self::Vault),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Argon2Params {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Keystore {
    pub version: u32,
    pub tier: String,
    pub address: String,
    pub kdf: String,
    pub argon2: Argon2Params,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("unsupported keystore version: {0}")]
    UnsupportedVersion(u32),
    #[error("unsupported keystore tier: {0}")]
    UnsupportedTier(String),
    #[error("unsupported KDF: {0}")]
    UnsupportedKdf(String),
    #[error("invalid keystore field: {0}")]
    InvalidField(String),
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("decryption failed (wrong passphrase or tampered keystore)")]
    DecryptionFailed,
    #[error("derived address mismatch after decryption")]
    AddressMismatch,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

fn build_aad(tier: &str, address: &str) -> String {
    format!("buscoin-keystore-v2:{tier}:{address}")
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    params: &Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let a2_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| KeystoreError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| KeystoreError::Kdf(e.to_string()))?;
    Ok(key)
}

fn serialize_seed(seed: &KeySeed) -> (KeystoreTier, Zeroizing<Vec<u8>>) {
    match seed {
        KeySeed::StandardHybrid { ed25519, mldsa65 } => {
            let mut out = Zeroizing::new(Vec::with_capacity(64));
            out.extend_from_slice(ed25519);
            out.extend_from_slice(mldsa65);
            (KeystoreTier::Standard, out)
        }
        KeySeed::VaultDualPq {
            mldsa65,
            slhdsa_shake128s,
        } => {
            let mut out = Zeroizing::new(Vec::with_capacity(80));
            out.extend_from_slice(mldsa65);
            out.extend_from_slice(slhdsa_shake128s);
            (KeystoreTier::Vault, out)
        }
    }
}

impl Keystore {
    /// Generates a new dual-tier PQ keypair and encrypts its compact seeds for `network`.
    pub fn generate_for_network(
        tier: KeystoreTier,
        passphrase: &Zeroizing<String>,
        network: Network,
    ) -> Result<Self, KeystoreError> {
        let km = match tier {
            KeystoreTier::Standard => KeyMaterial::generate_standard(),
            KeystoreTier::Vault => KeyMaterial::generate_vault(),
        };
        Self::from_key_material_for_network(&km, passphrase, network)
    }

    /// Generates a new dual-tier PQ keypair and encrypts its compact seeds (default `bus` HRP).
    pub fn generate(
        tier: KeystoreTier,
        passphrase: &Zeroizing<String>,
    ) -> Result<Self, KeystoreError> {
        Self::generate_for_network(tier, passphrase, Network::Devnet)
    }

    /// Encrypts an existing `KeyMaterial`'s compact seeds with Argon2id + ChaCha20Poly1305 for `network`.
    pub fn from_key_material_for_network(
        km: &KeyMaterial,
        passphrase: &Zeroizing<String>,
        network: Network,
    ) -> Result<Self, KeystoreError> {
        let (tier, seed_bytes) = serialize_seed(km.seed());
        let tier_str = tier.as_str().to_string();
        let address = encode_address_for_network(&km.address(), network);

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let argon2 = Argon2Params {
            m_cost: ARGON2_M_COST_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        };
        let key_bytes = derive_key(passphrase.as_bytes(), &salt, &argon2)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key_bytes));
        let aad = build_aad(&tier_str, &address);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: seed_bytes.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| KeystoreError::DecryptionFailed)?;

        Ok(Self {
            version: KEYSTORE_VERSION,
            tier: tier_str,
            address,
            kdf: "argon2id".to_string(),
            argon2,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    /// Encrypts an existing `KeyMaterial`'s compact seeds with default `bus` HRP.
    pub fn from_key_material(
        km: &KeyMaterial,
        passphrase: &Zeroizing<String>,
    ) -> Result<Self, KeystoreError> {
        Self::from_key_material_for_network(km, passphrase, Network::Devnet)
    }

    /// Decrypts the compact seeds and reconstructs `KeyMaterial`, enforcing `network` HRP.
    pub fn decrypt_key_material_for_network(
        &self,
        passphrase: &Zeroizing<String>,
        network: Network,
    ) -> Result<KeyMaterial, KeystoreError> {
        let _ = decode_address_for_network(&self.address, network)
            .map_err(|e| KeystoreError::InvalidField(format!("address: {e}")))?;
        self.decrypt_key_material(passphrase)
    }

    /// Decrypts the compact seeds and reconstructs `KeyMaterial`, verifying address commitment.
    pub fn decrypt_key_material(
        &self,
        passphrase: &Zeroizing<String>,
    ) -> Result<KeyMaterial, KeystoreError> {
        if self.version != KEYSTORE_VERSION {
            return Err(KeystoreError::UnsupportedVersion(self.version));
        }
        let tier = KeystoreTier::parse_str(&self.tier)
            .ok_or_else(|| KeystoreError::UnsupportedTier(self.tier.clone()))?;
        if self.kdf != "argon2id" {
            return Err(KeystoreError::UnsupportedKdf(self.kdf.clone()));
        }

        let (_, expected_addr) = decode_address_any_network(&self.address)
            .map_err(|e| KeystoreError::InvalidField(format!("address: {e}")))?;

        let salt: [u8; 16] = hex::decode(&self.salt_hex)
            .map_err(|_| KeystoreError::InvalidField("salt_hex".into()))?
            .try_into()
            .map_err(|_| KeystoreError::InvalidField("salt_hex must be 16 bytes".into()))?;
        let nonce_bytes: [u8; 12] = hex::decode(&self.nonce_hex)
            .map_err(|_| KeystoreError::InvalidField("nonce_hex".into()))?
            .try_into()
            .map_err(|_| KeystoreError::InvalidField("nonce_hex must be 12 bytes".into()))?;
        let ciphertext = hex::decode(&self.ciphertext_hex)
            .map_err(|_| KeystoreError::InvalidField("ciphertext_hex".into()))?;

        let key_bytes = derive_key(passphrase.as_bytes(), &salt, &self.argon2)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key_bytes));
        let aad = build_aad(&self.tier, &self.address);

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ciphertext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| KeystoreError::DecryptionFailed)?,
        );

        let seed = match tier {
            KeystoreTier::Standard => {
                if plaintext.len() != 64 {
                    return Err(KeystoreError::InvalidField(
                        "standard keystore seed must be 64 bytes".into(),
                    ));
                }
                let mut ed25519 = [0u8; 32];
                let mut mldsa65 = [0u8; 32];
                ed25519.copy_from_slice(&plaintext[0..32]);
                mldsa65.copy_from_slice(&plaintext[32..64]);
                KeySeed::StandardHybrid { ed25519, mldsa65 }
            }
            KeystoreTier::Vault => {
                if plaintext.len() != 80 {
                    return Err(KeystoreError::InvalidField(
                        "vault keystore seed must be 80 bytes".into(),
                    ));
                }
                let mut mldsa65 = [0u8; 32];
                let mut slhdsa_shake128s = [0u8; 48];
                mldsa65.copy_from_slice(&plaintext[0..32]);
                slhdsa_shake128s.copy_from_slice(&plaintext[32..80]);
                KeySeed::VaultDualPq {
                    mldsa65,
                    slhdsa_shake128s,
                }
            }
        };

        let km = KeyMaterial::from_seed(seed);
        if km.address() != expected_addr {
            return Err(KeystoreError::AddressMismatch);
        }
        Ok(km)
    }

    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, KeystoreError> {
        let data = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&data)?)
    }

    /// Atomically writes the keystore JSON with Unix `0600` permissions.
    pub fn save_atomic<P: AsRef<Path>>(&self, path: P) -> Result<(), KeystoreError> {
        let target = path.as_ref();
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }

        let json = serde_json::to_vec_pretty(self)?;
        let mut suffix = [0u8; 8];
        OsRng.fill_bytes(&mut suffix);
        let tmp_name = format!(
            ".{}.tmp.{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("keystore"),
            hex::encode(suffix)
        );
        let tmp_path = parent.join(tmp_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&json)?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&tmp_path, target)?;
        Ok(())
    }
}

/// Reads passphrase from `BUSCOIN_WALLET_PASSWORD` (for scripted/test use) or interactive prompt.
pub fn prompt_passphrase(prompt: &str) -> Result<Zeroizing<String>, KeystoreError> {
    if let Ok(pw) = std::env::var("BUSCOIN_WALLET_PASSWORD") {
        return Ok(Zeroizing::new(pw));
    }
    let pw = rpassword::prompt_password(prompt)?;
    Ok(Zeroizing::new(pw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "buscoin_ks2_{label}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn dual_tier_keystore_roundtrip_tamper_and_permissions() {
        let pw = Zeroizing::new("correct-horse-battery-staple".to_string());
        let wrong_pw = Zeroizing::new("wrong-password".to_string());

        for tier in [KeystoreTier::Standard, KeystoreTier::Vault] {
            let ks = Keystore::generate(tier, &pw).unwrap();
            assert_eq!(ks.version, 2);
            assert_eq!(ks.tier, tier.as_str());
            assert_eq!(ks.kdf, "argon2id");
            assert!(ks.address.starts_with("bus1"));

            let km = ks.decrypt_key_material(&pw).unwrap();
            assert_eq!(
                encode_address_for_network(&km.address(), Network::Devnet),
                ks.address
            );

            assert!(matches!(
                ks.decrypt_key_material(&wrong_pw),
                Err(KeystoreError::DecryptionFailed)
            ));

            // Tampered address (AAD mismatch) fails AEAD authentication.
            let mut tampered_addr = ks.clone();
            tampered_addr.address = encode_address_for_network(&[0x99u8; 32], Network::Devnet);
            assert!(matches!(
                tampered_addr.decrypt_key_material(&pw),
                Err(KeystoreError::DecryptionFailed)
            ));

            // Tampered tier (AAD mismatch) fails AEAD authentication.
            let mut tampered_tier = ks.clone();
            tampered_tier.tier = match tier {
                KeystoreTier::Standard => "vault".to_string(),
                KeystoreTier::Vault => "standard".to_string(),
            };
            assert!(matches!(
                tampered_tier.decrypt_key_material(&pw),
                Err(KeystoreError::DecryptionFailed)
            ));

            let path = tmp_path(tier.as_str());
            ks.save_atomic(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode, 0o600,
                    "expected 0600 keystore permissions, got {mode:o}"
                );
            }
            let loaded = Keystore::load(&path).unwrap();
            let loaded_km = loaded.decrypt_key_material(&pw).unwrap();
            assert_eq!(
                encode_address_for_network(&loaded_km.address(), Network::Devnet),
                ks.address
            );
            let _ = std::fs::remove_file(&path);
        }

        // Testnet keystore produces tbus1... and rejects Mainnet/Devnet decryption.
        let t_ks =
            Keystore::generate_for_network(KeystoreTier::Standard, &pw, Network::Testnet).unwrap();
        assert!(t_ks.address.starts_with("tbus1"));
        assert!(t_ks
            .decrypt_key_material_for_network(&pw, Network::Testnet)
            .is_ok());
        assert!(matches!(
            t_ks.decrypt_key_material_for_network(&pw, Network::Mainnet),
            Err(KeystoreError::InvalidField(_))
        ));
        assert!(matches!(
            t_ks.decrypt_key_material_for_network(&pw, Network::Devnet),
            Err(KeystoreError::InvalidField(_))
        ));
    }
}
