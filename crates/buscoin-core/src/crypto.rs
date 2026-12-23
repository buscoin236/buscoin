use crate::types::Address;
use ed25519_dalek::{Signature, Signer as EdSigner, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as Fips204KeyGen, SerDes as Fips204SerDes, Signer as Fips204Signer,
    Verifier as Fips204Verifier,
};
use fips205::slh_dsa_shake_128s;
use fips205::traits::{
    KeyGen as Fips205KeyGen, SerDes as Fips205SerDes, Signer as Fips205Signer,
    Verifier as Fips205Verifier,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const TX_SIGN_CONTEXT: &[u8] = b"buscoin.v1.tx";
const CTX_ADDRESS: &str = "buscoin.v1.address";

/// Signature scheme identifier.
/// Note: `0xFF` is reserved for future standardized NIST Round 3 schemes (e.g. SQIsign / FAEST).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigScheme {
    StandardHybrid = 1,
    VaultDualPq = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicKeyBundle {
    StandardHybrid {
        ed25519: [u8; 32],
        mldsa65: Vec<u8>,
    },
    VaultDualPq {
        mldsa65: Vec<u8>,
        slhdsa_shake128s: Vec<u8>,
    },
}

impl PublicKeyBundle {
    pub fn scheme(&self) -> SigScheme {
        match self {
            Self::StandardHybrid { .. } => SigScheme::StandardHybrid,
            Self::VaultDualPq { .. } => SigScheme::VaultDualPq,
        }
    }

    pub fn scheme_id(&self) -> u8 {
        self.scheme() as u8
    }

    pub fn validate_lengths(&self) -> bool {
        match self {
            Self::StandardHybrid { mldsa65, .. } => mldsa65.len() == ml_dsa_65::PK_LEN,
            Self::VaultDualPq {
                mldsa65,
                slhdsa_shake128s,
            } => {
                mldsa65.len() == ml_dsa_65::PK_LEN
                    && slhdsa_shake128s.len() == slh_dsa_shake_128s::PK_LEN
            }
        }
    }

    pub(crate) fn write_canonical(&self, h: &mut blake3::Hasher) {
        h.update(&[self.scheme_id()]);
        match self {
            Self::StandardHybrid { ed25519, mldsa65 } => {
                h.update(&(ed25519.len() as u32).to_le_bytes());
                h.update(ed25519);
                h.update(&(mldsa65.len() as u32).to_le_bytes());
                h.update(mldsa65);
            }
            Self::VaultDualPq {
                mldsa65,
                slhdsa_shake128s,
            } => {
                h.update(&(mldsa65.len() as u32).to_le_bytes());
                h.update(mldsa65);
                h.update(&(slhdsa_shake128s.len() as u32).to_le_bytes());
                h.update(slhdsa_shake128s);
            }
        }
    }
}

mod serde_sig64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        bytes.as_slice().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let vec = Vec::<u8>::deserialize(d)?;
        vec.try_into()
            .map_err(|_| serde::de::Error::custom("expected 64-byte Ed25519 signature"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureBundle {
    StandardHybrid {
        #[serde(with = "serde_sig64")]
        ed25519: [u8; 64],
        mldsa65: Vec<u8>,
    },
    VaultDualPq {
        mldsa65: Vec<u8>,
        slhdsa_shake128s: Vec<u8>,
    },
}

impl SignatureBundle {
    pub fn scheme(&self) -> SigScheme {
        match self {
            Self::StandardHybrid { .. } => SigScheme::StandardHybrid,
            Self::VaultDualPq { .. } => SigScheme::VaultDualPq,
        }
    }

    pub fn validate_lengths(&self) -> bool {
        match self {
            Self::StandardHybrid { mldsa65, .. } => mldsa65.len() == ml_dsa_65::SIG_LEN,
            Self::VaultDualPq {
                mldsa65,
                slhdsa_shake128s,
            } => {
                mldsa65.len() == ml_dsa_65::SIG_LEN
                    && slhdsa_shake128s.len() == slh_dsa_shake_128s::SIG_LEN
            }
        }
    }

    pub(crate) fn write_canonical(&self, h: &mut blake3::Hasher) {
        h.update(&[self.scheme() as u8]);
        match self {
            Self::StandardHybrid { ed25519, mldsa65 } => {
                h.update(&(ed25519.len() as u32).to_le_bytes());
                h.update(ed25519);
                h.update(&(mldsa65.len() as u32).to_le_bytes());
                h.update(mldsa65);
            }
            Self::VaultDualPq {
                mldsa65,
                slhdsa_shake128s,
            } => {
                h.update(&(mldsa65.len() as u32).to_le_bytes());
                h.update(mldsa65);
                h.update(&(slhdsa_shake128s.len() as u32).to_le_bytes());
                h.update(slhdsa_shake128s);
            }
        }
    }
}

/// Derives the hash-committed 32-byte `Address` from a `PublicKeyBundle`.
pub fn derive_address(pk: &PublicKeyBundle) -> Address {
    let mut h = blake3::Hasher::new_derive_key(CTX_ADDRESS);
    pk.write_canonical(&mut h);
    *h.finalize().as_bytes()
}

/// Verifies both underlying signatures for the corresponding dual-tier scheme.
pub fn verify_bundle(digest: &[u8; 32], pk: &PublicKeyBundle, sig: &SignatureBundle) -> bool {
    match (pk, sig) {
        (
            PublicKeyBundle::StandardHybrid {
                ed25519: pk_ed,
                mldsa65: pk_ml,
            },
            SignatureBundle::StandardHybrid {
                ed25519: sig_ed,
                mldsa65: sig_ml,
            },
        ) => {
            let Ok(pk_ml_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pk_ml.as_slice().try_into()
            else {
                return false;
            };
            let Ok(sig_ml_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = sig_ml.as_slice().try_into()
            else {
                return false;
            };

            let Ok(vk_ed) = VerifyingKey::from_bytes(pk_ed) else {
                return false;
            };
            let ed_sig = Signature::from_bytes(sig_ed);
            if vk_ed.verify_strict(digest, &ed_sig).is_err() {
                return false;
            }

            let Ok(vk_ml) = ml_dsa_65::PublicKey::try_from_bytes(pk_ml_arr) else {
                return false;
            };
            vk_ml.verify(digest, &sig_ml_arr, TX_SIGN_CONTEXT)
        }
        (
            PublicKeyBundle::VaultDualPq {
                mldsa65: pk_ml,
                slhdsa_shake128s: pk_slh,
            },
            SignatureBundle::VaultDualPq {
                mldsa65: sig_ml,
                slhdsa_shake128s: sig_slh,
            },
        ) => {
            let Ok(pk_ml_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pk_ml.as_slice().try_into()
            else {
                return false;
            };
            let Ok(sig_ml_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = sig_ml.as_slice().try_into()
            else {
                return false;
            };
            let Ok(pk_slh_arr): Result<[u8; slh_dsa_shake_128s::PK_LEN], _> =
                pk_slh.as_slice().try_into()
            else {
                return false;
            };
            let Ok(sig_slh_arr): Result<[u8; slh_dsa_shake_128s::SIG_LEN], _> =
                sig_slh.as_slice().try_into()
            else {
                return false;
            };

            let Ok(vk_ml) = ml_dsa_65::PublicKey::try_from_bytes(pk_ml_arr) else {
                return false;
            };
            if !vk_ml.verify(digest, &sig_ml_arr, TX_SIGN_CONTEXT) {
                return false;
            }

            let Ok(vk_slh) = slh_dsa_shake_128s::PublicKey::try_from_bytes(pk_slh_arr) else {
                return false;
            };
            vk_slh.verify(digest, &sig_slh_arr, TX_SIGN_CONTEXT)
        }
        _ => false,
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum KeySeed {
    StandardHybrid {
        ed25519: [u8; 32],
        mldsa65: [u8; 32],
    },
    VaultDualPq {
        mldsa65: [u8; 32],
        slhdsa_shake128s: [u8; 48],
    },
}

enum SecretMaterial {
    StandardHybrid {
        ed25519: SigningKey,
        mldsa65: ml_dsa_65::PrivateKey,
    },
    VaultDualPq {
        mldsa65: ml_dsa_65::PrivateKey,
        slhdsa_shake128s: slh_dsa_shake_128s::PrivateKey,
    },
}

/// Zeroizable dual-tier key material derived deterministically from compact random seeds.
pub struct KeyMaterial {
    seed: KeySeed,
    public_key: PublicKeyBundle,
    address: Address,
    secrets: SecretMaterial,
}

impl KeyMaterial {
    pub fn generate_standard() -> Self {
        let mut ed25519 = [0u8; 32];
        let mut mldsa65 = [0u8; 32];
        getrandom::getrandom(&mut ed25519).expect("OS RNG must succeed");
        getrandom::getrandom(&mut mldsa65).expect("OS RNG must succeed");
        Self::from_seed(KeySeed::StandardHybrid { ed25519, mldsa65 })
    }

    pub fn generate_vault() -> Self {
        let mut mldsa65 = [0u8; 32];
        let mut slhdsa_shake128s = [0u8; 48];
        getrandom::getrandom(&mut mldsa65).expect("OS RNG must succeed");
        getrandom::getrandom(&mut slhdsa_shake128s).expect("OS RNG must succeed");
        Self::from_seed(KeySeed::VaultDualPq {
            mldsa65,
            slhdsa_shake128s,
        })
    }

    pub fn from_seed(seed: KeySeed) -> Self {
        match &seed {
            KeySeed::StandardHybrid { ed25519, mldsa65 } => {
                let sk_ed = SigningKey::from_bytes(ed25519);
                let pk_ed = sk_ed.verifying_key().to_bytes();
                let (pk_ml, sk_ml) = ml_dsa_65::KG::keygen_from_seed(mldsa65);
                let public_key = PublicKeyBundle::StandardHybrid {
                    ed25519: pk_ed,
                    mldsa65: pk_ml.into_bytes().to_vec(),
                };
                let address = derive_address(&public_key);
                Self {
                    seed,
                    public_key,
                    address,
                    secrets: SecretMaterial::StandardHybrid {
                        ed25519: sk_ed,
                        mldsa65: sk_ml,
                    },
                }
            }
            KeySeed::VaultDualPq {
                mldsa65,
                slhdsa_shake128s,
            } => {
                let (pk_ml, sk_ml) = ml_dsa_65::KG::keygen_from_seed(mldsa65);
                let sk_seed: &[u8; 16] = slhdsa_shake128s[0..16]
                    .try_into()
                    .expect("16-byte slh sk_seed");
                let sk_prf: &[u8; 16] = slhdsa_shake128s[16..32]
                    .try_into()
                    .expect("16-byte slh sk_prf");
                let pk_seed: &[u8; 16] = slhdsa_shake128s[32..48]
                    .try_into()
                    .expect("16-byte slh pk_seed");
                let (pk_slh, sk_slh) =
                    slh_dsa_shake_128s::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
                let public_key = PublicKeyBundle::VaultDualPq {
                    mldsa65: pk_ml.into_bytes().to_vec(),
                    slhdsa_shake128s: pk_slh.into_bytes().to_vec(),
                };
                let address = derive_address(&public_key);
                Self {
                    seed,
                    public_key,
                    address,
                    secrets: SecretMaterial::VaultDualPq {
                        mldsa65: sk_ml,
                        slhdsa_shake128s: sk_slh,
                    },
                }
            }
        }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn public_key(&self) -> &PublicKeyBundle {
        &self.public_key
    }

    pub fn scheme(&self) -> SigScheme {
        self.public_key.scheme()
    }

    pub fn seed(&self) -> &KeySeed {
        &self.seed
    }

    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<SignatureBundle, &'static str> {
        match &self.secrets {
            SecretMaterial::StandardHybrid { ed25519, mldsa65 } => {
                let sig_ed = ed25519.sign(digest).to_bytes();
                let sig_ml = mldsa65.try_sign(digest, TX_SIGN_CONTEXT)?;
                Ok(SignatureBundle::StandardHybrid {
                    ed25519: sig_ed,
                    mldsa65: sig_ml.to_vec(),
                })
            }
            SecretMaterial::VaultDualPq {
                mldsa65,
                slhdsa_shake128s,
            } => {
                let sig_ml = mldsa65.try_sign(digest, TX_SIGN_CONTEXT)?;
                let sig_slh = slhdsa_shake128s.try_sign(digest, TX_SIGN_CONTEXT, true)?;
                Ok(SignatureBundle::VaultDualPq {
                    mldsa65: sig_ml.to_vec(),
                    slhdsa_shake128s: sig_slh.to_vec(),
                })
            }
        }
    }
}
