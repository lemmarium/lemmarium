use alloc::boxed::Box;
use alloc::vec::Vec;

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};

use crate::sha256::{Hash32, NodeId, WalletId, push_cbor_head, sha256};
use crate::CryptoError;

/// Optional compatibility signature algorithm: Ed25519 (`verify_strict`).
pub const SIG_ALG_ED25519: u8 = 1;
/// Official default post-quantum signature algorithm: NIST FIPS 204 ML-DSA-44 (empty context `b""`).
pub const SIG_ALG_ML_DSA_44: u8 = 2;

pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const ML_DSA_44_PK_LEN: usize = 1_312;
pub const ML_DSA_44_SIG_LEN: usize = 2_420;

/// Mainnet V1 enabled signature algorithms (`ProtocolParams.enabled_sig_algs`).
pub const DEFAULT_ENABLED_SIG_ALGS: &[u8] = &[SIG_ALG_ED25519, SIG_ALG_ML_DSA_44];

/// Algorithm-tagged authentication public key: CBOR `[alg_id: u8, pk_bytes: bstr]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthPubKey {
    pub alg_id: u8,
    pub pk_bytes: Vec<u8>,
}

impl AuthPubKey {
    pub fn new(alg_id: u8, pk_bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let pk = Self { alg_id, pk_bytes };
        pk.validate_shape()?;
        Ok(pk)
    }

    pub fn validate_shape(&self) -> Result<(), CryptoError> {
        let expected = match self.alg_id {
            SIG_ALG_ED25519 => ED25519_PK_LEN,
            SIG_ALG_ML_DSA_44 => ML_DSA_44_PK_LEN,
            other => return Err(CryptoError::UnsupportedSignatureAlgorithm(other)),
        };
        if self.pk_bytes.len() != expected {
            return Err(CryptoError::InvalidPublicKeyLength {
                alg_id: self.alg_id,
                expected,
                actual: self.pk_bytes.len(),
            });
        }
        Ok(())
    }

    pub fn derive_wallet_id(&self) -> WalletId {
        derive_wallet_id(self.alg_id, &self.pk_bytes)
    }

    pub fn derive_node_id(&self) -> NodeId {
        derive_node_id(self.alg_id, &self.pk_bytes)
    }
}

/// Algorithm-tagged authentication signature: CBOR `[alg_id: u8, sig_bytes: bstr]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthSig {
    pub alg_id: u8,
    pub sig_bytes: Vec<u8>,
}

impl AuthSig {
    pub fn new(alg_id: u8, sig_bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let sig = Self { alg_id, sig_bytes };
        sig.validate_shape()?;
        Ok(sig)
    }

    pub fn validate_shape(&self) -> Result<(), CryptoError> {
        let expected = match self.alg_id {
            SIG_ALG_ED25519 => ED25519_SIG_LEN,
            SIG_ALG_ML_DSA_44 => ML_DSA_44_SIG_LEN,
            other => return Err(CryptoError::UnsupportedSignatureAlgorithm(other)),
        };
        if self.sig_bytes.len() != expected {
            return Err(CryptoError::InvalidSignatureLength {
                alg_id: self.alg_id,
                expected,
                actual: self.sig_bytes.len(),
            });
        }
        Ok(())
    }
}

fn derive_tagged_id(domain: &str, alg_id: u8, pk_bytes: &[u8]) -> Hash32 {
    // Exact Canonical CBOR of [domain: tstr, alg_id: uint, pk_bytes: bstr]
    let mut buf = Vec::with_capacity(1 + 1 + domain.len() + 2 + 5 + pk_bytes.len());
    buf.push(0x83); // array(3)
    push_cbor_head(&mut buf, 3, domain.len());
    buf.extend_from_slice(domain.as_bytes());
    push_cbor_head(&mut buf, 0, alg_id as usize);
    push_cbor_head(&mut buf, 2, pk_bytes.len());
    buf.extend_from_slice(pk_bytes);
    sha256(&buf)
}

/// Derive permanent wallet address `WalletId = SHA256(CanonicalCBOR(["LMR_ADDR_V1", alg_id, pk_bytes]))`.
pub fn derive_wallet_id(alg_id: u8, pk_bytes: &[u8]) -> WalletId {
    derive_tagged_id("LMR_ADDR_V1", alg_id, pk_bytes)
}

/// Derive permanent consensus node identity `NodeId = SHA256(CanonicalCBOR(["LMR_NODE_ID_V1", alg_id, pk_bytes]))`.
pub fn derive_node_id(alg_id: u8, pk_bytes: &[u8]) -> NodeId {
    derive_tagged_id("LMR_NODE_ID_V1", alg_id, pk_bytes)
}

/// Deterministic signing keypair supporting both `ML-DSA-44` (default) and `Ed25519` (compat).
pub enum AuthKeypair {
    Ed25519(Box<SigningKey>),
    MlDsa44(Box<(ml_dsa_44::PublicKey, ml_dsa_44::PrivateKey)>),
}

impl AuthKeypair {
    /// Deterministically derive a keypair from a 32-byte secret seed (`xi` for FIPS 204 ML-DSA-44).
    pub fn from_seed(alg_id: u8, seed: &[u8; 32]) -> Result<Self, CryptoError> {
        match alg_id {
            SIG_ALG_ED25519 => Ok(Self::Ed25519(Box::new(SigningKey::from_bytes(seed)))),
            SIG_ALG_ML_DSA_44 => {
                let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
                Ok(Self::MlDsa44(Box::new((pk, sk))))
            }
            other => Err(CryptoError::UnsupportedSignatureAlgorithm(other)),
        }
    }

    pub fn alg_id(&self) -> u8 {
        match self {
            Self::Ed25519(_) => SIG_ALG_ED25519,
            Self::MlDsa44(_) => SIG_ALG_ML_DSA_44,
        }
    }

    pub fn public_key(&self) -> AuthPubKey {
        match self {
            Self::Ed25519(sk) => AuthPubKey {
                alg_id: SIG_ALG_ED25519,
                pk_bytes: sk.verifying_key().to_bytes().to_vec(),
            },
            Self::MlDsa44(pair) => AuthPubKey {
                alg_id: SIG_ALG_ML_DSA_44,
                pk_bytes: pair.0.clone().into_bytes().to_vec(),
            },
        }
    }

    pub fn wallet_id(&self) -> WalletId {
        self.public_key().derive_wallet_id()
    }

    pub fn node_id(&self) -> NodeId {
        self.public_key().derive_node_id()
    }

    /// Deterministically sign a 32-byte `SignDigest` (FIPS 204 ML-DSA-44 with empty context `b""`
    /// and zero hedging randomness `[0u8; 32]`; Ed25519 RFC 8032 deterministic signing).
    pub fn sign_deterministic(&self, digest: &Hash32) -> Result<AuthSig, CryptoError> {
        self.sign_with_hedging_rnd(digest, &[0u8; 32])
    }

    /// Sign a 32-byte `SignDigest` using caller-supplied 32-byte hedging randomness for ML-DSA-44.
    pub fn sign_with_hedging_rnd(
        &self,
        digest: &Hash32,
        rnd: &[u8; 32],
    ) -> Result<AuthSig, CryptoError> {
        match self {
            Self::Ed25519(sk) => {
                let sig = sk.sign(digest);
                Ok(AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: sig.to_bytes().to_vec(),
                })
            }
            Self::MlDsa44(pair) => {
                let sig = pair
                    .1
                    .try_sign_with_seed(rnd, digest, b"")
                    .map_err(CryptoError::SigningFailed)?;
                Ok(AuthSig {
                    alg_id: SIG_ALG_ML_DSA_44,
                    sig_bytes: sig.to_vec(),
                })
            }
        }
    }
}

/// Verify an algorithm-tagged signature against a 32-byte `SignDigest` under `enabled_sig_algs`.
///
/// Enforces:
/// - `pk.alg_id == sig.alg_id`
/// - `enabled_sig_algs.contains(&pk.alg_id)`
/// - `alg_id == 1`: `Ed25519::verify_strict` (anti-malleability / small-order rejection)
/// - `alg_id == 2`: pure FIPS 204 `ML-DSA-44` with empty context `ctx = b""`
pub fn verify_auth_sig(
    pk: &AuthPubKey,
    digest: &Hash32,
    sig: &AuthSig,
    enabled_sig_algs: &[u8],
) -> Result<(), CryptoError> {
    if pk.alg_id != sig.alg_id {
        return Err(CryptoError::AlgorithmMismatch {
            pubkey_alg: pk.alg_id,
            sig_alg: sig.alg_id,
        });
    }
    if !enabled_sig_algs.contains(&pk.alg_id) {
        return Err(CryptoError::UnsupportedSignatureAlgorithm(pk.alg_id));
    }
    pk.validate_shape()?;
    sig.validate_shape()?;

    match pk.alg_id {
        SIG_ALG_ED25519 => {
            let pk_arr: [u8; ED25519_PK_LEN] = pk
                .pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
            let sig_arr: [u8; ED25519_SIG_LEN] = sig
                .sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
            let vk = VerifyingKey::from_bytes(&pk_arr)
                .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
            let ed_sig = Ed25519Signature::from_bytes(&sig_arr);
            vk.verify_strict(digest, &ed_sig)
                .map_err(|_| CryptoError::VerificationFailed)
        }
        SIG_ALG_ML_DSA_44 => {
            let pk_arr: [u8; ML_DSA_44_PK_LEN] = pk
                .pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
            let sig_arr: [u8; ML_DSA_44_SIG_LEN] = sig
                .sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
            let vk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
            if vk.verify(digest, &sig_arr, b"") {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        other => Err(CryptoError::UnsupportedSignatureAlgorithm(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_44_roundtrip_and_tamper_rejection() {
        let seed = [0x42u8; 32];
        let kp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &seed).unwrap();
        let pk = kp.public_key();
        assert_eq!(pk.alg_id, SIG_ALG_ML_DSA_44);
        assert_eq!(pk.pk_bytes.len(), ML_DSA_44_PK_LEN);

        let digest = sha256(b"lemmarium-mldsa44-test");
        let sig = kp.sign_deterministic(&digest).unwrap();
        assert_eq!(sig.alg_id, SIG_ALG_ML_DSA_44);
        assert_eq!(sig.sig_bytes.len(), ML_DSA_44_SIG_LEN);

        // Valid signature verifies under default enabled algs
        verify_auth_sig(&pk, &digest, &sig, DEFAULT_ENABLED_SIG_ALGS).unwrap();

        // Wrong digest rejected
        let bad_digest = sha256(b"lemmarium-mldsa44-other");
        assert_eq!(
            verify_auth_sig(&pk, &bad_digest, &sig, DEFAULT_ENABLED_SIG_ALGS),
            Err(CryptoError::VerificationFailed)
        );

        // Tampered signature byte rejected
        let mut bad_sig = sig.clone();
        bad_sig.sig_bytes[17] ^= 0x01;
        assert_eq!(
            verify_auth_sig(&pk, &digest, &bad_sig, DEFAULT_ENABLED_SIG_ALGS),
            Err(CryptoError::VerificationFailed)
        );

        // Algorithm mismatch rejected
        let mut wrong_alg_sig = sig.clone();
        wrong_alg_sig.alg_id = SIG_ALG_ED25519;
        assert_eq!(
            verify_auth_sig(&pk, &digest, &wrong_alg_sig, DEFAULT_ENABLED_SIG_ALGS),
            Err(CryptoError::AlgorithmMismatch {
                pubkey_alg: SIG_ALG_ML_DSA_44,
                sig_alg: SIG_ALG_ED25519
            })
        );

        // Disabled algorithm rejected
        assert_eq!(
            verify_auth_sig(&pk, &digest, &sig, &[SIG_ALG_ED25519]),
            Err(CryptoError::UnsupportedSignatureAlgorithm(SIG_ALG_ML_DSA_44))
        );
    }

    #[test]
    fn ed25519_roundtrip_and_strict_verify() {
        let seed = [0x11u8; 32];
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed).unwrap();
        let pk = kp.public_key();
        assert_eq!(pk.pk_bytes.len(), ED25519_PK_LEN);

        let digest = sha256(b"lemmarium-ed25519-test");
        let sig = kp.sign_deterministic(&digest).unwrap();
        assert_eq!(sig.sig_bytes.len(), ED25519_SIG_LEN);

        verify_auth_sig(&pk, &digest, &sig, DEFAULT_ENABLED_SIG_ALGS).unwrap();

        // Non-canonical / tampered sig rejected
        let mut bad_sig = sig.clone();
        bad_sig.sig_bytes[63] ^= 0x80;
        assert!(verify_auth_sig(&pk, &digest, &bad_sig, DEFAULT_ENABLED_SIG_ALGS).is_err());

        // Disabling Ed25519 (future sunset LIP) rejects Ed25519 signatures cleanly
        assert_eq!(
            verify_auth_sig(&pk, &digest, &sig, &[SIG_ALG_ML_DSA_44]),
            Err(CryptoError::UnsupportedSignatureAlgorithm(SIG_ALG_ED25519))
        );
    }

    #[test]
    fn derive_ids_match_spec_golden_vectors() {
        // Matches golden_vectors.json rc9_consensus_slimming_vectors:
        // mldsa_pk(seed) = [(seed + i) % 256 for i in 0..1312]
        let pk10: Vec<u8> = (0..1312).map(|i| ((10 + i) % 256) as u8).collect();
        let pk5: Vec<u8> = (0..1312).map(|i| ((5 + i) % 256) as u8).collect();
        let w10_id = derive_wallet_id(SIG_ALG_ML_DSA_44, &pk10);
        let node5_id = derive_node_id(SIG_ALG_ML_DSA_44, &pk5);
        assert_ne!(w10_id, node5_id);
        // Domain separation: same pk yields distinct wallet_id vs node_id
        assert_ne!(
            derive_wallet_id(SIG_ALG_ML_DSA_44, &pk5),
            derive_node_id(SIG_ALG_ML_DSA_44, &pk5)
        );
        // Verify exact hex against golden_vectors.json rc17
        assert_eq!(
            hex::encode(w10_id),
            "e7b32b0fdffdf9fcced7c6b1f297fc5899afb0084142cf68b4f148449a118a8b"
        );
        assert_eq!(
            hex::encode(node5_id),
            "0f247d25e43ee8b6030512a12f26ebf4578ee68279c65fb1145c3e61a812fe87"
        );
    }
}
