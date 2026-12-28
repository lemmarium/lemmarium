use alloc::vec::Vec;

use bls12_381_plus::Scalar;
use bls12_381_plus::ff::Field as _;
#[cfg(any(test, not(feature = "blst-backend")))]
use bls12_381_plus::group::Group as _;
#[cfg(any(test, not(feature = "blst-backend")))]
use bls12_381_plus::group_013::Curve as _;
#[cfg(not(feature = "blst-backend"))]
use bls12_381_plus::{G1Affine, G2Prepared, Gt};
#[cfg(any(test, not(feature = "blst-backend")))]
use bls12_381_plus::{G1Projective, G2Affine, G2Projective};
#[cfg(any(test, not(feature = "blst-backend")))]
use hash2curve::ExpandMsgXmd;
use sha2::{Digest, Sha256};

use crate::CryptoError;

/// V1 unique randomness seed algorithm: BLS12-381 min-pk (G1 pk 48 B, G2 sig 96 B).
pub const SEED_ALG_BLS12_381: u8 = 1;
pub const BLS12_381_PK_LEN: usize = 48;
pub const BLS12_381_SIG_LEN: usize = 96;

/// Official RFC 9380 / IETF BLS Proof-of-Possession ciphersuite DST (`SPEC-01 §0.1`).
pub const BLS_POP_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Mainnet V1 enabled seed algorithms (`ProtocolParams.enabled_seed_algs`).
pub const DEFAULT_ENABLED_SEED_ALGS: &[u8] = &[SEED_ALG_BLS12_381];

/// Algorithm-tagged unique randomness public key: CBOR `[seed_alg_id: u8, pk_bytes: bstr]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedPubKey {
    pub seed_alg_id: u8,
    pub pk_bytes: Vec<u8>,
}

impl SeedPubKey {
    pub fn new(seed_alg_id: u8, pk_bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let pk = Self { seed_alg_id, pk_bytes };
        pk.validate_shape()?;
        Ok(pk)
    }

    pub fn validate_shape(&self) -> Result<(), CryptoError> {
        let expected = match self.seed_alg_id {
            SEED_ALG_BLS12_381 => BLS12_381_PK_LEN,
            other => return Err(CryptoError::UnsupportedSeedAlgorithm(other)),
        };
        if self.pk_bytes.len() != expected {
            return Err(CryptoError::InvalidPublicKeyLength {
                alg_id: self.seed_alg_id,
                expected,
                actual: self.pk_bytes.len(),
            });
        }
        Ok(())
    }
}

/// Algorithm-tagged unique randomness reveal / PoP signature: CBOR `[seed_alg_id: u8, sig_bytes: bstr]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedReveal {
    pub seed_alg_id: u8,
    pub sig_bytes: Vec<u8>,
}

impl SeedReveal {
    pub fn new(seed_alg_id: u8, sig_bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let r = Self { seed_alg_id, sig_bytes };
        r.validate_shape()?;
        Ok(r)
    }

    pub fn validate_shape(&self) -> Result<(), CryptoError> {
        let expected = match self.seed_alg_id {
            SEED_ALG_BLS12_381 => BLS12_381_SIG_LEN,
            other => return Err(CryptoError::UnsupportedSeedAlgorithm(other)),
        };
        if self.sig_bytes.len() != expected {
            return Err(CryptoError::InvalidSignatureLength {
                alg_id: self.seed_alg_id,
                expected,
                actual: self.sig_bytes.len(),
            });
        }
        Ok(())
    }
}

/// HMAC-SHA256 helper for IETF BLS `KeyGen` (HKDF-SHA256, RFC 5869) in pure `#![no_std]`.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        let digest = h.finalize();
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Pure-Rust BLS12-381 secret key supporting IETF draft-irtf-cfrg-bls-signature §2.3 `KeyGen`
/// and RFC 9380 `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` unique signatures.
#[derive(Clone)]
pub struct BlsSecretKey {
    scalar: Scalar,
}

impl BlsSecretKey {
    /// IETF `KeyGen(IKM, key_info)` per draft-irtf-cfrg-bls-signature §2.3 (EIP-2333 / blst exact parity).
    /// Requires `ikm.len() >= 32` and `key_info.len() <= u16::MAX as usize`.
    pub fn keygen_ietf(ikm: &[u8], key_info: &[u8]) -> Result<Self, CryptoError> {
        if ikm.len() < 32 {
            return Err(CryptoError::InvalidKeyMaterial(
                "BLS IETF KeyGen requires ikm.len() >= 32",
            ));
        }
        if key_info.len() > u16::MAX as usize {
            return Err(CryptoError::InvalidKeyMaterial("key_info too long"));
        }

        // L = ceil((3 * ceil(log2(r))) / 16) = 48 bytes for BLS12-381
        const L: u16 = 48;
        let mut salt: Vec<u8> = b"BLS-SIG-KEYGEN-SALT-".to_vec();
        let mut ikm_zero = Vec::with_capacity(ikm.len() + 1);
        ikm_zero.extend_from_slice(ikm);
        ikm_zero.push(0u8);

        let mut info = Vec::with_capacity(key_info.len() + 2);
        info.extend_from_slice(key_info);
        info.extend_from_slice(&L.to_be_bytes());

        loop {
            // 1. salt = H(salt)
            let mut h = Sha256::new();
            h.update(&salt);
            salt = h.finalize().to_vec();

            // 2. PRK = HKDF-Extract(salt, IKM || I2OSP(0, 1))
            let prk = hmac_sha256(&salt, &ikm_zero);

            // 3. OKM = HKDF-Expand(PRK, key_info || I2OSP(L, 2), L) -> 2 blocks (32 + 16 = 48 bytes)
            let mut t1_in = Vec::with_capacity(info.len() + 1);
            t1_in.extend_from_slice(&info);
            t1_in.push(1u8);
            let t1 = hmac_sha256(&prk, &t1_in);

            let mut t2_in = Vec::with_capacity(32 + info.len() + 1);
            t2_in.extend_from_slice(&t1);
            t2_in.extend_from_slice(&info);
            t2_in.push(2u8);
            let t2 = hmac_sha256(&prk, &t2_in);

            // 4. SK = OS2IP(OKM) mod r (48-byte big-endian)
            let mut okm_be = [0u8; 48];
            okm_be[..32].copy_from_slice(&t1);
            okm_be[32..48].copy_from_slice(&t2[..16]);

            let scalar = Scalar::from_okm(&okm_be);
            if !bool::from(scalar.is_zero()) {
                return Ok(Self { scalar });
            }
        }
    }

    /// Construct from canonical 32-byte big-endian scalar bytes (must be in `1..r`).
    pub fn from_be_bytes(be: &[u8; 32]) -> Result<Self, CryptoError> {
        let opt = Scalar::from_be_bytes(be);
        if bool::from(opt.is_none()) {
            return Err(CryptoError::InvalidKeyMaterial("scalar >= r"));
        }
        let scalar = opt.unwrap();
        if bool::from(scalar.is_zero()) {
            return Err(CryptoError::InvalidKeyMaterial("zero BLS scalar"));
        }
        Ok(Self { scalar })
    }

    /// Export canonical 32-byte big-endian scalar bytes.
    pub fn to_be_bytes(&self) -> [u8; 32] {
        self.scalar.to_be_bytes()
    }

    /// Derive the 48-byte compressed G1 `SeedPubKey`.
    pub fn public_key(&self) -> SeedPubKey {
        #[cfg(feature = "blst-backend")]
        {
            let be = self.to_be_bytes();
            let sk = blst::min_pk::SecretKey::from_bytes(&be).expect("valid non-zero scalar");
            return SeedPubKey {
                seed_alg_id: SEED_ALG_BLS12_381,
                pk_bytes: sk.sk_to_pk().to_bytes().to_vec(),
            };
        }
        #[cfg(not(feature = "blst-backend"))]
        {
            let pk_g1 = (G1Projective::generator() * self.scalar).to_affine();
            SeedPubKey {
                seed_alg_id: SEED_ALG_BLS12_381,
                pk_bytes: pk_g1.to_compressed().to_vec(),
            }
        }
    }

    /// Compute the unique RFC 9380 BLS12-381 G2 signature under `BLS_POP_DST`.
    /// Used for both `LMR_BLS_SEED_V1` (`proposer_bls_reveal`) and `LMR_BLS_POP_V1` (registration PoP).
    pub fn sign_pop(&self, msg: &[u8]) -> SeedReveal {
        #[cfg(feature = "blst-backend")]
        {
            let be = self.to_be_bytes();
            let sk = blst::min_pk::SecretKey::from_bytes(&be).expect("valid non-zero scalar");
            let sig = sk.sign(msg, BLS_POP_DST, &[]);
            return SeedReveal {
                seed_alg_id: SEED_ALG_BLS12_381,
                sig_bytes: sig.to_bytes().to_vec(),
            };
        }
        #[cfg(not(feature = "blst-backend"))]
        {
            let h_g2 = G2Projective::hash::<ExpandMsgXmd<Sha256>>(msg, BLS_POP_DST);
            let sig_g2 = (h_g2 * self.scalar).to_affine();
            SeedReveal {
                seed_alg_id: SEED_ALG_BLS12_381,
                sig_bytes: sig_g2.to_compressed().to_vec(),
            }
        }
    }
}

/// Validate a `SeedPubKey` on registration (`0x11 NODE_BOND`):
/// checks algorithm allowlist, 48-byte compressed G1 encoding, prime-order subgroup, and non-infinity.
pub fn validate_seed_pubkey(
    pk: &SeedPubKey,
    enabled_seed_algs: &[u8],
) -> Result<(), CryptoError> {
    if !enabled_seed_algs.contains(&pk.seed_alg_id) {
        return Err(CryptoError::UnsupportedSeedAlgorithm(pk.seed_alg_id));
    }
    pk.validate_shape()?;
    match pk.seed_alg_id {
        SEED_ALG_BLS12_381 => {
            #[cfg(feature = "blst-backend")]
            {
                let blst_pk = blst::min_pk::PublicKey::from_bytes(&pk.pk_bytes)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                blst_pk
                    .validate()
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                Ok(())
            }
            #[cfg(not(feature = "blst-backend"))]
            {
                let arr: [u8; BLS12_381_PK_LEN] = pk
                    .pk_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                // `from_compressed` enforces both on-curve AND prime-order subgroup check!
                let opt = G1Affine::from_compressed(&arr);
                if bool::from(opt.is_none()) {
                    return Err(CryptoError::InvalidPublicKeyEncoding);
                }
                let g1 = opt.unwrap();
                if bool::from(g1.is_identity()) {
                    return Err(CryptoError::IdentityPublicKeyForbidden);
                }
                Ok(())
            }
        }
        other => Err(CryptoError::UnsupportedSeedAlgorithm(other)),
    }
}

/// Verify a `SeedReveal` (RFC 9380 `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`) against `pk` and `msg`.
pub fn verify_seed_reveal(
    pk: &SeedPubKey,
    msg: &[u8],
    reveal: &SeedReveal,
    enabled_seed_algs: &[u8],
) -> Result<(), CryptoError> {
    if pk.seed_alg_id != reveal.seed_alg_id {
        return Err(CryptoError::AlgorithmMismatch {
            pubkey_alg: pk.seed_alg_id,
            sig_alg: reveal.seed_alg_id,
        });
    }
    if !enabled_seed_algs.contains(&pk.seed_alg_id) {
        return Err(CryptoError::UnsupportedSeedAlgorithm(pk.seed_alg_id));
    }
    pk.validate_shape()?;
    reveal.validate_shape()?;

    match pk.seed_alg_id {
        SEED_ALG_BLS12_381 => {
            #[cfg(feature = "blst-backend")]
            {
                let blst_pk = blst::min_pk::PublicKey::from_bytes(&pk.pk_bytes)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                blst_pk
                    .validate()
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                let blst_sig = blst::min_pk::Signature::from_bytes(&reveal.sig_bytes)
                    .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
                let err = blst_sig.verify(true, msg, BLS_POP_DST, &[], &blst_pk, true);
                if err == blst::BLST_ERROR::BLST_SUCCESS {
                    Ok(())
                } else {
                    Err(CryptoError::VerificationFailed)
                }
            }
            #[cfg(not(feature = "blst-backend"))]
            {
                let pk_arr: [u8; BLS12_381_PK_LEN] = pk
                    .pk_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                let sig_arr: [u8; BLS12_381_SIG_LEN] = reveal
                    .sig_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidSignatureEncoding)?;

                let g1_opt = G1Affine::from_compressed(&pk_arr);
                if bool::from(g1_opt.is_none()) {
                    return Err(CryptoError::InvalidPublicKeyEncoding);
                }
                let g1_pk = g1_opt.unwrap();
                if bool::from(g1_pk.is_identity()) {
                    return Err(CryptoError::IdentityPublicKeyForbidden);
                }

                let g2_opt = G2Affine::from_compressed(&sig_arr);
                if bool::from(g2_opt.is_none()) {
                    return Err(CryptoError::InvalidSignatureEncoding);
                }
                let g2_sig = g2_opt.unwrap();

                let h_msg = G2Projective::hash::<ExpandMsgXmd<Sha256>>(msg, BLS_POP_DST).to_affine();
                let neg_gen = -G1Affine::generator();
                let res = bls12_381_plus::multi_miller_loop(&[
                    (&g1_pk, &G2Prepared::from(h_msg)),
                    (&neg_gen, &G2Prepared::from(g2_sig)),
                ])
                .final_exponentiation();
                if res == Gt::IDENTITY {
                    Ok(())
                } else {
                    Err(CryptoError::VerificationFailed)
                }
            }
        }
        other => Err(CryptoError::UnsupportedSeedAlgorithm(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256;

    #[test]
    fn bls12_381_rfc9380_pop_roundtrip_and_security_checks() {
        // IETF draft-irtf-cfrg-bls-signature / Ethereum consensus test key material
        let ikm = [0x42u8; 32];
        let sk = BlsSecretKey::keygen_ietf(&ikm, b"").unwrap();
        let pk = sk.public_key();
        assert_eq!(pk.seed_alg_id, SEED_ALG_BLS12_381);
        assert_eq!(pk.pk_bytes.len(), BLS12_381_PK_LEN);
        validate_seed_pubkey(&pk, DEFAULT_ENABLED_SEED_ALGS).unwrap();

        let digest = sha256(b"LMR_BLS_SEED_V1:block1");
        let sig = sk.sign_pop(&digest);
        assert_eq!(sig.seed_alg_id, SEED_ALG_BLS12_381);
        assert_eq!(sig.sig_bytes.len(), BLS12_381_SIG_LEN);

        // Deterministic uniqueness: signing same message yields exact same 96 bytes
        let sig2 = sk.sign_pop(&digest);
        assert_eq!(sig, sig2);

        // Valid verification
        verify_seed_reveal(&pk, &digest, &sig, DEFAULT_ENABLED_SEED_ALGS).unwrap();

        // Wrong message fails
        let bad_digest = sha256(b"LMR_BLS_SEED_V1:block2");
        assert_eq!(
            verify_seed_reveal(&pk, &bad_digest, &sig, DEFAULT_ENABLED_SEED_ALGS),
            Err(CryptoError::VerificationFailed)
        );

        // Point-at-infinity G1 public key (0xc0 followed by 47 zero bytes) MUST be rejected!
        let mut inf_pk_bytes = alloc::vec![0u8; 48];
        inf_pk_bytes[0] = 0xc0;
        let inf_pk = SeedPubKey {
            seed_alg_id: SEED_ALG_BLS12_381,
            pk_bytes: inf_pk_bytes,
        };
        assert!(validate_seed_pubkey(&inf_pk, DEFAULT_ENABLED_SEED_ALGS).is_err());
        assert!(verify_seed_reveal(&inf_pk, &digest, &sig, DEFAULT_ENABLED_SEED_ALGS).is_err());

        // All-zero invalid compressed G1 point rejected
        let zero_pk = SeedPubKey {
            seed_alg_id: SEED_ALG_BLS12_381,
            pk_bytes: alloc::vec![0u8; 48],
        };
        assert!(validate_seed_pubkey(&zero_pk, DEFAULT_ENABLED_SEED_ALGS).is_err());
    }

    #[test]
    fn bls12_381_rfc9380_hash_to_curve_kat_and_cross_backend_parity() {
        // 1. Official IETF RFC 9380 Appendix J.10.1 BLS12381G2_XMD:SHA-256_SSWU_RO_ vector ("abc")
        const RFC9380_DST: &[u8] = b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";
        let hashed_g2 = G2Projective::hash::<ExpandMsgXmd<Sha256>>(b"abc", RFC9380_DST).to_affine();
        let expected_uncompressed = hex::decode(
            "139cddbccdc5e91b9623efd38c49f81a6f83f175e80b06fc374de9eb4b41dfe4ca3a230ed250fbe3a2acf73a41177fd8\
             02c2d18e033b960562aae3cab37a27ce00d80ccd5ba4b7fe0e7a210245129dbec7780ccc7954725f4168aff2787776e6\
             00aa65dae3c8d732d10ecd2c50f8a1baf3001578f71c694e03866e9f3d49ac1e1ce70dd94a733534f106d4cec0eddd16\
             1787327b68159716a37440985269cf584bcb1e621d3a7202be6ea05c4cfe244aeb197642555a0645fb87bf7466b2ba48"
        ).unwrap();
        let expected_arr: [u8; 192] = expected_uncompressed.try_into().unwrap();
        assert_eq!(hashed_g2, G2Affine::from_uncompressed(&expected_arr).unwrap());

        // 2. Deterministic pure-Rust RFC 9380 BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_ sign/verify
        let ikm = b"lemmarium-rfc9380-bls12381-ikm-0123456789abcdef";
        let sk = BlsSecretKey::keygen_ietf(ikm, b"").unwrap();
        let msg = sha256(b"LMR_BLS_SEED_V1:cross-backend-test");
        let pure_pk = (G1Projective::generator() * sk.scalar).to_affine().to_compressed();
        let pure_sig = (G2Projective::hash::<ExpandMsgXmd<Sha256>>(&msg, BLS_POP_DST) * sk.scalar)
            .to_affine()
            .to_compressed();

        // Always matches public_key() and sign_pop() regardless of active backend feature!
        assert_eq!(sk.public_key().pk_bytes.as_slice(), &pure_pk);
        assert_eq!(sk.sign_pop(&msg).sig_bytes.as_slice(), &pure_sig);
        verify_seed_reveal(&sk.public_key(), &msg, &sk.sign_pop(&msg), DEFAULT_ENABLED_SEED_ALGS).unwrap();

        // 3. When `blst-backend` feature is enabled, prove byte-for-byte parity between pure Rust
        //    (`bls12_381_plus` + our IETF HKDF `keygen_ietf`) and C/asm `blst`!
        #[cfg(feature = "blst-backend")]
        {
            let blst_sk = blst::min_pk::SecretKey::key_gen(ikm, b"").unwrap();
            assert_eq!(sk.to_be_bytes(), blst_sk.to_bytes(), "IETF KeyGen scalar must match blst byte-for-byte");
            assert_eq!(&pure_pk, &blst_sk.sk_to_pk().to_bytes(), "G1 compressed pk must match blst byte-for-byte");
            let blst_sig = blst_sk.sign(&msg, BLS_POP_DST, &[]);
            assert_eq!(&pure_sig, &blst_sig.to_bytes(), "RFC 9380 POP G2 sig must match blst byte-for-byte");
        }
    }
}
