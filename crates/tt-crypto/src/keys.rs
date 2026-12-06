//! Thin wrappers over the primitive crates, so the protocol code reads like the spec.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::CryptoError;

pub type Key32 = [u8; 32];

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// A fresh X25519 key pair as (private, public).
pub fn generate_dh() -> (Key32, Key32) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (secret.to_bytes(), *public.as_bytes())
}

pub fn dh_public(private: &Key32) -> Key32 {
    *PublicKey::from(&StaticSecret::from(*private)).as_bytes()
}

/// X25519. Rejects all-zero output, which happens if the peer sent a
/// low-order point (a known way to force a predictable shared secret).
pub fn dh(private: &Key32, public: &Key32) -> Result<Key32, CryptoError> {
    let shared = StaticSecret::from(*private).diffie_hellman(&PublicKey::from(*public));
    if !shared.was_contributory() {
        return Err(CryptoError::WeakKey);
    }
    Ok(shared.to_bytes())
}

/// Length of an ML-KEM seed (any parameter set), the form we store
/// decapsulation keys in. FIPS 203's `(d, z)`: keeping it instead of the
/// expanded decapsulation key is what the standard recommends.
pub const KEM_SEED_LEN: usize = 64;

/// The same four operations for each ML-KEM parameter set we use.
macro_rules! ml_kem_ops {
    ($(#[$doc:meta])* $name:ident, $set:ident, $public_len:expr, $ct_len:expr) => {
        $(#[$doc])*
        pub mod $name {
            use super::{random_bytes, Key32, KEM_SEED_LEN};
            use crate::CryptoError;
            use ml_kem::$set as p;

            /// Length of an encapsulation (public) key.
            pub const PUBLIC_LEN: usize = $public_len;
            /// Length of a ciphertext.
            pub const CIPHERTEXT_LEN: usize = $ct_len;

            /// A fresh key pair as (64-byte seed, encapsulation key).
            pub fn generate() -> (Vec<u8>, Vec<u8>) {
                let seed: [u8; KEM_SEED_LEN] = random_bytes();
                let public = public(&seed).expect("seed has the right length");
                (seed.to_vec(), public)
            }

            fn decapsulation_key(seed: &[u8]) -> Result<p::DecapsulationKey, CryptoError> {
                let seed = ml_kem::Seed::try_from(seed).map_err(|_| CryptoError::BadKey)?;
                Ok(p::DecapsulationKey::from_seed(seed))
            }

            pub fn public(seed: &[u8]) -> Result<Vec<u8>, CryptoError> {
                use ml_kem::KeyExport;
                Ok(decapsulation_key(seed)?.encapsulation_key().to_bytes().to_vec())
            }

            /// Encapsulates a fresh shared secret to `public`. Returns (ciphertext, secret).
            ///
            /// Rejects keys that fail FIPS 203's input check (coefficients out
            /// of range), as well as keys of the wrong length.
            pub fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Key32), CryptoError> {
                let key = ml_kem::Key::<p::EncapsulationKey>::try_from(public).map_err(|_| CryptoError::BadKey)?;
                let ek = p::EncapsulationKey::new(&key).map_err(|_| CryptoError::BadKey)?;
                let m: [u8; 32] = random_bytes();
                let (ct, ss) = ek.encapsulate_deterministic(&m.into());
                Ok((ct.to_vec(), ss.into()))
            }

            /// Recovers the shared secret from a ciphertext.
            ///
            /// ML-KEM uses implicit rejection: a tampered ciphertext doesn't
            /// fail here, it yields an unrelated secret, and the first AEAD
            /// decryption fails instead.
            pub fn decapsulate(seed: &[u8], ciphertext: &[u8]) -> Result<Key32, CryptoError> {
                use ml_kem::Decapsulate;
                let ct = p::Ciphertext::try_from(ciphertext).map_err(|_| CryptoError::BadKey)?;
                Ok(decapsulation_key(seed)?.decapsulate(&ct).into())
            }
        }
    };
}

ml_kem_ops!(
    /// ML-KEM-1024, for PQXDH prekeys (as in Signal's spec).
    kem1024, ml_kem_1024, 1568, 1568
);
ml_kem_ops!(
    /// ML-KEM-768, for the SPQR ratchet (as in Signal's SPQR).
    kem768, ml_kem_768, 1184, 1088
);

pub fn sha256(data: &[u8]) -> Key32 {
    use sha2::Digest;
    Sha256::digest(data).into()
}

pub fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("output length is small and fixed");
}

pub fn hmac(key: &Key32, data: &[u8]) -> Key32 {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length works");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// KDF_CK from the Double Ratchet spec: one step of a symmetric chain.
/// Returns (next chain key, message key). Used by sender keys too.
pub fn kdf_ck(chain_key: &Key32) -> (Key32, Key32) {
    (hmac(chain_key, &[0x02]), hmac(chain_key, &[0x01]))
}

/// AES-256-GCM with a random 96-bit nonce, output is `nonce || ciphertext || tag`.
/// Every key here is used for exactly one message, so random nonces are fine.
pub fn aead_encrypt(key: &Key32, plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
    let nonce: [u8; 12] = random_bytes();
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: ad })
        .expect("encryption with a valid key can't fail");
    [nonce.as_slice(), &ct].concat()
}

pub fn aead_decrypt(key: &Key32, data: &[u8], ad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if data.len() < 12 + 16 {
        return Err(CryptoError::Decrypt);
    }
    let (nonce, ct) = data.split_at(12);
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: ad })
        .map_err(|_| CryptoError::Decrypt)
}

pub fn ed25519_public(private: &Key32) -> Key32 {
    SigningKey::from_bytes(private).verifying_key().to_bytes()
}

pub fn generate_signing() -> Key32 {
    SigningKey::generate(&mut OsRng).to_bytes()
}

pub fn sign(private: &Key32, msg: &[u8]) -> Vec<u8> {
    SigningKey::from_bytes(private).sign(msg).to_bytes().to_vec()
}

/// Strict Ed25519 verification (rejects malleable signatures and weak keys).
pub fn verify(public: &Key32, msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    let sig: [u8; 64] = sig.try_into().map_err(|_| CryptoError::BadSignature)?;
    let key = VerifyingKey::from_bytes(public).map_err(|_| CryptoError::BadKey)?;
    key.verify_strict(msg, &Signature::from_bytes(&sig))
        .map_err(|_| CryptoError::BadSignature)
}
