//! PQXDH key agreement, from <https://signal.org/docs/specifications/pqxdh/>.
//!
//! Lets Alice start an encrypted session with Bob while Bob is offline, using
//! the prekey bundle Bob left on the relay. It is X3DH plus one ML-KEM step:
//!
//! ```text
//! DH1 = DH(IK_A, SPK_B)    proves it's Alice
//! DH2 = DH(EK_A, IK_B)     proves it's Bob
//! DH3 = DH(EK_A, SPK_B)    forward secrecy
//! DH4 = DH(EK_A, OPK_B)    extra forward secrecy for the first message, if an OPK was left
//! (CT, SS) = ML-KEM-1024.Encaps(PQPK_B)   post-quantum secret
//! SK  = HKDF(F || DH1 || DH2 || DH3 [|| DH4] || SS)
//! ```
//!
//! Alice sends `CT` with her first messages; Bob decapsulates it to get `SS`.
//!
//! Why: the DH outputs are safe today but a future quantum computer could
//! recover them from recorded traffic ("harvest now, decrypt later"). `SS`
//! comes from ML-KEM, which is believed to resist that, and both go into the
//! same KDF, so an attacker has to break X25519 *and* ML-KEM. Authentication
//! still rests on the X25519/Ed25519 keys only: PQXDH protects against a
//! *future* quantum attacker reading today's messages, not against an active
//! one with a quantum computer today.
//!
//! One deliberate addition to the spec: the KDF's `info` also binds
//! `SHA-256(PQPK_B || CT)`. ML-KEM already hashes its public key into `SS`,
//! but binding the ciphertext too means no other `(PQPK, CT)` pair can lead to
//! the same `SK`, without relying on finer KEM binding properties.

use serde::{Deserialize, Serialize};
use tt_core::encoding::{b64, hex32};

use crate::identity::{DeviceIdentity, IdentityCert, KemPreKey, OneTimePreKey, PreKeyBundle, SignedPreKey};
use crate::keys::{self, Key32};
use crate::CryptoError;

/// Names the curve, hash and KEM, as the spec asks.
const INFO: &[u8] = b"tt-pqxdh-v1_X25519_SHA-256_ML-KEM-1024";
const AD_LABEL: &[u8] = b"tt-session-ad-v1";

/// What the initiator sends so the responder can repeat the calculation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqxdhInit {
    #[serde(with = "hex32")]
    pub ek_pub: Key32,
    pub spk_id: u32,
    pub opk_id: Option<u32>,
    /// Which KEM prekey was used (one-time or last-resort; ids don't overlap).
    pub pqpk_id: u32,
    /// The ML-KEM ciphertext.
    #[serde(with = "b64")]
    pub pq_ct: Vec<u8>,
}

fn kdf(dhs: &[Key32], ss: &Key32, pqpk: &[u8], pq_ct: &[u8]) -> Key32 {
    // F = 32 bytes of 0xFF, so the input can never be a valid X25519 point
    // by itself (the spec's domain separation for X25519).
    let mut ikm = vec![0xFF; 32];
    for d in dhs {
        ikm.extend_from_slice(d);
    }
    ikm.extend_from_slice(ss);
    let info = [INFO, &keys::sha256(&[pqpk, pq_ct].concat())].concat();
    let mut sk = [0u8; 32];
    keys::hkdf(&[0u8; 32], &ikm, &info, &mut sk);
    sk
}

/// Associated data bound into every message of the session: both identities.
pub fn associated_data(initiator: &IdentityCert, responder: &IdentityCert) -> Vec<u8> {
    [
        AD_LABEL,
        initiator.device.as_bytes(),
        &initiator.dh_pub,
        responder.device.as_bytes(),
        &responder.dh_pub,
    ]
    .concat()
}

/// Initiator (Alice). Returns the shared secret and what to send to Bob.
pub fn initiate(me: &DeviceIdentity, bundle: &PreKeyBundle) -> Result<(Key32, PqxdhInit), CryptoError> {
    // Checks the identity cert, the signed prekey and the KEM prekey's signature.
    bundle.verify()?;
    let (ek_priv, ek_pub) = keys::generate_dh();
    let mut dhs = vec![
        keys::dh(me.dh_priv(), &bundle.spk.key)?,
        keys::dh(&ek_priv, &bundle.cert.dh_pub)?,
        keys::dh(&ek_priv, &bundle.spk.key)?,
    ];
    if let Some(opk) = &bundle.opk {
        dhs.push(keys::dh(&ek_priv, &opk.key)?);
    }
    let (pq_ct, ss) = keys::kem1024::encapsulate(&bundle.pqpk.key)?;
    let sk = kdf(&dhs, &ss, &bundle.pqpk.key, &pq_ct);
    let init = PqxdhInit {
        ek_pub,
        spk_id: bundle.spk.id,
        opk_id: bundle.opk.as_ref().map(|o| o.id),
        pqpk_id: bundle.pqpk.id,
        pq_ct,
    };
    Ok((sk, init))
}

/// Responder (Bob). The caller looks up the prekeys named in `init`.
pub fn respond(
    me: &DeviceIdentity,
    spk: &SignedPreKey,
    opk: Option<&OneTimePreKey>,
    pqpk: &KemPreKey,
    sender: &IdentityCert,
    init: &PqxdhInit,
) -> Result<Key32, CryptoError> {
    sender.verify()?;
    if spk.public.id != init.spk_id
        || opk.map(|o| o.public.id) != init.opk_id
        || pqpk.public.id != init.pqpk_id
    {
        return Err(CryptoError::BadKey);
    }
    let mut dhs = vec![
        keys::dh(&spk.private, &sender.dh_pub)?,
        keys::dh(me.dh_priv(), &init.ek_pub)?,
        keys::dh(&spk.private, &init.ek_pub)?,
    ];
    if let Some(opk) = opk {
        dhs.push(keys::dh(&opk.private, &init.ek_pub)?);
    }
    let ss = keys::kem1024::decapsulate(&pqpk.private, &init.pq_ct)?;
    Ok(kdf(&dhs, &ss, &pqpk.public.key, &init.pq_ct))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(bob: &DeviceIdentity, spk: &SignedPreKey, opk: Option<&OneTimePreKey>, pqpk: &KemPreKey) -> PreKeyBundle {
        PreKeyBundle {
            cert: bob.cert.clone(),
            spk: spk.public.clone(),
            opk: opk.map(|o| o.public.clone()),
            pqpk: pqpk.public.clone(),
        }
    }

    #[test]
    fn both_sides_agree() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let spk = bob.generate_spk(7);
        let pqpk = bob.generate_kem_prekey(3);
        for opk in [None, Some(bob.generate_opks(1, 1).remove(0))] {
            let (sk_a, init) = initiate(&alice, &bundle(&bob, &spk, opk.as_ref(), &pqpk)).unwrap();
            assert_eq!(init.pqpk_id, 3);
            assert_eq!(init.pq_ct.len(), keys::kem1024::CIPHERTEXT_LEN);
            let sk_b = respond(&bob, &spk, opk.as_ref(), &pqpk, &alice.cert, &init).unwrap();
            assert_eq!(sk_a, sk_b);
        }
    }

    #[test]
    fn kem_secret_changes_the_session_key() {
        // Same DH inputs, different KEM prekey: the keys must differ, which
        // shows SS really is mixed in.
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let spk = bob.generate_spk(1);
        let (sk1, _) = initiate(&alice, &bundle(&bob, &spk, None, &bob.generate_kem_prekey(1))).unwrap();
        let (sk2, _) = initiate(&alice, &bundle(&bob, &spk, None, &bob.generate_kem_prekey(1))).unwrap();
        assert_ne!(sk1, sk2);
    }

    #[test]
    fn tampered_bundle_is_rejected() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let spk = bob.generate_spk(1);
        let pqpk = bob.generate_kem_prekey(1);

        let mut b = bundle(&bob, &spk, None, &pqpk);
        b.spk.key = keys::generate_dh().1; // a malicious relay swaps the prekey
        assert!(initiate(&alice, &b).is_err());

        // ...or swaps in a KEM key it can decapsulate itself.
        let mut b = bundle(&bob, &spk, None, &pqpk);
        b.pqpk.key = keys::kem1024::generate().1;
        assert_eq!(initiate(&alice, &b).unwrap_err(), CryptoError::BadSignature);
    }

    #[test]
    fn tampered_kem_ciphertext_gives_a_different_key() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let spk = bob.generate_spk(1);
        let pqpk = bob.generate_kem_prekey(1);
        let (sk_a, mut init) = initiate(&alice, &bundle(&bob, &spk, None, &pqpk)).unwrap();
        init.pq_ct[0] ^= 1;
        // Implicit rejection: no error here, but the keys don't match, so the
        // first message fails to decrypt.
        let sk_b = respond(&bob, &spk, None, &pqpk, &alice.cert, &init).unwrap();
        assert_ne!(sk_a, sk_b);
        init.pq_ct.pop();
        assert_eq!(respond(&bob, &spk, None, &pqpk, &alice.cert, &init), Err(CryptoError::BadKey));
    }

    #[test]
    fn wrong_kem_prekey_is_rejected() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let spk = bob.generate_spk(1);
        let used = bob.generate_kem_prekey(1);
        let other = bob.generate_kem_prekey(2);
        let (_, init) = initiate(&alice, &bundle(&bob, &spk, None, &used)).unwrap();
        assert_eq!(respond(&bob, &spk, None, &other, &alice.cert, &init), Err(CryptoError::BadKey));
    }
}
