//! SPQR, a Sparse Post-Quantum Ratchet, after Signal's
//! <https://signal.org/docs/specifications/spqr/>.
//!
//! The Double Ratchet heals after a compromise by mixing in fresh X25519
//! exchanges. Against an attacker with a quantum computer that healing
//! doesn't work: they can compute every X25519 secret from the public keys in
//! the recorded traffic. So someone who steals a device's session state once
//! (or gets any root key) could follow the conversation forever.
//!
//! SPQR runs a third ratchet beside the Double Ratchet. It moves forward in
//! **epochs**, and each new epoch needs a fresh ML-KEM-768 secret:
//!
//! ```text
//! epoch E:  the ek-sender makes a fresh ML-KEM key pair and sends `ek`
//!           the other side encapsulates:   (ct, ss) = Encaps(ek), sends `ct`
//!           both:  S(E+1) = HKDF(salt = S(E), ss, info = E+1 || H(ek || ct))
//! epoch E+1: roles swap, and so on.
//! ```
//!
//! Each epoch secret gives one symmetric chain per direction, stepped once per
//! message like the Double Ratchet's. The final key for a message mixes both:
//! `mk = HKDF(mk_double_ratchet || mk_spqr)` (Signal's "Triple Ratchet").
//! Reading a message needs both, so after an epoch made with randomness the
//! attacker never saw, a quantum attacker is locked out again.
//!
//! **Sparse:** `ek` (1184 bytes) and `ct` (1088 bytes) are too big to send
//! whole with every message, so they're cut into 256-byte chunks, one per
//! message, repeated round-robin until the other side has them all. An epoch
//! therefore takes about five messages each way. Signal uses erasure codes
//! instead of plain repetition, which tolerates lost messages better; we
//! keep it simple, which costs at most a few extra messages.
//!
//! Ordering rule that keeps it working with delayed and lost messages:
//! **nobody sends in an epoch the other side can't compute yet.**
//! * The ek-sender moves to E+1 as soon as it has decapsulated (the other side
//!   already knows S(E+1): it encapsulated).
//! * The ct-sender stays on E, sending `ct` chunks, until a message from the
//!   ek-sender arrives in E+1. That message is the acknowledgement. Then it
//!   moves to E+1 and becomes the ek-sender for E+1.
//!
//! Chunks are only taken from messages that decrypted, and the header they
//! travel in is authenticated, so nobody can inject a chunk without the keys.

use serde::{Deserialize, Serialize};
use tt_core::encoding::b64;

use crate::keys::{self, kem768, Key32};
use crate::CryptoError;

/// Bytes of `ek` or `ct` per message.
pub const CHUNK_LEN: usize = 256;
/// Most message keys derived ahead in one epoch chain.
pub const MAX_SKIP: u32 = 1000;
/// Most skipped keys kept in total, oldest dropped first.
pub const MAX_STORED_SKIPPED: usize = 2000;
/// How many epochs we can still receive late messages for.
const MAX_RECV_EPOCHS: usize = 3;

const INIT_INFO: &[u8] = b"tt-spqr-init-v1";
const EPOCH_INFO: &[u8] = b"tt-spqr-epoch-v1:ML-KEM-768";
const CHAIN_INFO: &[u8] = b"tt-spqr-chain-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkKind {
    Ek,
    Ct,
}

/// One piece of an `ek` or `ct`. `epoch` is the epoch the exchange starts
/// from (the new secret is for `epoch + 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    pub kind: ChunkKind,
    pub epoch: u64,
    pub index: u8,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

/// The SPQR part of a message header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqHeader {
    /// Which epoch's chain the message key comes from.
    pub epoch: u64,
    /// Message number in that chain.
    pub n: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk: Option<Chunk>,
}

impl PqHeader {
    /// Bytes bound into the message's associated data.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.epoch.to_be_bytes().to_vec();
        v.extend_from_slice(&self.n.to_be_bytes());
        match &self.chunk {
            None => v.push(0),
            Some(c) => {
                v.push(match c.kind {
                    ChunkKind::Ek => 1,
                    ChunkKind::Ct => 2,
                });
                v.extend_from_slice(&c.epoch.to_be_bytes());
                v.push(c.index);
                v.extend_from_slice(&(c.data.len() as u16).to_be_bytes());
                v.extend_from_slice(&c.data);
            }
        }
        v
    }
}

fn chunk_count(len: usize) -> usize {
    len.div_ceil(CHUNK_LEN)
}

fn chunk_range(len: usize, index: usize) -> std::ops::Range<usize> {
    index * CHUNK_LEN..(index * CHUNK_LEN + CHUNK_LEN).min(len)
}

/// An `ek` or `ct` being received in pieces.
#[derive(Clone, Serialize, Deserialize)]
struct Partial {
    len: usize,
    parts: Vec<Option<Vec<u8>>>,
}

impl Partial {
    fn new(len: usize) -> Self {
        Self { len, parts: vec![None; chunk_count(len)] }
    }

    fn add(&mut self, index: u8, data: &[u8]) -> Result<(), CryptoError> {
        let i = index as usize;
        if i >= self.parts.len() || data.len() != chunk_range(self.len, i).len() {
            return Err(CryptoError::BadChunk);
        }
        self.parts[i].get_or_insert_with(|| data.to_vec());
        Ok(())
    }

    fn complete(&self) -> Option<Vec<u8>> {
        self.parts.iter().try_fold(Vec::with_capacity(self.len), |mut all, p| {
            all.extend_from_slice(p.as_ref()?);
            Some(all)
        })
    }
}

fn next_chunk(kind: ChunkKind, epoch: u64, bytes: &[u8], next: &mut u8) -> Chunk {
    let i = *next as usize % chunk_count(bytes.len());
    *next = ((i + 1) % chunk_count(bytes.len())) as u8;
    Chunk { kind, epoch, index: i as u8, data: bytes[chunk_range(bytes.len(), i)].to_vec() }
}

/// Where we are in the KEM exchange that leads to epoch `epoch + 1`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum KemState {
    /// We're the ek-sender for the current epoch: sending `ek`, collecting `ct`.
    SendingEk {
        #[serde(with = "b64")]
        seed: Vec<u8>,
        #[serde(with = "b64")]
        ek: Vec<u8>,
        next: u8,
        ct: Partial,
    },
    /// The other side is the ek-sender for the current epoch: collecting `ek`.
    CollectingEk { ek: Partial },
    /// We encapsulated, so we already know the current epoch's secret, but we
    /// keep sending in the previous epoch, with `ct` chunks, until the other
    /// side shows it has the new secret too.
    SendingCt {
        #[serde(with = "b64")]
        ct: Vec<u8>,
        next: u8,
    },
}

impl KemState {
    fn fresh_ek() -> Self {
        let (seed, ek) = kem768::generate();
        Self::SendingEk { seed, ek, next: 0, ct: Partial::new(kem768::CIPHERTEXT_LEN) }
    }

    fn collecting() -> Self {
        Self::CollectingEk { ek: Partial::new(kem768::PUBLIC_LEN) }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RecvChain {
    epoch: u64,
    ck: Key32,
    n: u32,
}

#[derive(Clone, Serialize, Deserialize)]
struct SkippedKey {
    epoch: u64,
    n: u32,
    mk: Key32,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Spqr {
    initiator: bool,
    /// Newest epoch we know the secret of, and that secret.
    epoch: u64,
    secret: Key32,
    /// The epoch we send in: `epoch`, or `epoch - 1` while in `SendingCt`.
    send_epoch: u64,
    send_ck: Key32,
    ns: u32,
    recv: Vec<RecvChain>,
    skipped: Vec<SkippedKey>,
    kem: KemState,
}

fn chain_key(secret: &Key32, epoch: u64, from_initiator: bool) -> Key32 {
    let info = [CHAIN_INFO, &epoch.to_be_bytes(), &[from_initiator as u8]].concat();
    let mut ck = [0u8; 32];
    keys::hkdf(&[0u8; 32], secret, &info, &mut ck);
    ck
}

/// The initiator sends `ek` in even epochs, the responder in odd ones.
fn is_ek_sender(epoch: u64, initiator: bool) -> bool {
    epoch.is_multiple_of(2) == initiator
}

impl Spqr {
    /// Both sides start from the session's shared secret (from PQXDH).
    pub fn new(sk: &Key32, initiator: bool) -> Self {
        let mut secret = [0u8; 32];
        keys::hkdf(&[0u8; 32], sk, INIT_INFO, &mut secret);
        Self {
            initiator,
            epoch: 0,
            secret,
            send_epoch: 0,
            send_ck: chain_key(&secret, 0, initiator),
            ns: 0,
            recv: vec![RecvChain { epoch: 0, ck: chain_key(&secret, 0, !initiator), n: 0 }],
            skipped: Vec::new(),
            kem: if is_ek_sender(0, initiator) { KemState::fresh_ek() } else { KemState::collecting() },
        }
    }

    /// The newest epoch this side knows.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The SPQR header and key for the next message we send.
    pub fn next_send(&mut self) -> Result<(PqHeader, Key32), CryptoError> {
        let (ck, mk) = keys::kdf_ck(&self.send_ck);
        self.send_ck = ck;
        let n = self.ns;
        self.ns = n.checked_add(1).ok_or(CryptoError::TooManySkipped)?;
        let chunk = match &mut self.kem {
            KemState::SendingEk { ek, next, .. } => Some(next_chunk(ChunkKind::Ek, self.epoch, ek, next)),
            KemState::SendingCt { ct, next } => Some(next_chunk(ChunkKind::Ct, self.epoch - 1, ct, next)),
            KemState::CollectingEk { .. } => None,
        };
        Ok((PqHeader { epoch: self.send_epoch, n, chunk }, mk))
    }

    /// The SPQR key for a received message. Call on a copy of the state and
    /// keep it only if the message decrypts, then call [`Spqr::on_authenticated`].
    pub fn recv_key(&mut self, h: &PqHeader) -> Result<Key32, CryptoError> {
        if let Some(i) = self.skipped.iter().position(|k| k.epoch == h.epoch && k.n == h.n) {
            return Ok(self.skipped.remove(i).mk);
        }
        // An epoch we've never had (a forgery) or have dropped (very late).
        let chain = self.recv.iter_mut().find(|c| c.epoch == h.epoch).ok_or(CryptoError::OldMessage)?;
        if h.n < chain.n {
            return Err(CryptoError::OldMessage);
        }
        if h.n > chain.n.saturating_add(MAX_SKIP) {
            return Err(CryptoError::TooManySkipped);
        }
        while chain.n < h.n {
            let (ck, mk) = keys::kdf_ck(&chain.ck);
            self.skipped.push(SkippedKey { epoch: h.epoch, n: chain.n, mk });
            chain.ck = ck;
            chain.n += 1;
        }
        let (ck, mk) = keys::kdf_ck(&chain.ck);
        chain.ck = ck;
        chain.n = chain.n.checked_add(1).ok_or(CryptoError::TooManySkipped)?;
        if self.skipped.len() > MAX_STORED_SKIPPED {
            let excess = self.skipped.len() - MAX_STORED_SKIPPED;
            self.skipped.drain(..excess);
        }
        Ok(mk)
    }

    /// Acts on the header of a message that decrypted: an acknowledgement, a
    /// chunk, or both. May finish a KEM exchange and start a new epoch.
    pub fn on_authenticated(&mut self, h: &PqHeader) -> Result<(), CryptoError> {
        // They're sending in our newest epoch, so they have its secret: our
        // `ct` arrived. Start sending in it, as its ek-sender.
        if matches!(self.kem, KemState::SendingCt { .. }) && h.epoch == self.epoch {
            debug_assert!(is_ek_sender(self.epoch, self.initiator));
            self.start_sending_in_newest();
            self.kem = KemState::fresh_ek();
        }

        let Some(c) = &h.chunk else { return Ok(()) };
        let epoch = self.epoch;
        // Collect the chunk; if that completes the exchange, get (ss, ek, ct).
        let finished = match &mut self.kem {
            KemState::CollectingEk { ek } if c.kind == ChunkKind::Ek && c.epoch == epoch => {
                ek.add(c.index, &c.data)?;
                match ek.complete() {
                    Some(ek) => {
                        let (ct, ss) = kem768::encapsulate(&ek)?;
                        Some((ss, ek, ct, false))
                    }
                    None => None,
                }
            }
            KemState::SendingEk { seed, ek, ct, .. } if c.kind == ChunkKind::Ct && c.epoch == epoch => {
                ct.add(c.index, &c.data)?;
                match ct.complete() {
                    Some(ct) => Some((kem768::decapsulate(seed, &ct)?, ek.clone(), ct, true)),
                    None => None,
                }
            }
            // A repeat of a chunk we no longer need.
            _ => None,
        };
        let Some((ss, ek, ct, we_sent_ek)) = finished else { return Ok(()) };

        self.advance(&ss, &ek, &ct);
        if we_sent_ek {
            // They encapsulated, so they already know the new secret.
            self.start_sending_in_newest();
            self.kem = KemState::collecting();
        } else {
            self.kem = KemState::SendingCt { ct, next: 0 };
        }
        Ok(())
    }

    fn advance(&mut self, ss: &Key32, ek: &[u8], ct: &[u8]) {
        let epoch = self.epoch + 1;
        let info = [EPOCH_INFO, &epoch.to_be_bytes(), &keys::sha256(&[ek, ct].concat())].concat();
        let mut secret = [0u8; 32];
        keys::hkdf(&self.secret, ss, &info, &mut secret);
        self.epoch = epoch;
        self.secret = secret;
        self.recv.push(RecvChain { epoch, ck: chain_key(&secret, epoch, !self.initiator), n: 0 });
        if self.recv.len() > MAX_RECV_EPOCHS {
            self.recv.remove(0);
        }
    }

    fn start_sending_in_newest(&mut self) {
        self.send_epoch = self.epoch;
        self.send_ck = chain_key(&self.secret, self.epoch, self.initiator);
        self.ns = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Spqr, Spqr) {
        let sk: Key32 = keys::random_bytes();
        (Spqr::new(&sk, true), Spqr::new(&sk, false))
    }

    /// Sends one message and delivers it; checks both sides got the same key.
    fn deliver(from: &mut Spqr, to: &mut Spqr) -> PqHeader {
        let (h, mk) = from.next_send().unwrap();
        assert_eq!(to.recv_key(&h).unwrap(), mk);
        to.on_authenticated(&h).unwrap();
        h
    }

    #[test]
    fn conversation_moves_through_epochs() {
        let (mut a, mut b) = pair();
        for _ in 0..40 {
            deliver(&mut a, &mut b);
            deliver(&mut b, &mut a);
        }
        // Each epoch needs about five chunks one way, then five back.
        assert!(a.epoch() >= 4, "only reached epoch {}", a.epoch());
        assert!(a.epoch().abs_diff(b.epoch()) <= 1);
    }

    #[test]
    fn chunks_are_small() {
        let (mut a, mut b) = pair();
        for _ in 0..30 {
            let h = deliver(&mut a, &mut b);
            assert!(h.chunk.is_none_or(|c| c.data.len() <= CHUNK_LEN));
            deliver(&mut b, &mut a);
        }
    }

    #[test]
    fn one_way_traffic_still_decrypts() {
        // With no replies the exchange can't finish, but nothing breaks.
        // Bob has encapsulated (so he knows epoch 1); Alice is still waiting.
        let (mut a, mut b) = pair();
        for _ in 0..50 {
            deliver(&mut a, &mut b);
        }
        assert_eq!((a.epoch(), b.epoch()), (0, 1));
    }

    #[test]
    fn survives_loss_and_reordering() {
        let (mut a, mut b) = pair();
        let mut late = Vec::new();
        for round in 0..60u32 {
            // Lose every fourth message Alice sends, hold back every third.
            let (h, mk) = a.next_send().unwrap();
            if round % 4 == 0 {
                // lost
            } else if round % 3 == 0 {
                late.push((h, mk));
            } else {
                assert_eq!(b.recv_key(&h).unwrap(), mk);
                b.on_authenticated(&h).unwrap();
            }
            deliver(&mut b, &mut a);
            if round % 10 == 9 {
                for (h, mk) in late.drain(..).rev() {
                    assert_eq!(b.recv_key(&h).unwrap(), mk);
                    b.on_authenticated(&h).unwrap();
                }
            }
        }
        assert!(a.epoch() >= 3, "only reached epoch {}", a.epoch());
    }

    #[test]
    fn stolen_state_stops_working_after_new_epochs() {
        // An attacker copies Bob's whole SPQR state, then sees every later
        // message (a quantum attacker gets the Double Ratchet half for free).
        let (mut a, mut b) = pair();
        for _ in 0..12 {
            deliver(&mut a, &mut b);
            deliver(&mut b, &mut a);
        }
        let mut stolen = b.clone();
        let stolen_at = b.epoch();

        let mut locked_out = false;
        for _ in 0..40 {
            let (h, mk) = a.next_send().unwrap();
            assert_eq!(b.recv_key(&h).unwrap(), mk);
            b.on_authenticated(&h).unwrap();
            // The attacker follows along with the same header.
            let follows = stolen.recv_key(&h).is_ok_and(|k| k == mk);
            if follows {
                stolen.on_authenticated(&h).unwrap();
            } else {
                locked_out = true;
            }
            deliver(&mut b, &mut a);
        }
        assert!(locked_out, "attacker could still read Alice's messages");
        assert!(b.epoch() >= stolen_at + 2);
        // And it stays locked out.
        let (h, mk) = a.next_send().unwrap();
        assert_ne!(stolen.recv_key(&h).ok(), Some(mk));
    }

    #[test]
    fn forged_epoch_is_rejected() {
        let (mut a, mut b) = pair();
        let (mut h, _) = a.next_send().unwrap();
        h.epoch = 7;
        assert_eq!(b.recv_key(&h), Err(CryptoError::OldMessage));
    }

    #[test]
    fn malformed_chunk_is_rejected() {
        let (mut a, mut b) = pair();
        let (mut h, _) = a.next_send().unwrap();
        h.chunk.as_mut().unwrap().data.pop();
        assert_eq!(b.on_authenticated(&h), Err(CryptoError::BadChunk));
        h.chunk.as_mut().unwrap().index = 200;
        assert_eq!(b.on_authenticated(&h), Err(CryptoError::BadChunk));
    }

    #[test]
    fn state_round_trips_through_json() {
        let (mut a, mut b) = pair();
        for _ in 0..7 {
            deliver(&mut a, &mut b);
            deliver(&mut b, &mut a);
        }
        let mut b: Spqr = serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
        for _ in 0..20 {
            deliver(&mut a, &mut b);
            deliver(&mut b, &mut a);
        }
        assert!(b.epoch() >= 3);
    }
}
