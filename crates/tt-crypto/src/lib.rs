//! Encryption for Talking Tube.
//!
//! * **DMs** use the Signal protocol, implemented from Signal's public specs
//!   and ported from Shadow:
//!   [`pqxdh`] sets up a shared secret with someone who may be offline (X3DH
//!   plus an ML-KEM step, so recorded traffic stays safe from future quantum
//!   computers), and the
//!   [`ratchet`] (Double Ratchet) gives every message a fresh key, mixed with
//!   one from [`spqr`], a post-quantum ratchet that heals the session with
//!   fresh ML-KEM secrets.
//!   [`session::Session`] ties the two together.
//! * **Channels** use [`sender_keys`]: each member has one key chain per
//!   community, delivered to the others over DM sessions, so a message is
//!   encrypted once no matter how many people are in the channel.
//!
//! Primitives: X25519, ML-KEM-1024, ML-KEM-768, Ed25519, HKDF-SHA256, HMAC-SHA256, AES-256-GCM.
//!
//! This is research code. It has not been audited. Don't protect anything real with it.

pub mod error;
pub mod identity;
pub mod keys;
pub mod padding;
pub mod ratchet;
pub mod safety;
pub mod sender_keys;
pub mod session;
pub mod spqr;
pub mod pqxdh;

pub use error::CryptoError;
pub use identity::{DeviceIdentity, IdentityCert, KemPreKey, OneTimePreKey, PreKeyBundle, SignedPreKey};
pub use sender_keys::{OwnSenderKey, PeerSenderKey, SenderKeyDistribution, SenderKeyMessage};
pub use session::{DmCiphertext, Session};
