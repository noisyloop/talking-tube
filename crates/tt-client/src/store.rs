//! Everything the client remembers, saved as one JSON file.
//!
//! Research shortcut: the file is **not encrypted**. It holds private keys
//! and message history, so it's written with owner-only permissions on Unix.
//! A real client would encrypt it with a key from the OS keychain.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use tt_core::{ChannelId, CommunityId, CommunityState, DeviceKey, History};
use tt_crypto::{DeviceIdentity, KemPreKey, OneTimePreKey, OwnSenderKey, PeerSenderKey, Session, SignedPreKey};

/// Creates `dir` (and parents) readable only by the owner (0700 on Unix).
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[derive(Serialize, Deserialize)]
pub struct Store {
    pub identity: DeviceIdentity,
    pub display_name: String,
    pub spk: SignedPreKey,
    pub opks: BTreeMap<u32, OneTimePreKey>,
    pub next_opk_id: u32,
    /// One-time prekeys with an id below this have been uploaded.
    pub published_opk_id: u32,
    /// ML-KEM prekey the relay hands out when the one-time ones run out.
    pub last_resort_pqpk: KemPreKey,
    /// One-time ML-KEM prekeys. Their ids never collide with the last-resort
    /// key's: all KEM prekey ids come from `next_pq_id`.
    pub pq_opks: BTreeMap<u32, KemPreKey>,
    pub next_pq_id: u32,
    /// One-time KEM prekeys with an id below this have been uploaded.
    pub published_pq_id: u32,
    /// Several sessions per peer can exist (both sides started one at once);
    /// the first is the one we send with.
    pub sessions: BTreeMap<DeviceKey, Vec<Session>>,
    pub contacts: BTreeMap<DeviceKey, Contact>,
    pub dms: BTreeMap<DeviceKey, Conversation>,
    pub communities: BTreeMap<CommunityId, LocalCommunity>,
    pub pending_joins: BTreeMap<CommunityId, PendingJoin>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Contact {
    /// Our own label for them.
    pub alias: Option<String>,
    pub verified: bool,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Conversation {
    pub history: History,
    pub timer_secs: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct LocalCommunity {
    pub state: CommunityState,
    /// Last relay sequence number we've processed.
    pub cursor: u64,
    pub my_key: OwnSenderKey,
    /// generation -> key, per member (including us).
    pub peer_keys: BTreeMap<DeviceKey, BTreeMap<u32, PeerSenderKey>>,
    pub channels: BTreeMap<ChannelId, History>,
    pub invites: BTreeMap<String, InviteRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteRecord {
    pub expires_at: u64,
    pub uses_left: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingJoin {
    pub inviter: DeviceKey,
    pub name_hint: String,
}

impl Store {
    pub fn new(display_name: &str) -> Self {
        let identity = DeviceIdentity::generate();
        let spk = identity.generate_spk(1);
        let last_resort_pqpk = identity.generate_kem_prekey(1);
        Self {
            identity,
            display_name: display_name.to_string(),
            spk,
            opks: BTreeMap::new(),
            next_opk_id: 1,
            published_opk_id: 1,
            last_resort_pqpk,
            pq_opks: BTreeMap::new(),
            next_pq_id: 2,
            published_pq_id: 2,
            sessions: BTreeMap::new(),
            contacts: BTreeMap::new(),
            dms: BTreeMap::new(),
            communities: BTreeMap::new(),
            pending_joins: BTreeMap::new(),
        }
    }

    pub fn me(&self) -> DeviceKey {
        self.identity.device_key()
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let mut value: serde_json::Value = serde_json::from_slice(&data).context("parsing store")?;
        upgrade_to_pqxdh(&mut value)?;
        drop_pre_spqr_sessions(&mut value);
        serde_json::from_value(value).context("parsing store")
    }

    /// Writes to a temp file and renames, so a crash can't leave half a file.
    ///
    /// The temp file is *created* owner-only (0600). Setting permissions after
    /// writing would leave a moment where other users could read the keys.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        use std::io::Write;
        let tmp = path.with_extension("tmp");
        // A leftover temp file might have looser permissions; start fresh.
        let _ = std::fs::remove_file(&tmp);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(&serde_json::to_vec(self)?)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Stores written before PQXDH have no KEM prekeys: add them. Sessions still
/// waiting for a first reply carry an X3DH handshake no PQXDH peer accepts,
/// so drop that; those peers will need to message us (or we them) afresh.
fn upgrade_to_pqxdh(store: &mut serde_json::Value) -> anyhow::Result<()> {
    use serde_json::{json, Value};
    let Some(obj) = store.as_object_mut() else { return Ok(()) };
    if obj.contains_key("last_resort_pqpk") {
        return Ok(());
    }
    let identity: DeviceIdentity =
        serde_json::from_value(obj.get("identity").cloned().unwrap_or(Value::Null)).context("parsing store")?;
    obj.insert("last_resort_pqpk".into(), serde_json::to_value(identity.generate_kem_prekey(1))?);
    obj.insert("pq_opks".into(), json!({}));
    obj.insert("next_pq_id".into(), json!(2));
    obj.insert("published_pq_id".into(), json!(2));
    if let Some(sessions) = obj.get_mut("sessions").and_then(Value::as_object_mut) {
        for session in sessions.values_mut().filter_map(Value::as_array_mut).flatten() {
            if let Some(s) = session.as_object_mut() {
                s.insert("pending_init".into(), Value::Null);
            }
        }
    }
    Ok(())
}

/// Sessions from before SPQR have no post-quantum ratchet, and their messages
/// have headers a current peer can't read. Drop them: the next DM to that
/// peer fetches fresh prekeys and starts a new session.
fn drop_pre_spqr_sessions(store: &mut serde_json::Value) {
    let Some(sessions) = store.get_mut("sessions").and_then(serde_json::Value::as_object_mut) else { return };
    for list in sessions.values_mut().filter_map(serde_json::Value::as_array_mut) {
        list.retain(|s| s.get("ratchet").and_then(|r| r.get("pq")).is_some());
    }
}

#[cfg(test)]
mod upgrade_tests {
    use super::*;

    #[test]
    fn pre_spqr_sessions_are_dropped() {
        let mut v = serde_json::json!({
            "sessions": { "k": [ { "ratchet": { "rk": [] } }, { "ratchet": { "pq": {} } } ] }
        });
        drop_pre_spqr_sessions(&mut v);
        assert_eq!(v["sessions"]["k"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn pre_pqxdh_store_gets_kem_prekeys() {
        let mut old = serde_json::to_value(Store::new("old")).unwrap();
        let o = old.as_object_mut().unwrap();
        for k in ["last_resort_pqpk", "pq_opks", "next_pq_id", "published_pq_id"] {
            o.remove(k);
        }
        upgrade_to_pqxdh(&mut old).unwrap();
        let store: Store = serde_json::from_value(old).unwrap();
        assert_eq!(store.last_resort_pqpk.public.id, 1);
        assert_eq!(store.next_pq_id, 2);
        store.last_resort_pqpk.public.verify(&store.me()).unwrap();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn store_and_folder_are_owner_only() {
        let dir = std::env::temp_dir().join(format!("tt-store-test-{}", tt_core::MessageId::random()));
        create_private_dir(&dir).unwrap();
        let path = dir.join("store.json");
        // A stale world-readable temp file must not keep its permissions.
        std::fs::write(path.with_extension("tmp"), b"old").unwrap();
        std::fs::set_permissions(path.with_extension("tmp"), std::fs::Permissions::from_mode(0o644)).unwrap();
        Store::new("t").save(&path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o700);
        assert!(Store::load(&path).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
