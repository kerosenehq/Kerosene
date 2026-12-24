//! Kerosene in the browser: the core of the key worker.
//!
//! One [`Core`] lives in one worker's WebAssembly memory and is the only
//! place a browser holds keys (FORMAT.md 11). It unlocks, keeps the checked
//! tree, seals uploads, opens downloads and builds ZIP archives. What leaves
//! it is ciphertext, wrapped file keys, `K_auth` and `K_server` (which the
//! server receives anyway) and the plaintext the user asked to see; the
//! master key, `K_wrap`, `K_meta`, `K_name`, the state keys and file keys
//! never become JavaScript values.

#![warn(missing_docs)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use js_sys::Uint8Array;
use kerosene_client::{
    Entry, NewFile, OnConflict, Prepared, Tree, apply_drop_upload_to_edit, feed, media, mime,
    open_drop_items, open_drop_items_with_roster, photos, search, time, tree_has_blob, verify_drop_blob_head,
};
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    BLOB_HEADER_LEN, BackupManifest, BlobDecryptor, BlobEncryptor, BlobId, CHUNK_SIZE, Ciphertext, DeviceId,
    DeviceRole, DeviceRoster, DropUpload, FileKey, HwFactorParams, KdfParams, LogEntry, LogEvent, NodeId,
    Password, PasswordKeys, PublicParams, RecoveryKey, RosterDigest, VaultHeader, VaultKeys, blob_file_len,
    create_vault, hash_blob_list,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

#[cfg(feature = "selftest")]
pub mod selftest;

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

fn js<E: core::fmt::Display>(e: E) -> JsError {
    JsError::new(&e.to_string())
}

/// A JavaScript number that must be a whole, non-negative, exactly
/// representable integer (below 2^53).
fn whole(n: f64) -> Result<u64, JsError> {
    if n.fract() == 0.0 && (0.0..9_007_199_254_740_992.0).contains(&n) {
        Ok(n as u64)
    } else {
        Err(JsError::new("expected a whole number below 2^53"))
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn node_id(s: &str) -> Result<NodeId, JsError> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return Err(JsError::new("bad node ID"));
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| JsError::new("bad node ID"))?;
    }
    Ok(NodeId::from_bytes(out))
}

/// An optional node ID: empty for none.
fn opt_node_id(s: &str) -> Result<Option<NodeId>, JsError> {
    if s.is_empty() {
        Ok(None)
    } else {
        node_id(s).map(Some)
    }
}

/// An upload lands as a new file in `parent`, or (with `replace`) as new
/// content for that live file of the same name there.
fn place_upload(
    e: &mut kerosene_client::Edit<'_>,
    parent: &NodeId,
    name: &str,
    f: NewFile,
    replace: Option<NodeId>,
) -> kerosene_client::Result<(NodeId, String)> {
    match replace {
        Some(id) => {
            let same = e
                .record(&id)
                .is_some_and(|r| r.parent.as_ref() == Some(parent) && r.name.as_deref() == Some(name));
            if !same {
                return Err(kerosene_client::Error::NotFound);
            }
            e.replace_file_content(&id, f)?;
            Ok((id, name.to_owned()))
        }
        None => e.add_file(parent, name, f, OnConflict::Rename),
    }
}

fn ids(json: &str) -> Result<Vec<NodeId>, JsError> {
    let v: Vec<String> = serde_json::from_str(json).map_err(js)?;
    v.iter().map(|s| node_id(s)).collect()
}

/// A node as the file list shows it.
fn node_json(id: &NodeId, e: &Entry) -> Value {
    let r = &e.record;
    let mut v = json!({
        "id": hex(id.as_bytes()),
        "name": e.name(),
        "kind": if e.is_folder() { "folder" } else { "file" },
        "size": r.size.unwrap_or(0),
        "modified": r.modified,
    });
    if !e.is_folder() {
        v["mime"] = json!(mime::guess(e.name()));
    }
    if let Some((at, _)) = r.trashed {
        v["trashed"] = json!(at);
    }
    if let Some(h) = &r.thumbhash {
        v["hash"] = json!(B64.encode(h));
    }
    if r.thumb.is_some() {
        v["thumb"] = json!(true);
    }
    v
}

fn place(t: &Tree, id: &NodeId) -> Value {
    let mut v = json!({ "id": hex(id.as_bytes()), "name": t.get(id).map_or("", |e| e.name()) });
    if *id == t.files_root() {
        v["root"] = json!("files");
    } else if *id == t.photos_root() {
        v["root"] = json!("photos");
    }
    v
}

fn path(t: &Tree, id: &NodeId) -> Vec<Value> {
    let mut out = Vec::new();
    let mut cur = t.get(id).and_then(|e| e.record.parent);
    while let Some(p) = cur {
        out.push(place(t, &p));
        cur = t.get(&p).and_then(|e| e.record.parent);
        if out.len() > t.len() {
            break;
        }
    }
    out.reverse();
    out
}

/// The key worker's core. See the crate documentation.
#[wasm_bindgen]
pub struct Core {
    pending_password: Option<PasswordKeys>,
    pending_recovery: Option<RecoveryKey>,
    /// The current password's keys during a password change.
    pending_change: Option<PasswordKeys>,
    keys: Option<VaultKeys>,
    kdf: Option<KdfParams>,
    tree: Option<Tree>,
    pending: Option<Prepared>,
    /// Folded names for search, rebuilt after each change.
    folded: Option<Vec<(NodeId, String)>>,
    /// Signing epoch from slot type 8 (defaults to 1).
    vault_sign_epoch: u32,
    /// Roster digest from the header seen at unlock, if any.
    roster_digest: Option<RosterDigest>,
    /// The digest of a roster written by `revoke_device`, until committed.
    pending_roster: Option<RosterDigest>,
    /// Enrolled device names keyed by 16-byte device ID, for the Activity view.
    device_names: std::collections::HashMap<[u8; 16], String>,
    /// Verified device roster (opened from `vault.roster` under `roster_digest`),
    /// used to verify kind-2 locked drop uploads (FORMAT.md section 16.5).
    roster: Option<DeviceRoster>,
    /// Verified pending kind-2 drop uploads awaiting blob-head check & Photos write.
    /// Held inside WASM memory so file keys never cross into JavaScript.
    pending_uploads: std::collections::HashMap<BlobId, DropUpload>,
}

impl Default for Core {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl Core {
    /// A locked core.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Core {
        Core {
            pending_password: None,
            pending_recovery: None,
            pending_change: None,
            keys: None,
            kdf: None,
            tree: None,
            pending: None,
            folded: None,
            vault_sign_epoch: 1,
            roster_digest: None,
            pending_roster: None,
            device_names: std::collections::HashMap::new(),
            roster: None,
            pending_uploads: std::collections::HashMap::new(),
        }
    }

    fn keys(&self) -> Result<&VaultKeys, JsError> {
        self.keys.as_ref().ok_or_else(|| JsError::new("locked"))
    }

    fn tree(&self) -> Result<&Tree, JsError> {
        self.tree
            .as_ref()
            .ok_or_else(|| JsError::new("records not loaded"))
    }

    /// True once keys are held.
    #[wasm_bindgen(getter)]
    pub fn unlocked(&self) -> bool {
        self.keys.is_some()
    }

    /// Wipes every key and the tree.
    pub fn lock(&mut self) {
        *self = Core::new();
    }

    // -----------------------------------------------------------------------
    // Unlock (FORMAT.md 11.3, 11.4, 11.10)

    /// Step 1 with the password: checks the public parameters against the
    /// floor and the highest cost this browser has seen for the vault
    /// (`pinned_m`, `pinned_t`; 0 for none), runs Argon2id once and returns
    /// `K_auth` to send. The slot key stays here.
    pub fn begin_unlock(
        &mut self,
        params: &[u8],
        password: &str,
        pinned_m: u32,
        pinned_t: u32,
    ) -> Result<Uint8Array, JsError> {
        let p = PublicParams::from_bytes(params).map_err(js)?;
        let pinned = (pinned_m > 0)
            .then(|| KdfParams::read(pinned_m, pinned_t.max(1), 1))
            .transpose()
            .map_err(js)?;
        p.check_floor(pinned).map_err(js)?;
        let pk = p.derive(&Password::new(password).map_err(js)?).map_err(js)?;
        let auth = Uint8Array::from(pk.auth_key().map_err(js)?.as_slice());
        self.pending_password = Some(pk);
        self.pending_recovery = None;
        self.kdf = Some(p.kdf());
        Ok(auth)
    }

    /// Step 1 with the password + 32-byte WebAuthn PRF hardware secret
    /// (`FORMAT.md` 14).
    pub fn begin_unlock_hw(
        &mut self,
        params: &[u8],
        password: &str,
        hw_secret: &[u8],
        pinned_m: u32,
        pinned_t: u32,
    ) -> Result<Uint8Array, JsError> {
        let hw: [u8; 32] = hw_secret
            .try_into()
            .map_err(|_| JsError::new("hardware secret must be 32 bytes"))?;
        let p = PublicParams::from_bytes(params).map_err(js)?;
        let pinned = (pinned_m > 0)
            .then(|| KdfParams::read(pinned_m, pinned_t.max(1), 1))
            .transpose()
            .map_err(js)?;
        p.check_floor(pinned).map_err(js)?;
        let pk = p
            .derive_with_hw(&Password::new(password).map_err(js)?, &hw)
            .map_err(js)?;
        let auth = Uint8Array::from(pk.auth_key().map_err(js)?.as_slice());
        self.pending_password = Some(pk);
        self.pending_recovery = None;
        self.kdf = Some(p.kdf());
        Ok(auth)
    }

    /// Step 1 with the recovery phrase: returns `K_auth_rc` to send.
    pub fn begin_recovery(&mut self, vault_id: &[u8], phrase: &str) -> Result<Uint8Array, JsError> {
        let vault_id: [u8; 16] = vault_id
            .try_into()
            .map_err(|_| JsError::new("vault ID must be 16 bytes"))?;
        let rk = RecoveryKey::from_phrase(phrase).map_err(js)?;
        let auth = Uint8Array::from(rk.auth_key(&vault_id).map_err(js)?.as_slice());
        self.pending_recovery = Some(rk);
        self.pending_password = None;
        Ok(auth)
    }

    /// Step 2: opens the header the server returned after the proof (its
    /// MAC is checked) and returns `K_server` to send.
    pub fn finish_unlock(&mut self, header: &[u8]) -> Result<Uint8Array, JsError> {
        let h = VaultHeader::parse(header).map_err(js)?;
        // After a proof the server accepted, a header that does not
        // authenticate (MAC, or a slot 7 that is not this vault's drop key)
        // is a server that lies.
        let tampered = |e: kerosene_crypto::Error| match e {
            kerosene_crypto::Error::HeaderTampered => {
                JsError::new("the server's vault header failed a check")
            }
            e => js(e),
        };
        let keys = match (self.pending_password.take(), self.pending_recovery.take()) {
            (Some(pk), _) => h.unlock_with_password_keys(&pk).map_err(tampered)?,
            (None, Some(rk)) => h.unlock_with_recovery(&rk).map_err(tampered)?,
            _ => return Err(JsError::new("unlock not started")),
        };
        if let Some(p) = h.public_params() {
            self.kdf = Some(p.kdf());
        }
        self.vault_sign_epoch = h.vault_sign_key().map_or(1, |vk| vk.epoch);
        self.roster_digest = h.roster_digest();
        let server = Uint8Array::from(keys.server_key().map_err(js)?.as_slice());
        self.keys = Some(keys);
        Ok(server)
    }

    /// Opens the sealed device roster (`vault.roster`) and caches it (plus
    /// device names for the Activity view and uploader keys for section 16.5 ingest).
    pub fn load_roster(&mut self, roster_bytes: &[u8]) -> Result<(), JsError> {
        let Some(digest) = self.roster_digest else {
            return Ok(());
        };
        let roster = self.keys()?.open_roster(roster_bytes, &digest).map_err(js)?;
        self.device_names.clear();
        for entry in &roster.entries {
            self.device_names
                .insert(*entry.public.device_id.as_bytes(), entry.name.clone());
        }
        self.roster = Some(roster);
        Ok(())
    }

    /// The roster name of a device (32 hex), if the roster is loaded.
    pub fn device_name(&self, device_id: &str) -> Option<String> {
        let id = kerosene_crypto::DeviceId::from_hex(device_id).ok()?;
        self.device_names.get(id.as_bytes()).cloned()
    }

    /// After the roster write from [`Core::revoke_device`] landed: adopts its
    /// roster digest and reloads device names from the new sealed roster.
    pub fn commit_roster(&mut self, roster: &[u8]) -> Result<(), JsError> {
        let digest = self
            .pending_roster
            .take()
            .ok_or_else(|| JsError::new("no roster change pending"))?;
        self.roster_digest = Some(digest);
        self.load_roster(roster)
    }

    /// Revokes a device (FORMAT.md 13.5), after `begin_password_change`:
    /// checks the server's current `header` opens with the pending password
    /// keys to this vault, removes the device from the sealed `roster` and
    /// its unlock slot, and returns `{header, roster, auth, removed}` for
    /// `PUT /api/devices/roster` (`auth` = the public unlock-auth mirror).
    pub fn revoke_device(
        &mut self,
        header: &[u8],
        roster: &[u8],
        device_id: &str,
    ) -> Result<String, JsError> {
        let pk = self
            .pending_change
            .as_ref()
            .ok_or_else(|| JsError::new("password change not started"))?;
        let keys = self.keys()?;
        let id = kerosene_crypto::DeviceId::from_hex(device_id).map_err(js)?;
        let mut h = VaultHeader::parse(header).map_err(js)?;
        let opened = h
            .unlock_with_password_keys(pk)
            .map_err(|_| JsError::new("the server's header failed a check"))?;
        if opened.server_key().map_err(js)?.as_slice() != keys.server_key().map_err(js)?.as_slice() {
            return Err(JsError::new("the server's header failed a check"));
        }
        let digest = h
            .roster_digest()
            .ok_or_else(|| JsError::new("no devices enrolled"))?;
        let mut r = keys.open_roster(roster, &digest).map_err(js)?;
        if !r.remove(&id) {
            return Ok(json!({ "removed": false }).to_string());
        }
        r.version = r
            .version
            .checked_add(1)
            .ok_or_else(|| JsError::new("roster version overflow"))?;
        let (sealed, new_digest) = keys.seal_roster(&mut rng(), &r).map_err(js)?;
        h.remove_device_slot(keys, &id).map_err(js)?;
        h.set_roster_digest(keys, new_digest).map_err(js)?;
        self.pending_roster = Some(new_digest);
        let auth: Vec<Value> = r
            .entries
            .iter()
            .filter(|e| e.can_unlock || e.role == DeviceRole::Uploader)
            .map(|e| {
                json!({
                    "device_id": e.public.device_id.to_string(),
                    "role": e.role as u8,
                    "pk_ed": B64.encode(e.public.pk_ed),
                    "pk_mldsa": B64.encode(&e.public.pk_mldsa[..]),
                })
            })
            .collect();
        Ok(json!({
            "removed": true,
            "header": B64.encode(h.to_bytes().as_bytes()),
            "roster": B64.encode(sealed.as_bytes()),
            "auth": auth,
        })
        .to_string())
    }

    /// The Argon2id cost to remember for this vault: `[m_cost, t_cost]`.
    pub fn kdf_cost(&self) -> Vec<u32> {
        self.kdf.map_or(vec![0, 0], |k| vec![k.m_cost_kib(), k.t_cost()])
    }

    /// The vault ID, hex.
    pub fn vault_id(&self) -> Result<String, JsError> {
        Ok(hex(self.keys()?.vault_id()))
    }

    /// Seals the master key under the session secret: the reload bundle
    /// for `sessionStorage`. The caller wipes `secret` afterwards.
    pub fn seal_session(&self, secret: &[u8]) -> Result<Uint8Array, JsError> {
        let b = self.keys()?.seal_session(&mut rng(), secret).map_err(js)?;
        Ok(Uint8Array::from(b.as_bytes()))
    }

    /// Reopens the keys from a reload bundle and the session secret.
    pub fn open_session(&mut self, secret: &[u8], bundle: &[u8]) -> Result<(), JsError> {
        self.keys = Some(VaultKeys::open_session(secret, bundle).map_err(js)?);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Changing the password (FORMAT.md 4.3, 11.3): the browser builds the
    // new header; the server only checks the proof and stores it.

    /// Step 1: `K_auth` of the current password, to prove it for the
    /// current header. Argon2id runs once; its keys stay here.
    pub fn begin_password_change(&mut self, params: &[u8], current: &str) -> Result<Uint8Array, JsError> {
        let keys = self.keys()?;
        let p = PublicParams::from_bytes(params).map_err(js)?;
        if p.vault_id() != keys.vault_id() {
            return Err(JsError::new("these parameters belong to another vault"));
        }
        p.check_floor(self.kdf).map_err(js)?;
        let pk = p.derive(&Password::new(current).map_err(js)?).map_err(js)?;
        let auth = Uint8Array::from(pk.auth_key().map_err(js)?.as_slice());
        self.pending_change = Some(pk);
        Ok(auth)
    }

    /// Step 1 when hardware 2FA is active: proves the current password mixed
    /// with the current 32-byte WebAuthn PRF secret (`FORMAT.md` 14).
    pub fn begin_password_change_hw(
        &mut self,
        params: &[u8],
        current: &str,
        hw_secret: &[u8],
    ) -> Result<Uint8Array, JsError> {
        let hw: [u8; 32] = hw_secret
            .try_into()
            .map_err(|_| JsError::new("hardware secret must be 32 bytes"))?;
        let keys = self.keys()?;
        let p = PublicParams::from_bytes(params).map_err(js)?;
        if p.vault_id() != keys.vault_id() {
            return Err(JsError::new("these parameters belong to another vault"));
        }
        p.check_floor(self.kdf).map_err(js)?;
        let pk = p
            .derive_with_hw(&Password::new(current).map_err(js)?, &hw)
            .map_err(js)?;
        let auth = Uint8Array::from(pk.auth_key().map_err(js)?.as_slice());
        self.pending_change = Some(pk);
        Ok(auth)
    }

    /// Step 2: the header the server returned for that proof must open with
    /// the current password to the keys held here (so its MAC holds and it
    /// is this vault's, not one a server made up); the new password replaces
    /// the old in it, at the same Argon2id cost (and clears any hardware 2FA
    /// slot). Returns the header to send. Does not consume the pending proof
    /// so the caller can retry once on 409; call [`Self::clear_pending_change`]
    /// in a `finally` block.
    pub fn finish_password_change(
        &mut self,
        header: &[u8],
        new_password: &str,
    ) -> Result<Uint8Array, JsError> {
        let pk = self
            .pending_change
            .as_ref()
            .ok_or_else(|| JsError::new("password change not started"))?;
        let keys = self.keys()?;
        let mut h = VaultHeader::parse(header).map_err(js)?;
        let opened = h
            .unlock_with_password_keys(pk)
            .map_err(|_| JsError::new("the server's header failed a check"))?;
        if opened.server_key().map_err(js)?.as_slice() != keys.server_key().map_err(js)?.as_slice() {
            return Err(JsError::new("the server's header failed a check"));
        }
        let params = h
            .public_params()
            .ok_or_else(|| JsError::new("the header has no password slot"))?
            .kdf();
        let new = Password::new(new_password).map_err(js)?;
        h.change_password(&mut rng(), keys, &new, params).map_err(js)?;
        Ok(Uint8Array::from(h.to_bytes().as_bytes()))
    }

    /// Step 2 with hardware 2FA (`FORMAT.md` 14): checks the server's header
    /// against the current credentials, then installs/updates slot type 6 and
    /// re-wraps the password slot under `new_password` mixed with `new_hw_secret`.
    pub fn finish_password_change_with_hw(
        &mut self,
        header: &[u8],
        new_password: &str,
        prf_salt: &[u8],
        cred_id: &[u8],
        rp_id: &str,
        new_hw_secret: &[u8],
    ) -> Result<Uint8Array, JsError> {
        let salt: [u8; 32] = prf_salt
            .try_into()
            .map_err(|_| JsError::new("prf_salt must be 32 bytes"))?;
        let hw: [u8; 32] = new_hw_secret
            .try_into()
            .map_err(|_| JsError::new("hardware secret must be 32 bytes"))?;
        let pk = self
            .pending_change
            .as_ref()
            .ok_or_else(|| JsError::new("password change not started"))?;
        let keys = self.keys()?;
        let mut h = VaultHeader::parse(header).map_err(js)?;
        let opened = h
            .unlock_with_password_keys(pk)
            .map_err(|_| JsError::new("the server's header failed a check"))?;
        if opened.server_key().map_err(js)?.as_slice() != keys.server_key().map_err(js)?.as_slice() {
            return Err(JsError::new("the server's header failed a check"));
        }
        let params = h
            .public_params()
            .ok_or_else(|| JsError::new("the header has no password slot"))?
            .kdf();
        let new = Password::new(new_password).map_err(js)?;
        let hw_params = HwFactorParams {
            prf_salt: salt,
            cred_id: cred_id.to_vec(),
            rp_id: if rp_id.is_empty() {
                None
            } else {
                Some(rp_id.to_owned())
            },
        };
        h.change_password_with_hw(&mut rng(), keys, &new, params, &hw_params, &hw)
            .map_err(js)?;
        Ok(Uint8Array::from(h.to_bytes().as_bytes()))
    }

    /// Step 2 of recovery phrase rotation (FORMAT.md 11.3): checks the server's
    /// header opens with the pending password proof to the keys held here,
    /// replaces the recovery slot and its type-3 verifier, and returns a JS
    /// object `{ header: Uint8Array, words: string[] }` where `words` has the
    /// 24 words copied out of a wiped `SecretBuf`.
    pub fn rotate_recovery(&mut self, header: &[u8]) -> Result<JsValue, JsError> {
        let pk = self
            .pending_change
            .as_ref()
            .ok_or_else(|| JsError::new("password change not started"))?;
        let keys = self.keys()?;
        let mut h = VaultHeader::parse(header).map_err(js)?;
        let opened = h
            .unlock_with_password_keys(pk)
            .map_err(|_| JsError::new("the server's header failed a check"))?;
        if opened.server_key().map_err(js)?.as_slice() != keys.server_key().map_err(js)?.as_slice() {
            return Err(JsError::new("the server's header failed a check"));
        }
        let recovery = h.rotate_recovery(&mut rng(), keys).map_err(js)?;
        let phrase = recovery.phrase().map_err(js)?;
        let words = js_sys::Array::new_with_length(24);
        let mut word_buf = SecretBuf::new(32).map_err(js)?;
        for (i, w) in phrase.words().enumerate() {
            word_buf.resize(0).map_err(js)?;
            word_buf.extend_from_slice(w.as_bytes()).map_err(js)?;
            let s = core::str::from_utf8(word_buf.as_slice()).map_err(js)?;
            words.set(i as u32, JsValue::from_str(s));
        }
        drop(word_buf);
        let out = js_sys::Object::new();
        js_sys::Reflect::set(
            &out,
            &JsValue::from_str("header"),
            &Uint8Array::from(h.to_bytes().as_bytes()).into(),
        )
        .map_err(|_| JsError::new("could not set header"))?;
        js_sys::Reflect::set(&out, &JsValue::from_str("words"), &words.into())
            .map_err(|_| JsError::new("could not set words"))?;
        Ok(out.into())
    }

    /// Drops any pending password-change / recovery-rotation proof keys.
    pub fn clear_pending_change(&mut self) {
        self.pending_change = None;
    }

    // -----------------------------------------------------------------------
    // Records (FORMAT.md 11.5 to 11.7)

    /// Loads the full feed and checks it against the sealed state and the
    /// highest counter this browser has seen (negative for none). Returns
    /// the change number.
    pub fn load(&mut self, feed_bytes: &[u8], highest_seen: f64) -> Result<f64, JsError> {
        self.load_anchored(feed_bytes, highest_seen, "")
    }

    /// Loads the full feed like [`load`](Self::load), and when `highest_seen`
    /// equals the loaded change number and `pinned_digest` (64 hex chars) is
    /// non-empty, requires the state digest to match (catching a same-counter
    /// fork on first contact).
    pub fn load_anchored(
        &mut self,
        feed_bytes: &[u8],
        highest_seen: f64,
        pinned_digest: &str,
    ) -> Result<f64, JsError> {
        let snap = feed::decode(feed_bytes).map_err(js)?;
        let seen = if highest_seen < 0.0 {
            None
        } else {
            Some(whole(highest_seen)?)
        };
        let tree = Tree::load(self.keys()?, snap, seen).map_err(js)?;
        let seq = tree.seq();
        if let Some(s) = seen
            && s == seq
            && !pinned_digest.is_empty()
            && hex(tree.state_digest()) != pinned_digest.to_ascii_lowercase()
        {
            return Err(JsError::new(
                "the server's state does not match the anchored digest (possible fork)",
            ));
        }
        self.tree = Some(tree);
        self.pending = None;
        self.folded = None;
        Ok(seq as f64)
    }

    /// The 32-byte state digest at the current change number, hex (64 chars).
    pub fn state_digest(&self) -> Result<String, JsError> {
        Ok(hex(self.tree()?.state_digest()))
    }

    /// Takes in a delta feed (`since` = the current change number),
    /// checked like a full load. Returns the new change number.
    pub fn apply_delta(&mut self, feed_bytes: &[u8]) -> Result<f64, JsError> {
        let snap = feed::decode(feed_bytes).map_err(js)?;
        let keys = self.keys.as_ref().ok_or_else(|| JsError::new("locked"))?;
        let tree = self
            .tree
            .as_mut()
            .ok_or_else(|| JsError::new("records not loaded"))?;
        tree.apply_delta(keys, snap).map_err(js)?;
        self.folded = None;
        Ok(tree.seq() as f64)
    }

    /// The change number the tree reflects.
    #[wasm_bindgen(getter)]
    pub fn seq(&self) -> f64 {
        self.tree.as_ref().map_or(0.0, |t| t.seq() as f64)
    }

    // -----------------------------------------------------------------------
    // Views: JSON for the page

    /// `{files, photos}`: the two root IDs.
    pub fn roots(&self) -> Result<String, JsError> {
        let t = self.tree()?;
        Ok(
            json!({ "files": hex(t.files_root().as_bytes()), "photos": hex(t.photos_root().as_bytes()) })
                .to_string(),
        )
    }

    /// A folder: `{folder, path, children}`.
    pub fn list(&self, folder: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        let id = node_id(folder)?;
        let e = t.get(&id).ok_or_else(|| JsError::new("not found"))?;
        if !e.is_folder() {
            return Err(JsError::new("not a folder"));
        }
        let children: Vec<Value> = t.children(&id).iter().map(|(c, e)| node_json(c, e)).collect();
        let mut folder = node_json(&id, e);
        if let Some(r) = place(t, &id).get("root") {
            folder["root"] = r.clone();
        }
        Ok(json!({ "folder": folder, "path": path(t, &id), "children": children }).to_string())
    }

    /// Live items in Files whose name contains `query` (case- and
    /// diacritic-insensitive), folders first, each with its folder.
    pub fn search(&mut self, query: &str, limit: u32) -> Result<String, JsError> {
        let q = search::fold(query.trim());
        if q.is_empty() {
            return Ok("[]".into());
        }
        let t = self
            .tree
            .as_ref()
            .ok_or_else(|| JsError::new("records not loaded"))?;
        let photos = t.photos_root();
        let folded = self.folded.get_or_insert_with(|| {
            t.iter()
                .filter(|(_, e)| e.is_live() && e.record.parent.is_some() && e.record.parent != Some(photos))
                .map(|(id, e)| (*id, search::fold(e.name())))
                .collect()
        });
        let mut hits: Vec<(&NodeId, &Entry)> = folded
            .iter()
            .filter(|(_, f)| search::matches(f, &q))
            .filter_map(|(id, _)| t.get(id).map(|e| (id, e)))
            .take(limit as usize)
            .collect();
        hits.sort_by(|a, b| (!a.1.is_folder(), a.1.name()).cmp(&(!b.1.is_folder(), b.1.name())));
        let out: Vec<Value> = hits
            .iter()
            .map(|(id, e)| {
                let mut v = node_json(id, e);
                v["parent"] = e.record.parent.map_or(Value::Null, |p| place(t, &p));
                v
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }

    /// The trash: what the user trashed, newest first, with its folder.
    pub fn trash(&self) -> Result<String, JsError> {
        let t = self.tree()?;
        let out: Vec<Value> = t
            .trash()
            .iter()
            .filter_map(|id| t.get(id).map(|e| (id, e)))
            .map(|(id, e)| {
                let mut v = node_json(id, e);
                v["parent"] = e.record.parent.map_or(Value::Null, |p| place(t, &p));
                v
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }

    /// One node with its path and, for a folder, what it holds.
    pub fn detail(&self, id: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        let id = node_id(id)?;
        let e = t
            .get(&id)
            .filter(|e| e.in_tree())
            .ok_or_else(|| JsError::new("not found"))?;
        let contents = e.is_folder().then(|| {
            let (mut files, mut folders, mut bytes) = (0u64, 0u64, 0u64);
            let mut stack = vec![id];
            while let Some(f) = stack.pop() {
                for (c, ce) in t.children(&f) {
                    if ce.is_folder() {
                        folders += 1;
                        stack.push(c);
                    } else {
                        files += 1;
                        bytes += ce.record.size.unwrap_or(0);
                    }
                }
            }
            json!({ "files": files, "folders": folders, "bytes": bytes })
        });
        let mut path = path(t, &id);
        path.push(place(t, &id));
        Ok(json!({ "node": node_json(&id, e), "path": path, "contents": contents }).to_string())
    }

    /// The timeline for `album` (32 hex, or empty for all of Photos) and
    /// `filter` (see `photos::Filter::parse`), newest first.
    fn timeline(&self, album: &str, filter: &str) -> Result<Vec<(i64, NodeId)>, JsError> {
        let t = self.tree()?;
        let filter = photos::Filter::parse(filter).ok_or_else(|| JsError::new("unknown filter"))?;
        let album = if album.is_empty() {
            None
        } else {
            Some(node_id(album)?)
        };
        if let Some(a) = &album
            && !t
                .get(a)
                .is_some_and(|e| e.record.kind == kerosene_crypto::NodeKind::Album)
        {
            return Err(JsError::new("not found"));
        }
        Ok(photos::timeline(t, album.as_ref(), filter))
    }

    /// The timeline's months with counts and their days, newest first, plus
    /// the Photos root, how many still wait for thumbnails and the accepted
    /// extensions. `album` and `filter` as for the items.
    pub fn photo_buckets(&self, album: &str, filter: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        // (month, count, [(day, count)])
        type Bucket = (String, u64, Vec<(String, u64)>);
        let mut buckets: Vec<Bucket> = Vec::new();
        let mut pending = 0;
        for (taken, id) in self.timeline(album, filter)? {
            let (m, d) = (time::month(taken), time::day(taken));
            match buckets.last_mut() {
                Some((last, n, days)) if *last == m => {
                    *n += 1;
                    match days.last_mut() {
                        Some((ld, dn)) if *ld == d => *dn += 1,
                        _ => days.push((d, 1)),
                    }
                }
                _ => buckets.push((m, 1, vec![(d, 1)])),
            }
            pending += t.get(&id).is_some_and(|e| e.needs_media) as u64;
        }
        let extensions: Vec<&str> = media::PHOTO_EXTENSIONS
            .iter()
            .chain(media::VIDEO_EXTENSIONS)
            .copied()
            .collect();
        Ok(json!({
            "buckets": buckets.iter().map(|(m, n, days)| json!({
                "month": m,
                "count": n,
                "days": days.iter().map(|(d, c)| json!({"day": d, "count": c})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "pending": pending,
            "root": hex(t.photos_root().as_bytes()),
            "extensions": extensions,
        })
        .to_string())
    }

    /// The items of one timeline month (`YYYY-MM`), newest first.
    pub fn photo_bucket(&self, month: &str, album: &str, filter: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        let out: Vec<Value> = self
            .timeline(album, filter)?
            .iter()
            .filter(|(taken, _)| time::month(*taken) == month)
            .filter_map(|(taken, id)| t.get(id).map(|e| (taken, id, e)))
            .map(|(taken, id, e)| {
                let r = &e.record;
                json!({
                    "id": hex(id.as_bytes()),
                    "name": e.name(),
                    "kind": if photos::is_video(e) { "video" } else { "photo" },
                    "taken": taken,
                    "day": time::day(*taken),
                    "size": r.size.unwrap_or(0),
                    "width": r.width,
                    "height": r.height,
                    "duration": r.duration,
                    "hash": r.thumbhash.as_ref().map(|h| B64.encode(h)),
                    "thumb": r.thumb.is_some(),
                    "favorite": r.favorite.is_some(),
                })
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }

    /// The IDs from `from` to `to` (either order, both included) in the
    /// timeline for `album` and `filter`: a shift-click range. Empty if
    /// either is not in it.
    pub fn photo_range(&self, album: &str, filter: &str, from: &str, to: &str) -> Result<String, JsError> {
        let (from, to) = (node_id(from)?, node_id(to)?);
        let line = self.timeline(album, filter)?;
        let at = |x: &NodeId| line.iter().position(|(_, id)| id == x);
        let ids: Vec<String> = match (at(&from), at(&to)) {
            (Some(a), Some(b)) => line[a.min(b)..=a.max(b)]
                .iter()
                .map(|(_, id)| hex(id.as_bytes()))
                .collect(),
            _ => Vec::new(),
        };
        Ok(json!(ids).to_string())
    }

    /// Every album, by name: ID, name, how many photos, the cover (the chosen
    /// one, else the newest) and the span of capture dates.
    pub fn albums(&self) -> Result<String, JsError> {
        let t = self.tree()?;
        let out: Vec<Value> = t
            .albums()
            .iter()
            .map(|(id, e)| {
                let line = photos::timeline(t, Some(id), photos::Filter::All);
                let cover = e
                    .record
                    .cover
                    .filter(|c| line.iter().any(|(_, x)| x == c))
                    .or_else(|| line.first().map(|(_, x)| *x));
                let cover = cover.and_then(|c| t.get(&c).map(|ce| (c, ce))).map(|(c, ce)| {
                    json!({
                        "id": hex(c.as_bytes()),
                        "hash": ce.record.thumbhash.as_ref().map(|h| B64.encode(h)),
                        "thumb": ce.record.thumb.is_some(),
                    })
                });
                json!({
                    "id": hex(id.as_bytes()),
                    "name": e.name(),
                    "count": line.len(),
                    "cover": cover,
                    "chosenCover": e.record.cover.map(|c| hex(c.as_bytes())),
                    "newest": line.first().map(|(at, _)| at),
                    "oldest": line.last().map(|(at, _)| at),
                    "modified": e.record.modified,
                })
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }

    /// The albums one photo is in (IDs).
    pub fn albums_of(&self, id: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        let ids: Vec<String> = t
            .albums_of(&node_id(id)?)
            .iter()
            .map(|a| hex(a.as_bytes()))
            .collect();
        Ok(json!(ids).to_string())
    }

    // -----------------------------------------------------------------------
    // Changes: each returns `{write, ...}` for `/api/write`, then `commit`
    // with the change number the server answered, or `discard`.

    fn stage(
        &mut self,
        f: impl FnOnce(&mut kerosene_client::Edit<'_>) -> kerosene_client::Result<Value>,
        now: f64,
    ) -> Result<String, JsError> {
        if self.pending.is_some() {
            return Err(JsError::new("a write is still waiting for the server"));
        }
        let keys = self.keys.as_ref().ok_or_else(|| JsError::new("locked"))?;
        let tree = self
            .tree
            .as_ref()
            .ok_or_else(|| JsError::new("records not loaded"))?;
        let mut edit = tree.edit(now as i64);
        let mut out = f(&mut edit).map_err(js)?;
        if edit.is_empty() {
            out["write"] = Value::Null;
            return Ok(out.to_string());
        }
        let prepared = edit.finish(keys, &mut rng()).map_err(js)?;
        out["write"] = json!(prepared.write.to_json());
        self.pending = Some(prepared);
        Ok(out.to_string())
    }

    /// The server accepted the staged write at change number `seq`.
    pub fn commit(&mut self, seq: f64) -> Result<(), JsError> {
        let p = self
            .pending
            .take()
            .ok_or_else(|| JsError::new("no write staged"))?;
        let tree = self
            .tree
            .as_mut()
            .ok_or_else(|| JsError::new("records not loaded"))?;
        tree.commit(p, whole(seq)?).map_err(js)?;
        self.folded = None;
        Ok(())
    }

    /// Drops the staged write (refused, or to rebuild after a delta).
    pub fn discard(&mut self) {
        self.pending = None;
    }

    /// Creates a folder.
    pub fn mkdir(&mut self, parent: &str, name: &str, now: f64) -> Result<String, JsError> {
        let parent = node_id(parent)?;
        self.stage(
            |e| Ok(json!({ "id": hex(e.mkdir(&parent, name)?.as_bytes()) })),
            now,
        )
    }

    /// Renames a node.
    pub fn rename(&mut self, id: &str, name: &str, now: f64) -> Result<String, JsError> {
        let id = node_id(id)?;
        self.stage(|e| e.rename(&id, name).map(|_| json!({})), now)
    }

    /// Moves nodes (JSON array of IDs) into a folder.
    pub fn move_to(&mut self, ids_json: &str, target: &str, now: f64) -> Result<String, JsError> {
        let (ids, target) = (ids(ids_json)?, node_id(target)?);
        self.stage(|e| e.move_to(&ids, &target).map(|_| json!({})), now)
    }

    /// Moves nodes to the trash.
    pub fn trash_nodes(&mut self, ids_json: &str, now: f64) -> Result<String, JsError> {
        let ids = ids(ids_json)?;
        self.stage(|e| e.trash(&ids).map(|_| json!({})), now)
    }

    /// Restores trashed nodes.
    pub fn restore(&mut self, ids_json: &str, now: f64) -> Result<String, JsError> {
        let ids = ids(ids_json)?;
        self.stage(|e| e.restore(&ids).map(|_| json!({})), now)
    }

    /// Deletes trashed nodes for good. `{write, freed}`.
    pub fn purge(&mut self, ids_json: &str, now: f64) -> Result<String, JsError> {
        let ids = ids(ids_json)?;
        self.stage(|e| e.purge(&ids).map(|freed| json!({ "freed": freed })), now)
    }

    /// Empties the trash. `{write, freed}`.
    pub fn empty_trash(&mut self, now: f64) -> Result<String, JsError> {
        self.stage(|e| e.empty_trash().map(|freed| json!({ "freed": freed })), now)
    }

    /// Creates an album holding the photos in `ids_json` (may be empty).
    /// `{write, id, added}`.
    pub fn create_album(&mut self, name: &str, ids_json: &str, now: f64) -> Result<String, JsError> {
        let photos = ids(ids_json)?;
        self.stage(
            |e| {
                let id = e.create_album(name)?;
                let added = e.album_add(&id, &photos)?;
                Ok(json!({ "id": hex(id.as_bytes()), "added": added }))
            },
            now,
        )
    }

    /// Renames an album.
    pub fn rename_album(&mut self, id: &str, name: &str, now: f64) -> Result<String, JsError> {
        let id = node_id(id)?;
        self.stage(|e| e.rename_album(&id, name).map(|_| json!({})), now)
    }

    /// Deletes an album; its photos stay in Photos.
    pub fn delete_album(&mut self, id: &str, now: f64) -> Result<String, JsError> {
        let id = node_id(id)?;
        self.stage(|e| e.delete_album(&id).map(|_| json!({})), now)
    }

    /// Adds photos to an album. `{write, added}`.
    pub fn album_add(&mut self, album: &str, ids_json: &str, now: f64) -> Result<String, JsError> {
        let (album, photos) = (node_id(album)?, ids(ids_json)?);
        self.stage(
            |e| e.album_add(&album, &photos).map(|n| json!({ "added": n })),
            now,
        )
    }

    /// Takes photos out of an album. `{write, removed}`.
    pub fn album_remove(&mut self, album: &str, ids_json: &str, now: f64) -> Result<String, JsError> {
        let (album, photos) = (node_id(album)?, ids(ids_json)?);
        self.stage(
            |e| e.album_remove(&album, &photos).map(|n| json!({ "removed": n })),
            now,
        )
    }

    /// Sets an album's cover (`cover` empty: back to the newest photo).
    pub fn set_album_cover(&mut self, album: &str, cover: &str, now: f64) -> Result<String, JsError> {
        let album = node_id(album)?;
        let cover = if cover.is_empty() {
            None
        } else {
            Some(node_id(cover)?)
        };
        self.stage(|e| e.set_album_cover(&album, cover).map(|_| json!({})), now)
    }

    /// Marks files as favorites, or unmarks them.
    pub fn set_favorite(&mut self, ids_json: &str, favorite: bool, now: f64) -> Result<String, JsError> {
        let ids = ids(ids_json)?;
        self.stage(|e| e.set_favorite(&ids, favorite).map(|_| json!({})), now)
    }

    /// Adds an uploaded file to `parent`. A taken name gets " (1)" etc.
    /// With `replace` (a file's ID), the upload becomes that file's content
    /// instead and the old content a version (FORMAT.md 15.4).
    /// `{write, id, name}`.
    pub fn add_file(
        &mut self,
        parent: &str,
        name: &str,
        upload: &Upload,
        modified: f64,
        now: f64,
        replace: &str,
    ) -> Result<String, JsError> {
        let parent = node_id(parent)?;
        let replace = opt_node_id(replace)?;
        let blob = upload.blob;
        let key = self.keys()?.wrap_file_key(&mut rng(), &upload.key, &blob);
        let (size, modified) = (upload.size, modified as i64);
        let name = name.to_owned();
        self.stage(
            |e| {
                let f = NewFile {
                    size,
                    modified_ms: modified,
                    blob,
                    key,
                    padded: true,
                };
                let (id, name) = place_upload(e, &parent, &name, f, replace)?;
                Ok(json!({ "id": hex(id.as_bytes()), "name": name }))
            },
            now,
        )
    }

    /// The Photos rules for an upload into `parent`, before any byte is
    /// sealed: refuses a non-media name in the Photos root.
    pub fn check_upload(&self, parent: &str, name: &str) -> Result<(), JsError> {
        let t = self.tree()?;
        if node_id(parent)? == t.photos_root() && media::media_type(name).is_none() {
            return Err(js(kerosene_client::Error::NotMedia));
        }
        Ok(())
    }

    /// Like [`Core::add_file`], with what the uploading tab made from the
    /// local file before sealing it: media fields, thumbnail and preview.
    #[allow(clippy::too_many_arguments)] // a JS-facing call: plain arguments
    pub fn add_file_media(
        &mut self,
        parent: &str,
        name: &str,
        upload: &Upload,
        media: &Media,
        modified: f64,
        now: f64,
        replace: &str,
    ) -> Result<String, JsError> {
        let parent = node_id(parent)?;
        let replace = opt_node_id(replace)?;
        let blob = upload.blob;
        let keys = self.keys()?;
        let key = keys.wrap_file_key(&mut rng(), &upload.key, &blob);
        let update = media.update(keys);
        let (size, modified) = (upload.size, modified as i64);
        let name = name.to_owned();
        self.stage(
            |e| {
                let f = NewFile {
                    size,
                    modified_ms: modified,
                    blob,
                    key,
                    padded: true,
                };
                let (id, name) = place_upload(e, &parent, &name, f, replace)?;
                if media::media_type(&name).is_some() {
                    e.set_media(&id, &update)?;
                }
                Ok(json!({ "id": hex(id.as_bytes()), "name": name }))
            },
            now,
        )
    }

    /// Attaches media made for an existing file (the backfill).
    pub fn set_media(&mut self, id: &str, media: &Media, now: f64) -> Result<String, JsError> {
        let id = node_id(id)?;
        let update = media.update(self.keys()?);
        self.stage(|e| e.set_media(&id, &update).map(|_| json!({})), now)
    }

    /// Up to `limit` live files still waiting for media, skipping the IDs
    /// in `skip_json`: `[{id, name, kind, size, known}]`, newest first.
    pub fn media_queue(&self, limit: u32, skip_json: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        let skip: std::collections::HashSet<NodeId> = ids(skip_json)?.into_iter().collect();
        let mut items: Vec<(&NodeId, &Entry)> = t
            .iter()
            .filter(|(id, e)| e.needs_media && e.is_live() && !e.is_folder() && !skip.contains(*id))
            .collect();
        items.sort_by_key(|(_, e)| std::cmp::Reverse(e.record.taken.unwrap_or(e.record.modified)));
        let out: Vec<Value> = items
            .iter()
            .take(limit as usize)
            .map(|(id, e)| {
                let kind = match media::media_type(e.name()) {
                    Some(media::MediaType::Video) => "video",
                    Some(media::MediaType::Photo) => "photo",
                    None => "other",
                };
                json!({
                    "id": hex(id.as_bytes()),
                    "name": e.name(),
                    "kind": kind,
                    "size": e.record.size.unwrap_or(0),
                    // Fields already set by a client that could not decode it.
                    "known": e.record.media.is_some(),
                })
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }

    // -----------------------------------------------------------------------
    // Versions (FORMAT.md 15.4)

    /// A file's versions, newest first: `[{id, replaced, modified, size}]`.
    pub fn versions(&self, file: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        let file = node_id(file)?;
        let out: Vec<Value> = t
            .versions(&file)
            .iter()
            .map(|(id, e)| {
                json!({
                    "id": hex(id.as_bytes()),
                    "replaced": e.record.created,
                    "modified": e.record.modified,
                    "size": e.record.size.unwrap_or(0),
                })
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }

    /// Makes a version the file's content again. `{write, id}` (the file).
    pub fn restore_version(&mut self, version: &str, now: f64) -> Result<String, JsError> {
        let v = node_id(version)?;
        self.stage(
            |e| e.restore_version(&v).map(|f| json!({ "id": hex(f.as_bytes()) })),
            now,
        )
    }

    /// Deletes a version for good. `{write, freed}`.
    pub fn delete_version(&mut self, version: &str, now: f64) -> Result<String, JsError> {
        let v = node_id(version)?;
        self.stage(|e| e.delete_version(&v).map(|n| json!({ "freed": n })), now)
    }

    /// Prunes what the retention rules no longer keep. `{write, pruned}`.
    pub fn prune_versions(&mut self, now: f64) -> Result<String, JsError> {
        self.stage(|e| e.prune_versions().map(|n| json!({ "pruned": n })), now)
    }

    /// `{keep_versions, keep_days, count, bytes}`.
    pub fn version_settings(&self) -> Result<String, JsError> {
        let t = self.tree()?;
        let s = t.version_settings();
        let (count, bytes) = t.version_space();
        Ok(json!({
            "keep_versions": s.keep_versions,
            "keep_days": s.keep_days,
            "count": count,
            "bytes": bytes,
        })
        .to_string())
    }

    /// Sets how long versions are kept, pruning in the same write.
    /// `{write, pruned}`.
    pub fn set_version_settings(
        &mut self,
        keep_versions: f64,
        keep_days: f64,
        now: f64,
    ) -> Result<String, JsError> {
        let s = kerosene_client::VersionSettings {
            keep_versions: whole(keep_versions)?,
            keep_days: whole(keep_days)?,
        };
        self.stage(|e| e.set_version_settings(s).map(|n| json!({ "pruned": n })), now)
    }

    // -----------------------------------------------------------------------
    // Downloads

    /// What a reader needs for a node's file (kind 0), thumbnail (1) or
    /// preview (2): `{blob, len, size, name, mime, modified}`.
    pub fn blob_info(&self, id: &str, kind: u8) -> Result<String, JsError> {
        let t = self.tree()?;
        let id = node_id(id)?;
        let e = t.get(&id).ok_or_else(|| JsError::new("not found"))?;
        let (blob, size) = match kind {
            0 => (e.blob.as_ref(), e.record.size.unwrap_or(0)),
            1 | 2 => (
                e.derivatives.iter().find(|d| d.kind == kind).map(|d| &d.blob),
                if kind == 1 {
                    e.record.thumb.map_or(0, |x| x.1)
                } else {
                    e.record.preview.map_or(0, |x| x.1)
                },
            ),
            _ => (None, 0),
        };
        let blob = blob.ok_or_else(|| JsError::new("no such blob"))?;
        // A version downloads as "name (version YYYY-MM-DD HH.MM.SS).ext".
        let name = match e.record.version_of.and_then(|f| t.get(&f)) {
            Some(f) => kerosene_client::time::version_name(f.name(), e.record.created),
            None => e.name().to_owned(),
        };
        let mime = if kind == 0 {
            mime::guess(&name)
        } else {
            "image/webp"
        };
        Ok(json!({
            "blob": blob.id.to_string(),
            "len": blob.len,
            "size": size,
            "name": name,
            "mime": mime,
            "modified": e.record.modified,
        })
        .to_string())
    }

    /// A reader for one blob of a node, from its first 28 bytes.
    pub fn reader(&self, id: &str, kind: u8, header: &[u8]) -> Result<Reader, JsError> {
        let t = self.tree()?;
        let node = node_id(id)?;
        let e = t.get(&node).ok_or_else(|| JsError::new("not found"))?;
        let (blob, size) = match kind {
            0 => (e.blob.as_ref(), e.record.size.unwrap_or(0)),
            1 => (
                e.derivatives.iter().find(|d| d.kind == 1).map(|d| &d.blob),
                e.record.thumb.map_or(0, |x| x.1),
            ),
            2 => (
                e.derivatives.iter().find(|d| d.kind == 2).map(|d| &d.blob),
                e.record.preview.map_or(0, |x| x.1),
            ),
            _ => (None, 0),
        };
        let blob = blob.ok_or_else(|| JsError::new("no such blob"))?;
        let fk = self.keys()?.unwrap_file_key(&blob.key, &blob.id).map_err(js)?;
        let dec = BlobDecryptor::with_exact_len(&fk, &blob.id, header, blob.len, size).map_err(js)?;
        Ok(Reader {
            dec,
            chunk: SecretBuf::new(CHUNK_SIZE).map_err(js)?,
        })
    }

    /// The archive plan for a selection: every entry with its path, in
    /// order (`[{path, id, dir, size, mtime}]`), and a name for the archive.
    pub fn zip_plan(&self, ids_json: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        let mut entries = Vec::new();
        fn walk(t: &Tree, id: &NodeId, prefix: &str, out: &mut Vec<Value>) {
            let Some(e) = t.get(id).filter(|e| e.in_tree()) else {
                return;
            };
            let path = format!("{prefix}{}", e.name());
            if e.is_folder() {
                out.push(json!({"path": format!("{path}/"), "dir": true, "mtime": e.record.modified / 1000}));
                for (c, _) in t.children(id) {
                    walk(t, &c, &format!("{path}/"), out);
                }
            } else {
                out.push(json!({"path": path, "id": hex(id.as_bytes()), "dir": false, "size": e.record.size.unwrap_or(0), "mtime": e.record.modified / 1000}));
            }
        }
        let ids = ids(ids_json)?;
        // Skips what was moved to the trash after it was selected.
        for id in ids.iter().filter(|id| t.get(id).is_some_and(|e| e.is_live())) {
            walk(t, id, "", &mut entries);
        }
        if entries.is_empty() {
            return Err(JsError::new("not found"));
        }
        let name = match ids.as_slice() {
            [one] => t.get(one).map_or("Kerosene".to_owned(), |e| e.name().to_owned()),
            _ => "Kerosene".to_owned(),
        };
        Ok(json!({ "name": format!("{name}.zip"), "entries": entries }).to_string())
    }

    /// The archive plan for an album: its live photos in timeline order,
    /// named `<album>.zip`.
    pub fn album_zip_plan(&self, album_id: &str) -> Result<String, JsError> {
        let t = self.tree()?;
        let id = node_id(album_id)?;
        let album = t
            .get(&id)
            .filter(|e| e.record.kind == kerosene_crypto::NodeKind::Album)
            .ok_or_else(|| JsError::new("not found"))?;
        let entries: Vec<Value> = photos::timeline(t, Some(&id), photos::Filter::All)
            .into_iter()
            .filter_map(|(_, pid)| t.get(&pid).filter(|e| e.in_tree()).map(|e| (pid, e)))
            .map(|(pid, e)| {
                json!({
                    "path": e.name(),
                    "id": hex(pid.as_bytes()),
                    "dir": false,
                    "size": e.record.size.unwrap_or(0),
                    "mtime": (e.record.modified / 1000).max(0),
                })
            })
            .collect();
        if entries.is_empty() {
            return Err(JsError::new("album is empty"));
        }
        Ok(json!({ "name": format!("{}.zip", album.name()), "entries": entries }).to_string())
    }

    // -----------------------------------------------------------------------
    // Drop box & device activity log (FORMAT.md section 16)

    /// Opens a JSON list of `{id: hex, data: base64}` drop items under the
    /// vault's derived drop keypair. Returns
    /// `{entries: [{timeMs, event, deviceId, detail}], deleteIds: [hex], failedUnlocks, skipped}`.
    pub fn open_drop_items(&self, items_json: &str) -> Result<String, JsError> {
        let raw: Value = serde_json::from_str(items_json).map_err(js)?;
        let raw_list = raw
            .as_array()
            .ok_or_else(|| JsError::new("drop items must be a list"))?;
        let mut items = Vec::with_capacity(raw_list.len());
        for item in raw_list {
            let field = |k: &str| {
                item.get(k)
                    .and_then(Value::as_str)
                    .ok_or_else(|| JsError::new(&format!("drop item needs a string `{k}`")))
            };
            let id = BlobId::from_hex(field("id")?).map_err(js)?;
            let data = B64.decode(field("data")?).map_err(js)?;
            items.push((id, data));
        }
        let ingest = open_drop_items(self.keys()?, &items);
        let entries: Vec<Value> = ingest
            .entries
            .iter()
            .map(|e| {
                json!({
                    "timeMs": e.time,
                    "event": e.event as u8,
                    "deviceId": if e.device_id == [0u8; 16] { String::new() } else { hex(&e.device_id) },
                    "detail": e.detail,
                })
            })
            .collect();
        let delete_ids: Vec<String> = ingest.delete_ids.iter().map(ToString::to_string).collect();
        Ok(json!({
            "entries": entries,
            "deleteIds": delete_ids,
            "failedUnlocks": ingest.failed_unlocks,
            "skipped": ingest.skipped,
        })
        .to_string())
    }

    /// Opens a JSON list of `{id: hex, data: base64}` drop items under the
    /// vault's drop keypair and verifies kind-2 locked background uploads
    /// against the opened device roster (FORMAT.md section 16.5).
    ///
    /// Verified uploads stay in WASM memory (file keys never enter JS); returns
    /// `{entries, deleteIds, deleteBlobs, uploads: [{itemId, deviceId, blob, size, thumbBlob?, thumbSize?}], failedUnlocks, skipped}`.
    pub fn open_drop_items_full(&mut self, items_json: &str, now_ms: f64) -> Result<String, JsError> {
        let raw: Value = serde_json::from_str(items_json).map_err(js)?;
        let raw_list = raw
            .as_array()
            .ok_or_else(|| JsError::new("drop items must be a list"))?;
        let mut items = Vec::with_capacity(raw_list.len());
        for item in raw_list {
            let field = |k: &str| {
                item.get(k)
                    .and_then(Value::as_str)
                    .ok_or_else(|| JsError::new(&format!("drop item needs a string `{k}`")))
            };
            let id = BlobId::from_hex(field("id")?).map_err(js)?;
            let data = B64.decode(field("data")?).map_err(js)?;
            items.push((id, data));
        }
        let full = open_drop_items_with_roster(self.keys()?, self.roster.as_ref(), &items, now_ms as i64);
        let entries: Vec<Value> = full
            .entries
            .iter()
            .map(|e| {
                json!({
                    "timeMs": e.time,
                    "event": e.event as u8,
                    "deviceId": if e.device_id == [0u8; 16] { String::new() } else { hex(&e.device_id) },
                    "detail": e.detail,
                })
            })
            .collect();
        let delete_ids: Vec<String> = full.delete_ids.iter().map(ToString::to_string).collect();
        let delete_blobs: Vec<String> = full.delete_blobs.iter().map(ToString::to_string).collect();
        let mut uploads_meta = Vec::with_capacity(full.uploads.len());
        self.pending_uploads.clear();
        for verified in full.uploads {
            let u = &verified.upload;
            uploads_meta.push(json!({
                "itemId": verified.item_id.to_string(),
                "deviceId": u.device_id.to_string(),
                "blob": u.blob.to_string(),
                "size": u.size,
                "thumbBlob": u.thumb.as_ref().map(|(b, _, _)| b.to_string()),
                "thumbSize": u.thumb.as_ref().map(|(_, _, s)| *s),
            }));
            self.pending_uploads.insert(verified.item_id, verified.upload);
        }
        Ok(json!({
            "entries": entries,
            "deleteIds": delete_ids,
            "deleteBlobs": delete_blobs,
            "uploads": uploads_meta,
            "failedUnlocks": full.failed_unlocks,
            "skipped": full.skipped,
        })
        .to_string())
    }

    /// Checks a pending kind-2 upload's blob header(s) and exact Padmé length(s)
    /// against `tree`, and if valid stages one Photos write (`adopt_drop_blob`).
    ///
    /// Returns:
    /// - `{"status": "duplicate"}` when the blob is already in the tree;
    /// - `{"status": "bad_blob", "deviceId": hex, "blobs": [hex]}` when missing or invalid;
    /// - `{"status": "ok", "write": <POST /api/write JSON string>}` when staged.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_drop_upload(
        &mut self,
        item_id_hex: &str,
        main_head_b64: Option<String>,
        main_len: Option<f64>,
        thumb_head_b64: Option<String>,
        thumb_len: Option<f64>,
        now_ms: f64,
    ) -> Result<String, JsError> {
        let item_id = BlobId::from_hex(item_id_hex).map_err(js)?;
        let Some(up) = self.pending_uploads.get(&item_id) else {
            return Err(JsError::new("unknown pending drop upload"));
        };
        let tree = self.tree()?;
        if tree_has_blob(tree, &up.blob) {
            return Ok(json!({ "status": "duplicate" }).to_string());
        }
        let check_head = |bid: &BlobId, exact: u64, h_b64: Option<&str>, len: Option<f64>| -> bool {
            let (Some(h), Some(l)) = (h_b64, len) else {
                return false;
            };
            let Ok(raw) = B64.decode(h) else {
                return false;
            };
            let Ok(hdr): Result<[u8; BLOB_HEADER_LEN], _> = raw.try_into() else {
                return false;
            };
            let Ok(len_u64) = whole(l) else {
                return false;
            };
            verify_drop_blob_head(bid, exact, &hdr, len_u64)
        };
        let main_ok = check_head(&up.blob, up.size, main_head_b64.as_deref(), main_len);
        let thumb_ok = match &up.thumb {
            Some((tb, _, tsize)) => check_head(tb, *tsize, thumb_head_b64.as_deref(), thumb_len),
            None => true,
        };
        if !main_ok || !thumb_ok {
            return Ok(json!({
                "status": "bad_blob",
                "deviceId": up.device_id.to_string(),
                "blobs": up.blob_ids().iter().map(ToString::to_string).collect::<Vec<_>>(),
            })
            .to_string());
        }
        let photos_root = tree.photos_root();
        let keys = self.keys.as_ref().ok_or_else(|| JsError::new("locked"))?;
        let mut edit = tree.edit(now_ms as i64);
        apply_drop_upload_to_edit(keys, &mut rng(), &mut edit, &photos_root, up).map_err(js)?;
        let prepared = edit.finish(keys, &mut rng()).map_err(js)?;
        let write_json = prepared.write.to_json();
        self.pending = Some(prepared);
        Ok(json!({
            "status": "ok",
            "write": write_json,
        })
        .to_string())
    }

    /// Drops and wipes a pending kind-2 drop upload from WASM memory after it
    /// has been ingested or rejected.
    pub fn discard_pending_drop_upload(&mut self, item_id_hex: &str) {
        if let Ok(id) = BlobId::from_hex(item_id_hex) {
            self.pending_uploads.remove(&id);
        }
    }

    /// Stages a write that appends log entries (`[{timeMs, event, deviceId?, detail?}]`)
    /// to the vault's sealed log pages.
    pub fn append_log(&mut self, entries_json: &str, now: f64) -> Result<String, JsError> {
        let raw: Value = serde_json::from_str(entries_json).map_err(js)?;
        let raw = raw
            .as_array()
            .ok_or_else(|| JsError::new("log entries must be a list"))?;
        let mut entries = Vec::with_capacity(raw.len());
        for item in raw {
            let time_ms = item
                .get("timeMs")
                .and_then(Value::as_f64)
                .ok_or_else(|| JsError::new("log entry needs a numeric `timeMs`"))?;
            let event = item
                .get("event")
                .and_then(Value::as_u64)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| JsError::new("log entry needs a small integer `event`"))?;
            let event = LogEvent::from_u8(event).map_err(js)?;
            let dev = item.get("deviceId").and_then(Value::as_str).unwrap_or("");
            let device_id = if dev.is_empty() {
                [0u8; 16]
            } else {
                *node_id(dev)?.as_bytes()
            };
            let detail = item.get("detail").and_then(Value::as_f64).unwrap_or(0.0);
            entries.push(LogEntry {
                time: time_ms as i64,
                event,
                device_id,
                detail: whole(detail)?,
            });
        }
        self.stage(|e| e.append_log_entries(&entries).map(|_| json!({})), now)
    }

    /// Returns up to `limit` activity log entries, newest first, with device
    /// names resolved from the opened roster when available.
    pub fn activity_log(&self, limit: u32) -> Result<String, JsError> {
        let t = self.tree()?;
        let out: Vec<Value> = t
            .log_entries_newest_first(limit as usize)
            .into_iter()
            .map(|(seq, e)| {
                let has_dev = e.device_id != [0u8; 16];
                let dev_hex = has_dev.then(|| hex(&e.device_id));
                let dev_name = has_dev
                    .then(|| self.device_names.get(&e.device_id).cloned())
                    .flatten();
                json!({
                    "seq": seq,
                    "timeMs": e.time,
                    "event": e.event as u8,
                    "deviceId": dev_hex,
                    "deviceName": dev_name,
                    "detail": e.detail,
                })
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }

    // -----------------------------------------------------------------------
    // Signed online backups (FORMAT.md section 17)

    /// Verifies an unsigned 177-byte backup manifest against the currently
    /// loaded tree (`manifest.state_counter == tree.seq()`), fills in the
    /// verified `state_digest`, and returns `{counter, state_digest, signature}`
    /// (base64) for `POST /api/backup/sign`.
    pub fn sign_backup_manifest(&self, manifest_bytes: &[u8]) -> Result<String, JsError> {
        let keys = self.keys()?;
        let tree = self.tree()?;
        let mut manifest = BackupManifest::parse(manifest_bytes).map_err(js)?;
        if manifest.vault_id != *keys.vault_id() {
            return Err(JsError::new("pending backup belongs to another vault"));
        }
        if manifest.state_counter != tree.seq() {
            return Err(JsError::new("pending backup counter differs from loaded tree"));
        }
        check_tree_blobs_match(tree, &manifest)?;
        let digest = *tree.state_digest();
        manifest.state_digest = digest;
        let kp = keys.vault_sign_keypair(self.vault_sign_epoch).map_err(js)?;
        let sig = kp.sign_manifest(&manifest).map_err(js)?;
        Ok(json!({
            "counter": manifest.state_counter,
            "state_digest": B64.encode(digest),
            "signature": B64.encode(sig.to_bytes()),
        })
        .to_string())
    }

    /// Verifies and signs a pending backup manifest whose counter differs from
    /// the live tree (e.g., writes happened after a scheduled snapshot), using
    /// that snapshot's `records.bin` feed and `vault.header` bytes.
    pub fn sign_backup_manifest_with_feed(
        &self,
        manifest_bytes: &[u8],
        feed_bytes: &[u8],
        header_bytes: &[u8],
    ) -> Result<String, JsError> {
        let keys = self.keys()?;
        let mut manifest = BackupManifest::parse(manifest_bytes).map_err(js)?;
        if manifest.vault_id != *keys.vault_id() {
            return Err(JsError::new("pending backup belongs to another vault"));
        }
        let hdr_sha: [u8; 32] = Sha256::digest(header_bytes).into();
        if hdr_sha != manifest.header_sha256 {
            return Err(JsError::new("pending backup header hash mismatch"));
        }
        let mut hdr = VaultHeader::parse(header_bytes).map_err(js)?;
        if hdr.vault_id() != manifest.vault_id {
            return Err(JsError::new("pending backup header vault mismatch"));
        }
        // Check header MAC under our vault keys (no-op removal of zero device ID).
        hdr.remove_device_slot(keys, &DeviceId::from_bytes([0u8; 16]))
            .map_err(js)?;
        let snap_tree = Tree::load(keys, feed::decode(feed_bytes).map_err(js)?, None).map_err(js)?;
        if snap_tree.seq() != manifest.state_counter {
            return Err(JsError::new("pending backup state counter mismatch"));
        }
        check_tree_blobs_match(&snap_tree, &manifest)?;
        let digest = *snap_tree.state_digest();
        manifest.state_digest = digest;
        let kp = keys.vault_sign_keypair(self.vault_sign_epoch).map_err(js)?;
        let sig = kp.sign_manifest(&manifest).map_err(js)?;
        Ok(json!({
            "counter": manifest.state_counter,
            "state_digest": B64.encode(digest),
            "signature": B64.encode(sig.to_bytes()),
        })
        .to_string())
    }
}

fn check_tree_blobs_match(tree: &Tree, manifest: &BackupManifest) -> Result<(), JsError> {
    let mut blobs = Vec::new();
    for (_, e) in tree.iter() {
        if let Some(b) = &e.blob {
            blobs.push((b.id, b.len));
        }
        for d in &e.derivatives {
            blobs.push((d.blob.id, d.blob.len));
        }
    }
    let (count, sha) = hash_blob_list(&blobs).map_err(js)?;
    if count != manifest.blob_count || sha != manifest.blobs_sha256 {
        return Err(JsError::new(
            "pending backup blob list does not match verified records",
        ));
    }
    Ok(())
}

/// A new padded blob being sealed: its own random ID and file key. The
/// ciphertext comes out as one stream to upload, resumable from any chunk.
#[wasm_bindgen]
pub struct Upload {
    blob: BlobId,
    key: FileKey,
    size: u64,
    enc: Option<BlobEncryptor>,
    out: Ciphertext,
}

#[wasm_bindgen]
impl Upload {
    /// Starts a padded blob of exactly `size` plaintext bytes.
    #[wasm_bindgen(constructor)]
    pub fn new(size: f64) -> Result<Upload, JsError> {
        let size = whole(size)?;
        let mut rng = rng();
        let blob = BlobId::generate(&mut rng);
        let key = FileKey::generate(&mut rng).map_err(js)?;
        Ok(Upload {
            blob,
            key,
            size,
            enc: None,
            out: Ciphertext::new(),
        })
    }

    /// The blob ID, hex.
    #[wasm_bindgen(getter)]
    pub fn blob_id(&self) -> String {
        self.blob.to_string()
    }

    /// The blob file's final length.
    #[wasm_bindgen(getter)]
    pub fn file_len(&self) -> f64 {
        blob_file_len(self.size, true) as f64
    }

    /// Prepares to seal from plaintext chunk `chunk` on (0 from the start).
    /// Re-sealing gives the same bytes, so an interrupted upload resumes by
    /// sealing again from the chunk where the server's offset falls.
    /// Returns the ciphertext offset of that point.
    pub fn seek(&mut self, chunk: f64) -> Result<f64, JsError> {
        let chunk = whole(chunk)?;
        self.out.clear();
        let enc = if chunk == 0 {
            BlobEncryptor::new_padded(&self.key, &self.blob, self.size, &mut self.out).map_err(js)?
        } else {
            BlobEncryptor::resume_padded(&self.key, &self.blob, chunk, self.size).map_err(js)?
        };
        self.enc = Some(enc);
        Ok(if chunk == 0 {
            0.0
        } else {
            kerosene_crypto::BlobLayout::sealed_prefix_len(chunk) as f64
        })
    }

    /// Seals the next plaintext bytes; returns the ciphertext ready so far.
    pub fn seal(&mut self, data: &[u8]) -> Result<Uint8Array, JsError> {
        let enc = self.enc.as_mut().ok_or_else(|| JsError::new("seek first"))?;
        enc.update(data, &mut self.out).map_err(js)?;
        let bytes = Uint8Array::from(self.out.as_bytes());
        self.out.clear();
        Ok(bytes)
    }

    /// Seals the last chunk and the padding; returns the rest.
    pub fn finish(&mut self) -> Result<Uint8Array, JsError> {
        let enc = self.enc.take().ok_or_else(|| JsError::new("seek first"))?;
        enc.finish(&mut self.out).map_err(js)?;
        let bytes = Uint8Array::from(self.out.as_bytes());
        self.out.clear();
        Ok(bytes)
    }
}

/// What a tab made for one photo or video: record fields and sealed
/// thumbnail and preview blobs (each a finished [`Upload`] the server
/// already has). `done: false` keeps the file waiting for a client that
/// can decode it (FORMAT.md 11.5, `needs_media`).
#[wasm_bindgen]
pub struct Media {
    info: media::MediaInfo,
    derivatives: Vec<(media::Derivative, BlobId, FileKey, u64)>,
    done: bool,
}

#[wasm_bindgen]
impl Media {
    /// From `{kind: "photo"|"video", taken, takenFallback, width, height,
    /// duration, camera, position: [lat, lon] (10^-7 degree), thumbhash (base64)}`;
    /// any field may be missing or null.
    #[wasm_bindgen(constructor)]
    pub fn new(fields: &str, done: bool) -> Result<Media, JsError> {
        let v: Value = serde_json::from_str(fields).map_err(js)?;
        let int = |k: &str| {
            v.get(k)
                .and_then(Value::as_f64)
                .filter(|x| x.fract() == 0.0 && x.abs() < 9e15)
        };
        let uint = |k: &str| int(k).filter(|x| *x >= 0.0).map(|x| x as u64);
        let info = media::MediaInfo {
            kind: match v.get("kind").and_then(Value::as_str) {
                Some("photo") => Some(kerosene_crypto::MediaKind::Photo),
                Some("video") => Some(kerosene_crypto::MediaKind::Video),
                _ => None,
            },
            taken: int("taken").map(|x| x as i64),
            taken_fallback: int("takenFallback").map(|x| x as i64),
            width: uint("width"),
            height: uint("height"),
            duration: uint("duration"),
            camera: v
                .get("camera")
                .and_then(Value::as_str)
                .map(|s| s.chars().take(80).collect::<String>())
                .filter(|s| !s.is_empty()),
            position: v.get("position").and_then(Value::as_array).and_then(|a| {
                let f = |i: usize| a.get(i)?.as_i64();
                Some((f(0)?, f(1)?))
            }),
            thumbhash: v
                .get("thumbhash")
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok())
                .filter(|h| !h.is_empty() && h.len() <= 64),
        };
        Ok(Media {
            info,
            derivatives: Vec::new(),
            done,
        })
    }

    /// Takes a finished upload as the thumbnail (1) or preview (2). The
    /// `Upload` object is used up.
    pub fn attach(&mut self, kind: u8, upload: Upload) -> Result<(), JsError> {
        let kind = match kind {
            1 => media::Derivative::Thumb,
            2 => media::Derivative::Preview,
            _ => return Err(JsError::new("derivative kind must be 1 or 2")),
        };
        self.derivatives.retain(|d| d.0 != kind);
        self.derivatives
            .push((kind, upload.blob, upload.key, upload.size));
        Ok(())
    }
}

impl Media {
    fn update(&self, keys: &VaultKeys) -> media::MediaUpdate {
        media::MediaUpdate {
            info: self.info.clone(),
            derivatives: self
                .derivatives
                .iter()
                .map(|(kind, blob, key, size)| media::NewDerivative {
                    kind: *kind,
                    blob: *blob,
                    key: keys.wrap_file_key(&mut rng(), key, blob),
                    size: *size,
                })
                .collect(),
            done: self.done,
        }
    }
}

/// Opens chunks of one blob, padding left out.
#[wasm_bindgen]
pub struct Reader {
    dec: BlobDecryptor,
    chunk: SecretBuf,
}

#[wasm_bindgen]
impl Reader {
    /// Plaintext length, without padding.
    #[wasm_bindgen(getter)]
    pub fn size(&self) -> f64 {
        self.dec.exact_len() as f64
    }

    /// The sealed byte range covering plaintext bytes `[a, b]`:
    /// `[first chunk, file offset, end offset (exclusive)]`.
    pub fn span(&self, a: f64, b: f64) -> Result<Vec<f64>, JsError> {
        let (a, b) = (whole(a)?, whole(b)?);
        let l = self.dec.layout();
        let (first, last) = (l.chunk_for_offset(a), l.chunk_for_offset(b));
        let (start, _) = l.chunk_range(first);
        let (off, len) = l.chunk_range(last);
        Ok(vec![first as f64, start as f64, (off + len as u64) as f64])
    }

    /// Opens consecutive whole sealed chunks starting at `first`; returns
    /// their plaintext, padding left out.
    pub fn open(&mut self, first: f64, sealed: &[u8]) -> Result<Uint8Array, JsError> {
        let l = self.dec.layout();
        let mut i = whole(first)?;
        let mut at = 0usize;
        let mut out = Vec::with_capacity(sealed.len());
        while at < sealed.len() {
            if i >= l.chunk_count() {
                return Err(JsError::new("sealed bytes run past the last chunk"));
            }
            let (_, len) = l.chunk_range(i);
            let piece = sealed
                .get(at..at + len)
                .ok_or_else(|| JsError::new("sealed bytes end inside a chunk"))?;
            self.dec.open_chunk(i, piece, &mut self.chunk).map_err(js)?;
            out.extend_from_slice(self.chunk.as_slice());
            at += len;
            i += 1;
        }
        self.chunk.clear();
        let arr = Uint8Array::from(&out[..]);
        out.fill(0);
        Ok(arr)
    }
}

/// Parses a formatted (or ungrouped, case-insensitive) 26-character RFC 4648
/// base32 setup code into its 16 raw bytes. Rejects invalid characters, wrong
/// length, or non-zero trailing padding bits.
#[wasm_bindgen]
pub fn parse_setup_code(text: &str) -> Result<Uint8Array, JsError> {
    let mut vals = [0u8; 26];
    let mut count = 0usize;
    for ch in text.chars() {
        if ch == '-' || ch.is_ascii_whitespace() {
            continue;
        }
        if count >= 26 {
            return Err(JsError::new("invalid setup code"));
        }
        let upper = ch.to_ascii_uppercase();
        let v = match upper {
            'A'..='Z' => (upper as u8) - b'A',
            '2'..='7' => (upper as u8) - b'2' + 26,
            _ => return Err(JsError::new("invalid setup code")),
        };
        vals[count] = v;
        count += 1;
    }
    if count != 26 {
        vals.fill(0);
        return Err(JsError::new("invalid setup code"));
    }
    let mut out = [0u8; 16];
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    for &v in &vals {
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[idx] = ((buf >> bits) & 0xff) as u8;
            idx += 1;
        }
    }
    vals.fill(0);
    if idx != 16 || (buf & ((1 << bits) - 1)) != 0 {
        out.fill(0);
        return Err(JsError::new("invalid setup code"));
    }
    let arr = Uint8Array::from(&out[..]);
    out.fill(0);
    Ok(arr)
}

/// Builds the complete length-prefixed binary `POST /api/setup` body inside
/// WebAssembly memory:
/// - calibrates Argon2id at 256 MiB and 1 lane targeting ~1 s (exact same
///   `KdfParams::calibrate` floor as `kerosene init`, never lower),
/// - creates the 6-slot vault header (password, recovery, both verifiers,
///   drop key epoch 1, vault signing key epoch 1), matching `Vault::init`,
/// - builds the initial root-folder write (`Files` + `Photos`, state counter 1),
/// - frames `code(16) || server_key(32) || u32be(header_len) || header || u32be(write_len) || write`,
/// - returns `{ body: Uint8Array, words: string[] }` (caller wipes `body`
///   immediately after POST).
#[wasm_bindgen]
pub fn build_setup(code_bytes: &[u8], password: &str, now_ms: f64) -> Result<JsValue, JsError> {
    if code_bytes.len() != 16 {
        return Err(JsError::new("setup code must be 16 bytes"));
    }
    let now = whole(now_ms)? as i64;
    let start_ms = js_sys::Date::now();
    let params = KdfParams::calibrate(core::time::Duration::from_secs(1), || {
        let elapsed = (js_sys::Date::now() - start_ms).max(0.0);
        core::time::Duration::from_millis(elapsed as u64)
    })
    .map_err(js)?;

    let pw = Password::new(password).map_err(js)?;
    let new = create_vault(&mut rng(), &pw, params).map_err(js)?;
    let mut header = new.header;
    let pk = header
        .public_params()
        .ok_or_else(|| JsError::new("new header missing password slot"))?
        .derive(&pw)
        .map_err(js)?;
    header
        .set_verifiers(&new.keys, &pk, Some(&new.recovery))
        .map_err(js)?;
    header.set_drop_key(&new.keys, 1).map_err(js)?;
    header.set_vault_sign_key(&new.keys, 1).map_err(js)?;

    let tree = Tree::empty();
    let mut edit = tree.edit(now);
    edit.create_roots().map_err(js)?;
    let prepared = edit.finish(&new.keys, &mut rng()).map_err(js)?;
    let w = &prepared.write;
    let write_json = json!({
        "base_seq": w.base_seq,
        "upserts": w.upserts.iter().map(|u| json!({
            "id": hex(u.id.as_bytes()),
            "tag": B64.encode(u.name_tag),
            "record": B64.encode(&u.record),
        })).collect::<Vec<_>>(),
        "deletes": Vec::<String>::new(),
        "state": B64.encode(&w.state),
    })
    .to_string();

    let hdr_ct = header.to_bytes();
    let hdr_bytes = hdr_ct.as_bytes();
    let write_bytes = write_json.as_bytes();
    let server_key = new.keys.server_key().map_err(js)?;
    if server_key.as_slice().len() != 32 {
        return Err(JsError::new("unexpected server key length"));
    }

    let total = 16 + 32 + 4 + hdr_bytes.len() + 4 + write_bytes.len();
    let mut framed = vec![0u8; total];
    let mut pos = 0usize;
    framed[pos..pos + 16].copy_from_slice(code_bytes);
    pos += 16;
    framed[pos..pos + 32].copy_from_slice(server_key.as_slice());
    pos += 32;
    framed[pos..pos + 4].copy_from_slice(&(hdr_bytes.len() as u32).to_be_bytes());
    pos += 4;
    framed[pos..pos + hdr_bytes.len()].copy_from_slice(hdr_bytes);
    pos += hdr_bytes.len();
    framed[pos..pos + 4].copy_from_slice(&(write_bytes.len() as u32).to_be_bytes());
    pos += 4;
    framed[pos..pos + write_bytes.len()].copy_from_slice(write_bytes);

    let body_arr = Uint8Array::from(&framed[..]);
    framed.fill(0);

    let phrase = new.recovery.phrase().map_err(js)?;
    let words = js_sys::Array::new_with_length(24);
    let mut word_buf = SecretBuf::new(32).map_err(js)?;
    for (i, word) in phrase.words().enumerate() {
        word_buf.resize(0).map_err(js)?;
        word_buf.extend_from_slice(word.as_bytes()).map_err(js)?;
        let s = core::str::from_utf8(word_buf.as_slice()).map_err(js)?;
        words.set(i as u32, JsValue::from_str(s));
    }

    let obj = js_sys::Object::new();
    js_sys::Reflect::set(&obj, &JsValue::from_str("body"), &body_arr)
        .map_err(|_| JsError::new("set body"))?;
    js_sys::Reflect::set(&obj, &JsValue::from_str("words"), &words).map_err(|_| JsError::new("set words"))?;
    Ok(obj.into())
}

/// A new passphrase of seven words from the BIP-39 list (77 bits), for the
/// user to see and keep.
#[wasm_bindgen]
pub fn passphrase() -> Result<String, JsError> {
    let p =
        kerosene_crypto::generate_passphrase(&mut rng(), kerosene_crypto::PASSPHRASE_WORDS).map_err(js)?;
    Ok(String::from_utf8_lossy(p.as_slice()).into_owned())
}

/// A cautious strength estimate in bits, and the bar below which a
/// password needs a second confirmation: `[bits, weak_below]`.
#[wasm_bindgen]
pub fn password_bits(password: &str) -> Vec<u32> {
    vec![
        kerosene_crypto::estimate_bits(password),
        kerosene_crypto::WEAK_BITS,
    ]
}

/// The photo and video extensions: `{photo: [...], video: [...]}`.
#[wasm_bindgen]
pub fn media_extensions() -> String {
    json!({ "photo": media::PHOTO_EXTENSIONS, "video": media::VIDEO_EXTENSIONS }).to_string()
}

/// The first bytes of a blob needed to open a reader.
#[wasm_bindgen]
pub fn blob_header_len() -> u32 {
    BLOB_HEADER_LEN as u32
}

/// A ZIP archive being streamed (see `kerosene_client::zip`).
#[wasm_bindgen]
pub struct Zip(Option<kerosene_client::zip::ZipWriter>);

#[wasm_bindgen]
impl Zip {
    /// Starts an archive.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Zip {
        Zip(Some(kerosene_client::zip::ZipWriter::new()))
    }

    fn w(&mut self) -> Result<&mut kerosene_client::zip::ZipWriter, JsError> {
        self.0.as_mut().ok_or_else(|| JsError::new("zip finished"))
    }

    /// A folder entry; returns its bytes.
    pub fn dir(&mut self, name: &str, mtime: u32) -> Result<Uint8Array, JsError> {
        Ok(Uint8Array::from(&self.w()?.add_dir(name, mtime).map_err(js)?[..]))
    }

    /// Starts a file; returns its local header.
    pub fn begin(&mut self, name: &str, size: f64, mtime: u32) -> Result<Uint8Array, JsError> {
        let size = whole(size)?;
        Ok(Uint8Array::from(
            &self.w()?.begin_file(name, size, mtime).map_err(js)?[..],
        ))
    }

    /// Accounts for file bytes the caller passes on unchanged.
    pub fn data(&mut self, chunk: &[u8]) -> Result<(), JsError> {
        self.w()?.data(chunk).map_err(js)
    }

    /// Ends the file; returns its data descriptor.
    pub fn end(&mut self) -> Result<Uint8Array, JsError> {
        Ok(Uint8Array::from(&self.w()?.end_file().map_err(js)?[..]))
    }

    /// The central directory: the archive's last bytes.
    pub fn finish(&mut self) -> Result<Uint8Array, JsError> {
        let w = self.0.take().ok_or_else(|| JsError::new("zip finished"))?;
        Ok(Uint8Array::from(&w.finish().map_err(js)?[..]))
    }
}

impl Default for Zip {
    fn default() -> Self {
        Self::new()
    }
}

/// Renders a QR code for `text` as an SVG string, so the trusted browser
/// builds the Add-a-device QR (carrying CA fingerprint and rollback anchor)
/// locally rather than trusting a server-generated code.
#[wasm_bindgen]
pub fn qr_svg(text: &str) -> Result<String, JsError> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(js)?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .build())
}
