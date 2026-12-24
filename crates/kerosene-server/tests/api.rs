//! API tests against the router, without the network layer, driven by an
//! E2EE client written here the way the browser works: it proves the
//! password with K_auth, opens the index with K_server, loads and checks
//! every record, seals its own writes and uploads, and decrypts what it
//! downloads. The server sees none of the keys that read data.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    BLOB_HEADER_LEN, BlobDecryptor, BlobEncryptor, BlobId, Ciphertext, FileKey, NodeId, Password,
    PublicParams, VaultHeader, VaultKeys, WrappedFileKey, testing,
};
use kerosene_server::b64;
use kerosene_server::state::{AppState, Config};
use kerosene_vault::store::{BlobRef, DerivativeRef, NodeRow, Snapshot};
use kerosene_vault::{Edit, NewFile, OnConflict, OpenOptions, Tree, Vault};
use serde_json::{Value, json};
use sha2::Digest;
use tower::ServiceExt;

const PW: &str = "server test password";

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "server-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn new_state(dir: &Path) -> AppState {
    AppState::new(Config {
        data_dir: dir.to_path_buf(),
        allowed_hosts: ["localhost".to_owned()].into(),
        idle_lock: Duration::from_secs(900),
        listen: vec![
            "127.0.0.1:8443".parse().unwrap(),
            "192.168.1.20:8443".parse().unwrap(),
        ],
        backup_dir: None,
        backup_every: None,
        backup_keep: kerosene_vault::DEFAULT_KEEP_GENERATIONS,
        drop_quota: kerosene_vault::DEFAULT_DROP_QUOTA,
    })
}

/// One browser tab or device.
struct Client {
    app: axum::Router,
    cookie: Option<String>,
    keys: Option<VaultKeys>,
    tree: Option<Tree>,
}

struct T {
    state: AppState,
    dir: PathBuf,
    app: axum::Router,
}

impl T {
    fn new(name: &str) -> T {
        let dir = scratch(name);
        let opts = OpenOptions {
            seen_dir: None,
            enforce_kdf_floor: false,
            accept_older_state: false,
        };
        let params = testing::insecure_params(256, 1, 1).unwrap();
        drop(Vault::init(&dir, &Password::new(PW).unwrap(), params, &opts).unwrap());
        let state = new_state(&dir);
        T {
            app: kerosene_server::router(state.clone()),
            state,
            dir,
        }
    }

    fn client(&self) -> Client {
        Client {
            app: self.app.clone(),
            cookie: None,
            keys: None,
            tree: None,
        }
    }
}

impl Client {
    async fn send(&self, req: Request<Body>) -> (StatusCode, HeaderMap, Bytes) {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        (
            parts.status,
            parts.headers,
            body.collect().await.unwrap().to_bytes(),
        )
    }

    fn req(&self, method: &str, uri: &str) -> axum::http::request::Builder {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "localhost:8443");
        if method != "GET" {
            b = b.header("x-kerosene", "1");
        }
        if let Some(c) = &self.cookie {
            b = b.header("cookie", c);
        }
        b
    }

    async fn json(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let b = self.req(method, uri).header("content-type", "application/json");
        let body = body.map_or(Body::empty(), |v| Body::from(v.to_string()));
        let (s, _, bytes) = self.send(b.body(body).unwrap()).await;
        (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn take_cookie(&mut self, h: &HeaderMap) {
        if let Some(c) = h.get("set-cookie") {
            let c = c.to_str().unwrap();
            assert!(
                c.contains("HttpOnly") && c.contains("Secure") && c.contains("SameSite=Strict"),
                "{c}"
            );
            self.cookie = Some(c.split(';').next().unwrap().to_owned());
        }
    }

    /// The browser's unlock: public parameters, one Argon2id run, the
    /// proof, the header (checked: its MAC), then K_server.
    async fn unlock(&mut self, pw: &str) -> StatusCode {
        let (_, status) = self.json("GET", "/api/status", None).await;
        let params =
            PublicParams::from_bytes(&b64::decode(status["params"].as_str().unwrap()).unwrap()).unwrap();
        let pk = params.derive(&Password::new(pw).unwrap()).unwrap();
        let (s, h, header) = self
            .raw(
                "POST",
                "/api/unlock/proof?target=password",
                pk.auth_key().unwrap().as_slice(),
            )
            .await;
        if s != StatusCode::OK {
            return s;
        }
        self.take_cookie(&h);
        let header = VaultHeader::parse(&header).unwrap();
        let keys = header.unlock_with_password_keys(&pk).unwrap();
        let (s, _, _) = self
            .raw("POST", "/api/unlock/key", keys.server_key().unwrap().as_slice())
            .await;
        if s == StatusCode::OK {
            let (s2, _, secret) = self.raw("GET", "/api/session/secret", &[]).await;
            assert_eq!((s2, secret.len()), (StatusCode::OK, 32));
            self.keys = Some(keys);
        }
        s
    }

    /// A request with a raw body, for the key steps.
    async fn raw(&self, method: &str, uri: &str, body: &[u8]) -> (StatusCode, HeaderMap, Bytes) {
        let req = self
            .req(method, uri)
            .header("content-type", "application/octet-stream")
            .body(Body::from(body.to_vec()))
            .unwrap();
        self.send(req).await
    }

    async fn records_json(&self) -> Value {
        let (s, v) = self.json("GET", "/api/records?since=0", None).await;
        assert_eq!(s, StatusCode::OK);
        v
    }

    /// Loads and checks the tree from the server's records.
    async fn load(&mut self) -> Result<(), kerosene_vault::Error> {
        let v = self.records_json().await;
        let tree = Tree::load(self.keys.as_ref().unwrap(), snapshot(&v), None)?;
        self.tree = Some(tree);
        Ok(())
    }

    fn tree(&self) -> &Tree {
        self.tree.as_ref().unwrap()
    }

    /// Seals an edit and sends it. Returns the HTTP status.
    async fn change(&mut self, f: impl FnOnce(&mut Edit<'_>)) -> StatusCode {
        let prepared = {
            let mut e = self.tree().edit(1_700_000_000_000);
            f(&mut e);
            e.finish(self.keys.as_ref().unwrap(), &mut kerosene_vault::os_rng())
                .unwrap()
        };
        let (s, v) = self
            .json("POST", "/api/write", Some(write_json(&prepared.write)))
            .await;
        if s == StatusCode::OK {
            self.tree
                .as_mut()
                .unwrap()
                .commit(prepared, v["seq"].as_u64().unwrap())
                .unwrap();
        }
        s
    }

    async fn patch(&self, id: &str, offset: u64, body: Vec<u8>) -> (StatusCode, Value) {
        let req = self
            .req("PATCH", &format!("/api/uploads/{id}"))
            .header("upload-offset", offset)
            .body(Body::from(body))
            .unwrap();
        let (s, _, b) = self.send(req).await;
        (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    /// Seals `data` as a padded blob and returns it with its key.
    fn seal(&self, data: &[u8]) -> (BlobId, FileKey, Vec<u8>) {
        let mut rng = kerosene_vault::os_rng();
        let blob = BlobId::generate(&mut rng);
        let key = FileKey::generate(&mut rng).unwrap();
        let mut ct = Ciphertext::new();
        let mut enc = BlobEncryptor::new_padded(&key, &blob, data.len() as u64, &mut ct).unwrap();
        enc.update(data, &mut ct).unwrap();
        enc.finish(&mut ct).unwrap();
        (blob, key, ct.as_bytes().to_vec())
    }

    /// Uploads a file and adds it to `parent`. Returns its node ID.
    async fn upload(&mut self, parent: NodeId, name: &str, data: &[u8]) -> NodeId {
        let (blob, key, sealed) = self.seal(data);
        let (s, up) = self
            .json(
                "POST",
                "/api/uploads",
                Some(json!({"blob": blob.to_string(), "length": sealed.len()})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{up}");
        let (s, v) = self.patch(up["id"].as_str().unwrap(), 0, sealed).await;
        assert_eq!((s, v["done"].clone()), (StatusCode::OK, json!(true)), "{v}");
        let wrapped = self
            .keys
            .as_ref()
            .unwrap()
            .wrap_file_key(&mut kerosene_vault::os_rng(), &key, &blob);
        let mut id = None;
        let s = self
            .change(|e| {
                id = Some(
                    e.add_file(
                        &parent,
                        name,
                        NewFile {
                            size: data.len() as u64,
                            modified_ms: 1,
                            blob,
                            key: wrapped,
                            padded: true,
                        },
                        OnConflict::Fail,
                    )
                    .unwrap()
                    .0,
                );
            })
            .await;
        assert_eq!(s, StatusCode::OK);
        id.unwrap()
    }

    /// Downloads plaintext bytes `[a, b]` of a file the way the service
    /// worker will: a Range read of whole sealed chunks, then decryption.
    async fn read(&self, node: &NodeId, a: u64, b: u64) -> Vec<u8> {
        let e = self.tree().get(node).unwrap();
        let blob = e.blob.as_ref().unwrap();
        let fk = self
            .keys
            .as_ref()
            .unwrap()
            .unwrap_file_key(&blob.key, &blob.id)
            .unwrap();
        let get = |range: String| async move {
            let req = self
                .req("GET", &format!("/api/blobs/{}", blob.id))
                .header("range", range)
                .body(Body::empty())
                .unwrap();
            let (s, h, body) = self.send(req).await;
            assert_eq!(s, StatusCode::PARTIAL_CONTENT);
            assert_eq!(h["cache-control"], "no-store");
            body
        };
        let header = get(format!("bytes=0-{}", BLOB_HEADER_LEN - 1)).await;
        let dec =
            BlobDecryptor::with_exact_len(&fk, &blob.id, &header, blob.len, e.record.size.unwrap()).unwrap();
        let layout = dec.layout();
        let (first, last) = (layout.chunk_for_offset(a), layout.chunk_for_offset(b));
        let (start, _) = layout.chunk_range(first);
        let (end_off, end_len) = layout.chunk_range(last);
        let sealed = get(format!("bytes={start}-{}", end_off + end_len as u64 - 1)).await;
        let mut out = Vec::new();
        let mut chunk = SecretBuf::new(kerosene_crypto::CHUNK_SIZE).unwrap();
        let mut at = 0usize;
        for i in first..=last {
            let (_, len) = layout.chunk_range(i);
            dec.open_chunk(i, &sealed[at..at + len], &mut chunk).unwrap();
            out.extend_from_slice(chunk.as_slice());
            at += len;
        }
        let base = (first * kerosene_crypto::CHUNK_SIZE as u64) as usize;
        out[a as usize - base..=b as usize - base].to_vec()
    }
}

fn hex16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn blob_ref(v: &Value) -> BlobRef {
    BlobRef {
        id: BlobId::from_bytes(hex16(v["id"].as_str().unwrap())),
        key: WrappedFileKey::from_bytes(&b64::decode(v["key"].as_str().unwrap()).unwrap()).unwrap(),
        len: v["len"].as_u64().unwrap(),
    }
}

/// The client side of `/api/records`.
fn snapshot(v: &Value) -> Snapshot {
    Snapshot {
        seq: v["seq"].as_u64().unwrap(),
        state: v["state"].as_str().map(|s| b64::decode(s).unwrap()),
        nodes: v["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| NodeRow {
                id: NodeId::from_bytes(hex16(n["id"].as_str().unwrap())),
                seq: n["seq"].as_u64().unwrap(),
                name_tag: b64::decode(n["tag"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                record: b64::decode(n["record"].as_str().unwrap()).unwrap(),
                blob: n.get("blob").map(blob_ref),
                derivatives: n
                    .get("derivatives")
                    .and_then(|d| d.as_array())
                    .into_iter()
                    .flatten()
                    .map(|d| DerivativeRef {
                        kind: d["kind"].as_u64().unwrap() as u8,
                        blob: blob_ref(d),
                    })
                    .collect(),
                needs_media: n["needs_media"].as_bool().unwrap_or(false),
            })
            .collect(),
        deleted: Vec::new(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn write_json(w: &kerosene_vault::Write) -> Value {
    json!({
        "base_seq": w.base_seq,
        "upserts": w.upserts.iter().map(|n| {
            let mut v = json!({
                "id": hex(n.id.as_bytes()),
                "tag": b64::encode(&n.name_tag),
                "record": b64::encode(&n.record),
                "needs_media": n.needs_media,
                "derivatives": n.derivatives.iter().map(|(k, b, key)| json!({"kind": k, "id": b.to_string(), "key": b64::encode(key.as_bytes())})).collect::<Vec<_>>(),
            });
            if let Some((b, k)) = &n.blob {
                v["blob"] = json!({"id": b.to_string(), "key": b64::encode(k.as_bytes())});
            }
            v
        }).collect::<Vec<_>>(),
        "deletes": w.deletes.iter().map(|d| hex(d.as_bytes())).collect::<Vec<_>>(),
        "state": b64::encode(&w.state),
    })
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 % 251) as u8).collect()
}

#[tokio::test]
async fn locked_server_guards_and_two_step_unlock() {
    let t = T::new("guards");
    let mut c = t.client();
    assert_eq!(
        c.json("GET", "/api/records", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, v) = c.json("GET", "/api/status", None).await;
    assert_eq!(
        (v["unlocked"].clone(), v["e2ee"].clone()),
        (json!(false), json!(true))
    );
    assert_eq!(
        b64::decode(v["params"].as_str().unwrap()).unwrap().len(),
        PublicParams::LEN
    );
    // Service-worker URLs are never answered with the app's HTML.
    let (status, h, _) = c
        .raw("GET", "/vault/file/00112233445566778899aabbccddeeff", b"")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        h["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );

    // Unknown Host (DNS rebinding) is refused before anything else.
    let req = Request::builder()
        .uri("/api/status")
        .header("host", "evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(c.send(req).await.0, StatusCode::MISDIRECTED_REQUEST);
    // State-changing calls need the CSRF header and a same-origin Origin.
    let req = Request::builder()
        .method("POST")
        .uri("/api/unlock/proof")
        .header("host", "localhost")
        .body(Body::empty())
        .unwrap();
    assert_eq!(c.send(req).await.0, StatusCode::FORBIDDEN);
    let req = c
        .req("POST", "/api/unlock/proof")
        .header("origin", "https://evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(c.send(req).await.0, StatusCode::FORBIDDEN);

    // K_server without a proof is refused; a wrong password is too, and
    // the next attempt is rate limited.
    let (s, _, _) = c.raw("POST", "/api/unlock/key", &[0; 32]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = c.raw("POST", "/api/unlock/proof", &[0; 31]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a key of the wrong length");
    assert_eq!(c.unlock("wrong").await, StatusCode::UNAUTHORIZED);
    assert_eq!(c.unlock(PW).await, StatusCode::TOO_MANY_REQUESTS);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    assert!(t.state.unlocked().is_some());

    let (s, h, _) = c
        .send(c.req("GET", "/api/records").body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["cache-control"], "no-store");
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src 'self'")
    );
    c.load().await.unwrap();
    assert_eq!(c.tree().seq(), 1);

    // The reload secret: per session, only while unlocked.
    let (_, _, s1) = c.raw("GET", "/api/session/secret", &[]).await;
    let mut d = t.client();
    assert_eq!(
        d.unlock(PW).await,
        StatusCode::OK,
        "a second device while unlocked"
    );
    let (_, _, s2) = d.raw("GET", "/api/session/secret", &[]).await;
    assert_ne!(s1, s2);
    // The binary feed carries what the JSON form carries.
    let (_, _, bin) = c.raw("GET", "/api/records.bin?since=0", &[]).await;
    let feed = kerosene_client::feed::decode(&bin).unwrap();
    let json_snap = snapshot(&c.records_json().await);
    assert_eq!(feed.seq, json_snap.seq);
    assert_eq!(feed.nodes.len(), json_snap.nodes.len());
    assert_eq!(feed.state, json_snap.state);
    assert!(Tree::load(c.keys.as_ref().unwrap(), feed, None).is_ok());
    // A proven session with the wrong K_server is refused.
    let mut e = t.client();
    let (_, status) = e.json("GET", "/api/status", None).await;
    let params = PublicParams::from_bytes(&b64::decode(status["params"].as_str().unwrap()).unwrap()).unwrap();
    let auth = params
        .derive(&Password::new(PW).unwrap())
        .unwrap()
        .auth_key()
        .unwrap();
    let (_, h, _) = e.raw("POST", "/api/unlock/proof", auth.as_slice()).await;
    e.take_cookie(&h);
    let (s, _, _) = e.raw("POST", "/api/unlock/key", &[7; 32]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(
        e.json("GET", "/api/records", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    // A forged cookie is nobody.
    e.cookie = Some(format!("kerosene_session={}", "0".repeat(64)));
    assert_eq!(
        e.json("GET", "/api/records", None).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Lock ends every session and wipes every secret.
    assert_eq!(c.json("POST", "/api/lock", None).await.0, StatusCode::OK);
    assert_eq!(
        c.json("GET", "/api/records", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        d.raw("GET", "/api/session/secret", &[]).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(t.state.unlocked().is_none());
}

#[tokio::test]
async fn writes_uploads_ranges_and_conflicts() {
    let t = T::new("writes");
    let mut c = t.client();
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    c.load().await.unwrap();
    let root = c.tree().files_root();
    let mut folder = None;
    assert_eq!(
        c.change(|e| folder = Some(e.mkdir(&root, "Belgeler").unwrap()))
            .await,
        StatusCode::OK
    );
    let folder = folder.unwrap();
    let content = data(3 * 65536 + 777);
    let file = c.upload(folder, "çiçek.bin", &content).await;
    assert_eq!(c.read(&file, 0, 9).await, content[..10]);
    assert_eq!(c.read(&file, 65530, 131080).await, content[65530..=131080]);
    let n = content.len() as u64 - 1;
    assert_eq!(c.read(&file, n - 5, n).await, content[n as usize - 5..]);

    // Another tab, behind by one write, is refused whole with 409.
    let mut other = t.client();
    assert_eq!(other.unlock(PW).await, StatusCode::OK);
    other.load().await.unwrap();
    assert_eq!(
        c.change(|e| e.rename(&file, "renamed.bin").unwrap()).await,
        StatusCode::OK
    );
    let (s, v) = {
        let prepared = {
            let mut e = other.tree().edit(1_700_000_000_000);
            e.mkdir(&root, "late").unwrap();
            e.finish(other.keys.as_ref().unwrap(), &mut kerosene_vault::os_rng())
                .unwrap()
        };
        other
            .json("POST", "/api/write", Some(write_json(&prepared.write)))
            .await
    };
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["seq"], c.tree().seq());
    // It reloads and sees the rename.
    other.load().await.unwrap();
    assert_eq!(other.tree().get(&file).unwrap().name(), "renamed.bin");

    // Only referenced blobs are served; a made-up ID is not.
    let (s, _, _) = c
        .send(
            c.req("GET", &format!("/api/blobs/{}", "ab".repeat(16)))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Trash and purge: the blob file goes.
    let blob = c.tree().get(&file).unwrap().blob.clone().unwrap().id;
    let path = t.dir.join("blobs").join(blob.relative_path());
    assert!(path.exists());
    assert_eq!(c.change(|e| e.trash(&[folder]).unwrap()).await, StatusCode::OK);
    assert_eq!(
        c.change(|e| {
            e.empty_trash().unwrap();
        })
        .await,
        StatusCode::OK
    );
    assert!(!path.exists());
    let (s, _, _) = c
        .send(
            c.req("GET", &format!("/api/blobs/{blob}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A delta from the last change number carries the deletions.
    let (_, v) = c
        .json("GET", &format!("/api/records?since={}", c.tree().seq() - 1), None)
        .await;
    assert_eq!(v["deleted"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn uploads_resume_and_pipeline_out_of_order() {
    let t = T::new("pipeline");
    let mut c = t.client();
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    c.load().await.unwrap();
    let (blob, _key, sealed) = c.seal(&data(3 * 65536 + 11));
    let (_, up) = c
        .json(
            "POST",
            "/api/uploads",
            Some(json!({"blob": blob.to_string(), "length": sealed.len()})),
        )
        .await;
    let id = up["id"].as_str().unwrap().to_owned();
    // A length no blob can have is refused at once.
    let (s, _) = c
        .json(
            "POST",
            "/api/uploads",
            Some(json!({"blob": "cd".repeat(16), "length": 30})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Part 2 first; part 1 only 200 ms later.
    let split = 65536 + 3;
    let second = c.patch(&id, split as u64, sealed[split..].to_vec());
    let first = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        c.patch(&id, 0, sealed[..split].to_vec()).await
    };
    let ((s2, v2), (s1, v1)) = tokio::join!(second, first);
    assert_eq!((s1, v1["offset"].as_u64()), (StatusCode::OK, Some(split as u64)));
    assert_eq!((s2, v2["done"].clone()), (StatusCode::OK, json!(true)));

    // Resume after lock and unlock: what was checkpointed survives.
    let (blob2, _, sealed2) = c.seal(&data(5 * 65536));
    let (_, up) = c
        .json(
            "POST",
            "/api/uploads",
            Some(json!({"blob": blob2.to_string(), "length": sealed2.len()})),
        )
        .await;
    let id2 = up["id"].as_str().unwrap().to_owned();
    let (s, _) = c.patch(&id2, 0, sealed2[..100_000].to_vec()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(c.json("POST", "/api/lock", None).await.0, StatusCode::OK);
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    let (_, v) = c.json("GET", &format!("/api/uploads/{id2}"), None).await;
    let at = v["offset"].as_u64().unwrap();
    assert_eq!(at, 100_000, "checkpointed at lock");
    let (s, v) = c.patch(&id2, at, sealed2[at as usize..].to_vec()).await;
    assert_eq!((s, v["done"].clone()), (StatusCode::OK, json!(true)));
    // A blob with a header for another ID is refused at completion.
    let (blob3, _, mut sealed3) = c.seal(&data(1000));
    sealed3[12] ^= 1;
    let (_, up) = c
        .json(
            "POST",
            "/api/uploads",
            Some(json!({"blob": blob3.to_string(), "length": sealed3.len()})),
        )
        .await;
    let (s, _) = c.patch(up["id"].as_str().unwrap(), 0, sealed3).await;
    assert_eq!(s, StatusCode::CONFLICT);
}

/// A hostile server: the client refuses records that were replayed,
/// dropped or moved, and a state older than one it has seen.
#[tokio::test]
async fn a_tampered_server_is_refused() {
    let t = T::new("tamper");
    let mut c = t.client();
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    c.load().await.unwrap();
    let root = c.tree().files_root();
    let mut a = None;
    c.change(|e| a = Some(e.mkdir(&root, "a").unwrap())).await;
    let a = a.unwrap();
    let before = c.records_json().await;
    c.change(|e| e.rename(&a, "b").unwrap()).await;
    let now = c.records_json().await;
    let keys = c.keys.as_ref().unwrap();
    let a_hex = hex(a.as_bytes());
    let find = |v: &Value| {
        v["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .position(|n| n["id"] == a_hex)
            .unwrap()
    };

    assert!(Tree::load(keys, snapshot(&now), None).is_ok());
    // Replay: the old record (and its old tag) of node a.
    let mut replay = now.clone();
    let i = find(&replay);
    replay["nodes"][i] = before["nodes"][find(&before)].clone();
    assert!(
        Tree::load(keys, snapshot(&replay), None).is_err(),
        "replayed record accepted"
    );
    // Drop node a.
    let mut dropped = now.clone();
    dropped["nodes"].as_array_mut().unwrap().remove(find(&now));
    assert!(
        Tree::load(keys, snapshot(&dropped), None).is_err(),
        "dropped record accepted"
    );
    // Move a record onto another node.
    let mut moved = now.clone();
    let other = (find(&now) + 1) % now["nodes"].as_array().unwrap().len();
    moved["nodes"][find(&now)]["record"] = now["nodes"][other]["record"].clone();
    assert!(
        Tree::load(keys, snapshot(&moved), None).is_err(),
        "moved record accepted"
    );
    // The whole older state, to a client that saw the newer one.
    assert!(Tree::load(keys, snapshot(&before), Some(now["seq"].as_u64().unwrap())).is_err());
    assert!(
        Tree::load(keys, snapshot(&before), None).is_ok(),
        "consistent on its own"
    );
}

#[tokio::test]
async fn header_upload_changes_the_password() {
    let t = T::new("header");
    let mut c = t.client();
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    let (_, status) = c.json("GET", "/api/status", None).await;
    let params = PublicParams::from_bytes(&b64::decode(status["params"].as_str().unwrap()).unwrap()).unwrap();
    let old_auth = params
        .derive(&Password::new(PW).unwrap())
        .unwrap()
        .auth_key()
        .unwrap();
    let mut header = kerosene_vault::read_header(&t.dir).unwrap();
    let base: [u8; 32] = sha2::Sha256::digest(header.to_bytes().as_bytes()).into();
    header
        .change_password(
            &mut kerosene_vault::os_rng(),
            c.keys.as_ref().unwrap(),
            &Password::new("new one").unwrap(),
            testing::insecure_params(256, 1, 1).unwrap(),
        )
        .unwrap();
    let body = |auth: &SecretBuf| {
        json!({
            "header": b64::encode(header.to_bytes().as_bytes()),
            "base": b64::encode(&base),
            "target": "password",
            "auth": b64::encode(auth.as_slice()),
        })
    };
    let wrong = SecretBuf::from_slice(&[1; 32]).unwrap();
    assert_eq!(
        c.json("PUT", "/api/header", Some(body(&wrong))).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        c.json("PUT", "/api/header", Some(body(&old_auth))).await.0,
        StatusCode::OK
    );
    assert_eq!(c.json("POST", "/api/lock", None).await.0, StatusCode::OK);
    assert_eq!(c.unlock(PW).await, StatusCode::UNAUTHORIZED);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(c.unlock("new one").await, StatusCode::OK);
}

/// A request that is still finishing keeps the locked vault open: an unlock
/// right after the lock waits for it.
#[tokio::test]
async fn unlock_waits_for_the_locked_vault_to_close() {
    let t = T::new("relock");
    let mut c = t.client();
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    let request = t.state.unlocked().unwrap();
    assert_eq!(c.json("POST", "/api/lock", None).await.0, StatusCode::OK);
    let finish = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(700));
        drop(request);
    });
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    finish.join().unwrap();
    std::fs::remove_dir_all(&t.dir).unwrap();
}

/// A panic while an unlock waits for the old vault to close wins: the unlock
/// is refused at once, also when the old vault closes right after the panic.
#[tokio::test]
async fn panic_ends_a_waiting_unlock() {
    for closes in [true, false] {
        let t = T::new("panic-relock");
        let mut c = t.client();
        assert_eq!(c.unlock(PW).await, StatusCode::OK);
        let server_key = c.keys.as_ref().unwrap().server_key().unwrap();
        let header = kerosene_vault::read_header(&t.dir).unwrap();
        let pk = header
            .public_params()
            .unwrap()
            .derive(&Password::new(PW).unwrap())
            .unwrap();
        let mut request = t.state.unlocked();
        assert_eq!(c.json("POST", "/api/lock", None).await.0, StatusCode::OK);
        let (s, h, _) = c
            .raw(
                "POST",
                "/api/unlock/proof?target=password",
                pk.auth_key().unwrap().as_slice(),
            )
            .await;
        assert_eq!(s, StatusCode::OK);
        c.take_cookie(&h);

        let state = t.state.clone();
        let panic = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            state.panic_local(None);
            if closes {
                request = None;
            }
            (request, std::time::Instant::now())
        });
        let (s, _, _) = c.raw("POST", "/api/unlock/key", server_key.as_slice()).await;
        let (request, panicked) = panic.join().unwrap();
        assert_eq!(s, StatusCode::CONFLICT, "closes: {closes}");
        assert!(panicked.elapsed() < Duration::from_secs(5), "closes: {closes}");
        assert!(t.state.unlocked().is_none());
        let (s, _) = c.json("GET", "/api/records?since=0", None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        drop(request);
        assert_eq!(c.unlock(PW).await, StatusCode::OK);
        std::fs::remove_dir_all(&t.dir).unwrap();
    }
}

/// The same while the vault is open for another session: the panic comes after
/// the unlock has started and before it finishes.
#[tokio::test]
async fn panic_ends_an_unlock_of_an_open_vault() {
    let t = T::new("panic-open");
    let mut c = t.client();
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    let server_key = c.keys.as_ref().unwrap().server_key().unwrap();
    let header = kerosene_vault::read_header(&t.dir).unwrap();
    let pk = header
        .public_params()
        .unwrap()
        .derive(&Password::new(PW).unwrap())
        .unwrap();
    let mut second = t.client();
    let (s, h, _) = second
        .raw(
            "POST",
            "/api/unlock/proof?target=password",
            pk.auth_key().unwrap().as_slice(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    second.take_cookie(&h);

    // The unlock waits for the store to compare its key; the panic ends the
    // sessions first and then waits for the store as well.
    let (state, unlocked) = (t.state.clone(), t.state.unlocked().unwrap());
    let (held, holding) = std::sync::mpsc::channel();
    let panic = std::thread::spawn(move || {
        let store = unlocked.store.lock().unwrap();
        held.send(()).unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let panicking = state.clone();
        let panic = std::thread::spawn(move || panicking.panic_local(None));
        while state.unlocked().is_some() {
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(store);
        drop(unlocked);
        panic.join().unwrap();
    });
    holding.recv().unwrap();
    let (s, _, _) = second.raw("POST", "/api/unlock/key", server_key.as_slice()).await;
    panic.join().unwrap();
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(t.state.unlocked().is_none());
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    let (s, _) = second.json("GET", "/api/records?since=0", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    std::fs::remove_dir_all(&t.dir).unwrap();
}

/// Adding a device: the CA certificate is public, the setup links are not.
#[tokio::test]
async fn device_setup_links_and_ca_download() {
    let t = T::new("devices");
    let mut c = t.client();
    let fp = kerosene_server::tls::generate(&t.state.config().data_dir, &["localhost".to_owned()]).unwrap();
    let (s, h, body) = c.send(c.req("GET", "/ca.crt").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "application/x-x509-ca-cert");
    assert!(body.starts_with(b"-----BEGIN CERTIFICATE-----"));
    assert_eq!(
        c.json("GET", "/api/devices", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    let (s, v) = c.json("GET", "/api/devices", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["fingerprint"], fp);
    let links = v["links"].as_array().unwrap();
    assert_eq!(links.len(), 1, "the LAN address only, not 127.0.0.1: {v}");
    let want = format!(
        "https://192.168.1.20:8443/setup#fp={}",
        fp.replace(':', "").to_lowercase()
    );
    assert_eq!(links[0]["url"], want);

    // When the certificate includes <hostname>.local, /api/devices leads with
    // .local + &fb=<ip>:<port> and exposes the IP fallback link.
    let fp2 = kerosene_server::tls::generate(
        &t.state.config().data_dir,
        &["localhost".to_owned(), "vaultbox.local".to_owned()],
    )
    .unwrap();
    let (s2, v2) = c.json("GET", "/api/devices", None).await;
    assert_eq!(s2, StatusCode::OK);
    let links2 = v2["links"].as_array().unwrap();
    assert_eq!(links2.len(), 1);
    assert_eq!(links2[0]["address"], "vaultbox.local:8443");
    let fp2_hex = fp2.replace(':', "").to_lowercase();
    assert_eq!(
        links2[0]["url"],
        format!("https://vaultbox.local:8443/setup#fp={fp2_hex}&fb=192.168.1.20:8443")
    );
    let fbs = links2[0]["fallbacks"].as_array().unwrap();
    assert_eq!(fbs.len(), 1);
    assert_eq!(fbs[0]["address"], "192.168.1.20:8443");
    assert_eq!(
        fbs[0]["url"],
        format!("https://192.168.1.20:8443/setup#fp={fp2_hex}")
    );
}

#[tokio::test]
async fn header_upload_enables_hardware_2fa_and_rejects_password_only() {
    let t = T::new("hw2fa-api");
    let mut c = t.client();
    let (_, s0) = c.json("GET", "/api/status", None).await;
    assert!(s0["hw_factor"].is_null());

    assert_eq!(c.unlock(PW).await, StatusCode::OK);
    let params = PublicParams::from_bytes(&b64::decode(s0["params"].as_str().unwrap()).unwrap()).unwrap();
    let old_auth = params
        .derive(&Password::new(PW).unwrap())
        .unwrap()
        .auth_key()
        .unwrap();

    let hw_params = kerosene_crypto::HwFactorParams {
        prf_salt: [0x33; 32],
        cred_id: vec![0xde, 0xad, 0xbe, 0xef],
        rp_id: Some("localhost".to_owned()),
    };
    let hw_secret = [0x77; 32];
    let mut header = kerosene_vault::read_header(&t.dir).unwrap();
    let base: [u8; 32] = sha2::Sha256::digest(header.to_bytes().as_bytes()).into();
    header
        .change_password_with_hw(
            &mut kerosene_vault::os_rng(),
            c.keys.as_ref().unwrap(),
            &Password::new(PW).unwrap(),
            testing::insecure_params(256, 1, 1).unwrap(),
            &hw_params,
            &hw_secret,
        )
        .unwrap();
    let body = json!({
        "header": b64::encode(header.to_bytes().as_bytes()),
        "base": b64::encode(&base),
        "target": "password",
        "auth": b64::encode(old_auth.as_slice()),
    });
    assert_eq!(c.json("PUT", "/api/header", Some(body)).await.0, StatusCode::OK);
    assert_eq!(c.json("POST", "/api/lock", None).await.0, StatusCode::OK);

    // Status advertises the public PRF parameters.
    let (_, s1) = c.json("GET", "/api/status", None).await;
    assert_eq!(s1["hw_factor"]["prf_salt"], b64::encode(&hw_params.prf_salt));
    assert_eq!(s1["hw_factor"]["cred_id"], b64::encode(&hw_params.cred_id));
    assert_eq!(s1["hw_factor"]["rp_id"], "localhost");

    // Password-only unlock proof is rejected (401).
    assert_eq!(c.unlock(PW).await, StatusCode::UNAUTHORIZED);
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // Password + hardware secret proof succeeds.
    let p1 = PublicParams::from_bytes(&b64::decode(s1["params"].as_str().unwrap()).unwrap()).unwrap();
    let pk_hw = p1
        .derive_with_hw(&Password::new(PW).unwrap(), &hw_secret)
        .unwrap();
    let auth_hw = pk_hw.auth_key().unwrap();
    let req = c
        .req("POST", "/api/unlock/proof?target=password")
        .header("content-type", "application/octet-stream")
        .body(Body::from(auth_hw.as_slice().to_vec()))
        .unwrap();
    let (status, headers, hdr_bytes) = c.send(req).await;
    assert_eq!(status, StatusCode::OK);
    let cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    c.cookie = Some(cookie);
    let opened = VaultHeader::parse(&hdr_bytes)
        .unwrap()
        .unlock_with_password_keys(&pk_hw)
        .unwrap();
    let req = c
        .req("POST", "/api/unlock/key")
        .header("content-type", "application/octet-stream")
        .body(Body::from(opened.server_key().unwrap().as_slice().to_vec()))
        .unwrap();
    assert_eq!(c.send(req).await.0, StatusCode::OK);
}
