//! The data a server and a client exchange: nodes as stored, snapshots and
//! deltas, and writes (FORMAT.md 11). No I/O.

use kerosene_crypto::{BlobId, NodeId, WrappedFileKey};

/// A blob as the index keeps it: ID, wrapped key, file length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobRef {
    /// The blob ID.
    pub id: BlobId,
    /// Its file key, wrapped under `K_wrap`.
    pub key: WrappedFileKey,
    /// The blob file's length in bytes (ciphertext).
    pub len: u64,
}

/// A thumbnail (kind 1) or preview (kind 2) blob of a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivativeRef {
    /// 1 thumbnail, 2 preview.
    pub kind: u8,
    /// The blob.
    pub blob: BlobRef,
}

/// One node as the server stores it.
#[derive(Clone, Debug)]
pub struct NodeRow {
    /// Node ID.
    pub id: NodeId,
    /// Change number of the write that last touched it.
    pub seq: u64,
    /// The name tag (FORMAT.md 11.6).
    pub name_tag: [u8; 32],
    /// The sealed record (FORMAT.md 11.5).
    pub record: Vec<u8>,
    /// The file's blob.
    pub blob: Option<BlobRef>,
    /// Thumbnail and preview.
    pub derivatives: Vec<DerivativeRef>,
    /// Still waits for thumbnails.
    pub needs_media: bool,
}

/// What changed since a change number, or everything (`since` = 0).
pub struct Snapshot {
    /// The current change number.
    pub seq: u64,
    /// The sealed state record; `None` only for a vault with no writes yet.
    pub state: Option<Vec<u8>>,
    /// Nodes written after `since`.
    pub nodes: Vec<NodeRow>,
    /// Nodes deleted after `since` (empty for a full snapshot).
    pub deleted: Vec<NodeId>,
}

/// A node to add or replace in a [`Write`].
#[derive(Clone, Debug)]
pub struct NodeWrite {
    /// Node ID.
    pub id: NodeId,
    /// Its name tag.
    pub name_tag: [u8; 32],
    /// Its sealed record.
    pub record: Vec<u8>,
    /// The file's blob: for a new node, a blob just uploaded; for an existing
    /// node, the blob it already has (its key may be re-wrapped).
    pub blob: Option<(BlobId, WrappedFileKey)>,
    /// The full set of derivatives after the write.
    pub derivatives: Vec<(u8, BlobId, WrappedFileKey)>,
    /// Still waits for thumbnails.
    pub needs_media: bool,
}

/// One atomic change: applied whole, or refused.
#[derive(Clone, Debug)]
pub struct Write {
    /// The change number the client built this write on. Anything newer on
    /// the server refuses it with [`Error::Conflict`].
    pub base_seq: u64,
    /// Nodes to add or replace.
    pub upserts: Vec<NodeWrite>,
    /// Nodes to delete, with their blobs and derivatives.
    pub deletes: Vec<NodeId>,
    /// The new sealed state record.
    pub state: Vec<u8>,
}

impl Write {
    /// The write as `POST /api/write` takes it: IDs in hex, bytes in base64.
    pub fn to_json(&self) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        use serde_json::json;
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        json!({
            "base_seq": self.base_seq,
            "upserts": self.upserts.iter().map(|n| {
                let mut v = json!({
                    "id": hex(n.id.as_bytes()),
                    "tag": B64.encode(n.name_tag),
                    "record": B64.encode(&n.record),
                    "needs_media": n.needs_media,
                    "derivatives": n.derivatives.iter().map(|(k, b, key)| {
                        json!({"kind": k, "id": b.to_string(), "key": B64.encode(key.as_bytes())})
                    }).collect::<Vec<_>>(),
                });
                if let Some((b, k)) = &n.blob {
                    v["blob"] = json!({"id": b.to_string(), "key": B64.encode(k.as_bytes())});
                }
                v
            }).collect::<Vec<_>>(),
            "deletes": self.deletes.iter().map(|d| hex(d.as_bytes())).collect::<Vec<_>>(),
            "state": B64.encode(&self.state),
        })
        .to_string()
    }
}
