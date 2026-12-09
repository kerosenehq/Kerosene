//! The records feed: a [`Snapshot`] in a compact binary form, what
//! `GET /api/records.bin` returns. The browser parses it in WebAssembly
//! straight from the response bytes, with no JSON and no base64.
//!
//! ```text
//! magic "KRF1" (4) | seq u64 | state_len u16 | state | nodes u32 | deleted u32
//! node:    id (16) | seq u64 | name_tag (32) | record_len u16 | record
//!          | flags u8 (bit 0 blob, bit 1 needs_media) | [blob] | derivatives u8 | derivative*
//! blob:    blob_id (16) | wrapped key (62) | file length u64
//! derivative: kind u8 | blob
//! deleted: id (16) each
//! ```
//!
//! Integers are big-endian. The feed is untrusted input: every length is
//! bounded and checked, and nothing remains after the last entry.

use kerosene_crypto::{BlobId, NodeId, WrappedFileKey};

use crate::model::{BlobRef, DerivativeRef, NodeRow, Snapshot};
use crate::{Error, Result};

const MAGIC: &[u8; 4] = b"KRF1";
const MAX_RECORD: usize = 4138;
const MAX_STATE: usize = 1024;

fn bad(what: &'static str) -> Error {
    Error::Corrupt(what)
}

fn put_blob(out: &mut Vec<u8>, b: &BlobRef) {
    out.extend_from_slice(b.id.as_bytes());
    out.extend_from_slice(b.key.as_bytes());
    out.extend_from_slice(&b.len.to_be_bytes());
}

/// Encodes a snapshot.
pub fn encode(s: &Snapshot) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + s.nodes.len() * 400);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&s.seq.to_be_bytes());
    let state = s.state.as_deref().unwrap_or(&[]);
    out.extend_from_slice(&(state.len() as u16).to_be_bytes());
    out.extend_from_slice(state);
    out.extend_from_slice(&(s.nodes.len() as u32).to_be_bytes());
    out.extend_from_slice(&(s.deleted.len() as u32).to_be_bytes());
    for n in &s.nodes {
        out.extend_from_slice(n.id.as_bytes());
        out.extend_from_slice(&n.seq.to_be_bytes());
        out.extend_from_slice(&n.name_tag);
        out.extend_from_slice(&(n.record.len() as u16).to_be_bytes());
        out.extend_from_slice(&n.record);
        out.push(u8::from(n.blob.is_some()) | u8::from(n.needs_media) << 1);
        if let Some(b) = &n.blob {
            put_blob(&mut out, b);
        }
        out.push(n.derivatives.len() as u8);
        for d in &n.derivatives {
            out.push(d.kind);
            put_blob(&mut out, &d.blob);
        }
    }
    for id in &s.deleted {
        out.extend_from_slice(id.as_bytes());
    }
    out
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(bad("feed: truncated"));
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<usize> {
        Ok(u16::from_be_bytes(self.arr()?) as usize)
    }
    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.arr()?) as usize)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    fn blob(&mut self) -> Result<BlobRef> {
        Ok(BlobRef {
            id: BlobId::from_bytes(self.arr()?),
            key: WrappedFileKey::from_bytes(self.take(WrappedFileKey::LEN)?)
                .map_err(|_| bad("feed: wrapped key"))?,
            len: self.u64()?,
        })
    }
}

/// Decodes a feed. Bounds every count by the bytes actually present.
pub fn decode(bytes: &[u8]) -> Result<Snapshot> {
    let mut r = Reader { b: bytes };
    if r.take(4)? != MAGIC {
        return Err(bad("feed: not a records feed"));
    }
    let seq = r.u64()?;
    let state_len = r.u16()?;
    if state_len > MAX_STATE {
        return Err(bad("feed: state too long"));
    }
    let state = (state_len > 0)
        .then(|| r.take(state_len).map(<[u8]>::to_vec))
        .transpose()?;
    let n_nodes = r.u32()?;
    let n_deleted = r.u32()?;
    // Each node takes at least 16 + 8 + 32 + 2 + 1 + 1 bytes: refuse counts
    // the input cannot hold before allocating for them.
    if n_nodes > r.b.len() / 60 || n_deleted > r.b.len() / 16 {
        return Err(bad("feed: counts larger than the feed"));
    }
    let mut nodes = Vec::with_capacity(n_nodes);
    for _ in 0..n_nodes {
        let id = NodeId::from_bytes(r.arr()?);
        let node_seq = r.u64()?;
        let name_tag = r.arr()?;
        let len = r.u16()?;
        if len > MAX_RECORD {
            return Err(bad("feed: record too long"));
        }
        let record = r.take(len)?.to_vec();
        let flags = r.u8()?;
        if flags & !3 != 0 {
            return Err(bad("feed: unknown flags"));
        }
        let blob = if flags & 1 != 0 { Some(r.blob()?) } else { None };
        let n_derivs = r.u8()?;
        if n_derivs > 2 {
            return Err(bad("feed: too many derivatives"));
        }
        let derivatives = (0..n_derivs)
            .map(|_| {
                Ok(DerivativeRef {
                    kind: r.u8()?,
                    blob: r.blob()?,
                })
            })
            .collect::<Result<_>>()?;
        nodes.push(NodeRow {
            id,
            seq: node_seq,
            name_tag,
            record,
            blob,
            derivatives,
            needs_media: flags & 2 != 0,
        });
    }
    let deleted = (0..n_deleted)
        .map(|_| Ok(NodeId::from_bytes(r.arr()?)))
        .collect::<Result<_>>()?;
    if !r.b.is_empty() {
        return Err(bad("feed: trailing bytes"));
    }
    Ok(Snapshot {
        seq,
        state,
        nodes,
        deleted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrapped(b: u8) -> WrappedFileKey {
        let mut k = [b; 62];
        k[0] = 0;
        k[1] = 1;
        WrappedFileKey::from_bytes(&k).unwrap()
    }

    fn sample() -> Snapshot {
        let blob = |i: u8| BlobRef {
            id: BlobId::from_bytes([i; 16]),
            key: wrapped(i),
            len: 1000 + i as u64,
        };
        Snapshot {
            seq: 42,
            state: Some(vec![9; 74]),
            nodes: vec![
                NodeRow {
                    id: NodeId::from_bytes([1; 16]),
                    seq: 3,
                    name_tag: [2; 32],
                    record: vec![3; 298],
                    blob: None,
                    derivatives: vec![],
                    needs_media: false,
                },
                NodeRow {
                    id: NodeId::from_bytes([4; 16]),
                    seq: 41,
                    name_tag: [5; 32],
                    record: vec![6; 554],
                    blob: Some(blob(7)),
                    derivatives: vec![
                        DerivativeRef {
                            kind: 1,
                            blob: blob(8),
                        },
                        DerivativeRef {
                            kind: 2,
                            blob: blob(9),
                        },
                    ],
                    needs_media: true,
                },
            ],
            deleted: vec![NodeId::from_bytes([10; 16])],
        }
    }

    fn same(a: &Snapshot, b: &Snapshot) -> bool {
        a.seq == b.seq
            && a.state == b.state
            && a.deleted == b.deleted
            && a.nodes.len() == b.nodes.len()
            && a.nodes.iter().zip(&b.nodes).all(|(x, y)| {
                x.id == y.id
                    && x.seq == y.seq
                    && x.name_tag == y.name_tag
                    && x.record == y.record
                    && x.blob == y.blob
                    && x.derivatives == y.derivatives
                    && x.needs_media == y.needs_media
            })
    }

    #[test]
    fn round_trip_and_rejections() {
        let s = sample();
        let bytes = encode(&s);
        assert!(same(&decode(&bytes).unwrap(), &s));
        for cut in [0, 3, 4, 12, 20, bytes.len() - 1] {
            assert!(decode(&bytes[..cut]).is_err(), "cut at {cut}");
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decode(&extra).is_err(), "trailing byte");
        let mut huge = bytes.clone();
        huge[4 + 8 + 2 + 74..4 + 8 + 2 + 74 + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode(&huge).is_err(), "node count beyond the input");
        let empty = Snapshot {
            seq: 0,
            state: None,
            nodes: vec![],
            deleted: vec![],
        };
        assert!(same(&decode(&encode(&empty)).unwrap(), &empty));
    }
}
