//! A small MP4 and MOV (ISO base media / QuickTime) box parser: creation
//! time and duration from `mvhd`, display size from the video track's
//! `tkhd`. Nothing else in the file is read.
//!
//! A browser reads videos from a `File` in pieces: it walks the top-level
//! boxes with [`box_header`] on a few bytes at each offset, then hands the
//! whole `moov` box (usually well under a few MiB) to [`parse_moov`].

/// What the boxes say about a video.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VideoInfo {
    /// Creation time, Unix milliseconds (MP4 stores UTC).
    pub taken: Option<i64>,
    /// Duration in milliseconds.
    pub duration: Option<u64>,
    /// Display width, after the track's rotation.
    pub width: Option<u32>,
    /// Display height, after the track's rotation.
    pub height: Option<u32>,
}

/// Where an HEVC video's poster keyframe lives inside the MP4/MOV file,
/// together with its `hvcC` configuration and HEIF `irot` rotation (0..=3,
/// quarter-turns counter-clockwise). Allows wrapping that single keyframe as
/// a minimal HEIC image for software decoding via `libheif` + `libde265`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HevcPoster {
    /// Coded (pre-rotation) width in pixels.
    pub width: u32,
    /// Coded (pre-rotation) height in pixels.
    pub height: u32,
    /// HEIF `irot` angle (`0` = 0°, `1` = 90° CCW, `2` = 180°, `3` = 270° CCW).
    pub irot: u8,
    /// Byte offset of the chosen sync sample in the file.
    pub offset: u64,
    /// Byte length of the chosen sync sample.
    pub length: u32,
    /// Payload of the `hvcC` box (without the 8-byte box header).
    pub hvcc: Vec<u8>,
}

/// Largest HEVC keyframe sample we will read/wrap into memory.
pub const MAX_HEVC_SAMPLE: u32 = 32 * 1024 * 1024;
/// Largest `moov` box parsed.
pub const MAX_MOOV: usize = 64 * 1024 * 1024;
/// Seconds from 1904-01-01 to 1970-01-01.
const EPOCH_1904: i64 = 2_082_844_800;
const MAX_BOXES: usize = 4096;

/// A box header at the start of `b`: type, total size (0 = to the end of
/// the file) and header length. Needs at most 16 bytes.
pub fn box_header(b: &[u8]) -> Option<([u8; 4], u64, usize)> {
    let size = u32::from_be_bytes(b.get(0..4)?.try_into().ok()?);
    let kind: [u8; 4] = b.get(4..8)?.try_into().ok()?;
    match size {
        0 => Some((kind, 0, 8)),
        1 => {
            let large = u64::from_be_bytes(b.get(8..16)?.try_into().ok()?);
            (large >= 16).then_some((kind, large, 16))
        }
        2..=7 => None,
        s => Some((kind, u64::from(s), 8)),
    }
}

/// Children of a container payload: (type, payload).
fn children(b: &[u8]) -> impl Iterator<Item = ([u8; 4], &[u8])> {
    let mut at = 0usize;
    let mut n = 0;
    std::iter::from_fn(move || {
        if n >= MAX_BOXES {
            return None;
        }
        n += 1;
        let (kind, size, head) = box_header(b.get(at..)?)?;
        let end = if size == 0 {
            b.len()
        } else {
            at.checked_add(usize::try_from(size).ok()?)?
        };
        if end > b.len() || end < at + head {
            return None;
        }
        let payload = &b[at + head..end];
        at = end;
        Some((kind, payload))
    })
}

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn be64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Parses a `moov` box: the whole box, header included.
pub fn parse_moov(moov: &[u8]) -> VideoInfo {
    let mut info = VideoInfo::default();
    if moov.len() > MAX_MOOV {
        return info;
    }
    let Some(([b'm', b'o', b'o', b'v'], _, head)) = box_header(moov) else {
        return info;
    };
    let mut best_area = 0u64;
    for (kind, p) in children(&moov[head..]) {
        match &kind {
            b"mvhd" => mvhd(p, &mut info),
            b"trak" => {
                for (k, tk) in children(p) {
                    if &k == b"tkhd"
                        && let Some((w, h)) = tkhd(tk)
                        && u64::from(w) * u64::from(h) > best_area
                    {
                        best_area = u64::from(w) * u64::from(h);
                        (info.width, info.height) = (Some(w), Some(h));
                    }
                }
            }
            _ => {}
        }
    }
    info
}

fn mvhd(p: &[u8], info: &mut VideoInfo) {
    let (created, timescale, duration) = match p.first() {
        Some(0) => (be32(p, 4).map(u64::from), be32(p, 12), be32(p, 16).map(u64::from)),
        Some(1) => (be64(p, 4), be32(p, 20), be64(p, 24)),
        _ => return,
    };
    if let Some(c) = created
        && let Ok(c) = i64::try_from(c)
        && c > EPOCH_1904
        // Before 2100.
        && c - EPOCH_1904 < 4_102_444_800
    {
        info.taken = Some((c - EPOCH_1904) * 1000);
    }
    if let (Some(ts), Some(d)) = (timescale, duration)
        && ts > 0
        && d != u64::from(u32::MAX)
        && d != u64::MAX
    {
        let ms = u128::from(d) * 1000 / u128::from(ts);
        info.duration = u64::try_from(ms).ok().filter(|ms| *ms < 1_000_000_000_000);
    }
}

/// Display size of a track: width and height (16.16) turned by the
/// matrix's quarter turns. `None` for tracks without a picture.
fn tkhd(p: &[u8]) -> Option<(u32, u32)> {
    let (w, h, irot) = tkhd_detail(p)?;
    Some(if irot == 1 || irot == 3 { (h, w) } else { (w, h) })
}

/// Coded display size (pre-rotation) and HEIF `irot` counter-clockwise
/// quarter-turn count (0..=3) from a `tkhd` payload.
fn tkhd_detail(p: &[u8]) -> Option<(u32, u32, u8)> {
    let base = match p.first()? {
        0 => 4 + 20,
        1 => 4 + 32,
        _ => return None,
    };
    let matrix = base + 8 + 8;
    let a = be32(p, matrix)? as i32;
    let b = be32(p, matrix + 4)? as i32;
    let d = be32(p, matrix + 16)? as i32;
    let w = be32(p, matrix + 36)? >> 16;
    let h = be32(p, matrix + 40)? >> 16;
    if w == 0 || h == 0 {
        return None;
    }
    // MP4 tkhd matrix rotates clockwise: (a=0, b>0) = 90° CW = 270° CCW (irot 3);
    // (a<0, d<0) = 180° (irot 2); (a=0, b<0) = 270° CW = 90° CCW (irot 1).
    let irot = if a == 0 && b > 0 {
        3
    } else if a == 0 && b < 0 {
        1
    } else if a < 0 && d < 0 {
        2
    } else {
        0
    };
    Some((w, h, irot))
}

/// Extracts the poster keyframe location and `hvcC` configuration of an HEVC
/// video track from a `moov` box (header included).
pub fn parse_hevc_poster(moov: &[u8]) -> Option<HevcPoster> {
    if moov.len() > MAX_MOOV {
        return None;
    }
    let ([b'm', b'o', b'o', b'v'], _, head) = box_header(moov)? else {
        return None;
    };
    let mut best: Option<(u64, HevcPoster)> = None;
    for (kind, p) in children(&moov[head..]) {
        if &kind != b"trak" {
            continue;
        }
        if let Some(poster) = hevc_trak(p) {
            let area = u64::from(poster.width) * u64::from(poster.height);
            if best.as_ref().is_none_or(|(a, _)| area > *a) {
                best = Some((area, poster));
            }
        }
    }
    best.map(|(_, p)| p)
}

fn hevc_trak(trak: &[u8]) -> Option<HevcPoster> {
    let mut irot = 0u8;
    let mut tk_size: Option<(u32, u32)> = None;
    let mut mdia: Option<&[u8]> = None;
    for (k, p) in children(trak) {
        match &k {
            b"tkhd" => {
                if let Some((w, h, r)) = tkhd_detail(p) {
                    tk_size = Some((w, h));
                    irot = r;
                }
            }
            b"mdia" => mdia = Some(p),
            _ => {}
        }
    }
    let mdia = mdia?;
    let mut timescale = 0u32;
    let mut minf: Option<&[u8]> = None;
    for (k, p) in children(mdia) {
        match &k {
            b"mdhd" => {
                timescale = match p.first() {
                    Some(0) => be32(p, 12).unwrap_or(0),
                    Some(1) => be32(p, 20).unwrap_or(0),
                    _ => 0,
                };
            }
            b"minf" => minf = Some(p),
            _ => {}
        }
    }
    let stbl = children(minf?).find_map(|(k, p)| (&k == b"stbl").then_some(p))?;
    let (mut stsd, mut stts, mut stss, mut stsc, mut stsz, mut stco, mut co64) =
        (None, None, None, None, None, None, None);
    for (k, p) in children(stbl) {
        match &k {
            b"stsd" => stsd = Some(p),
            b"stts" => stts = Some(p),
            b"stss" => stss = Some(p),
            b"stsc" => stsc = Some(p),
            b"stsz" => stsz = Some(p),
            b"stco" => stco = Some(p),
            b"co64" => co64 = Some(p),
            _ => {}
        }
    }
    let (coded_w, coded_h, hvcc) = parse_hevc_stsd(stsd?)?;
    let (width, height) = if coded_w > 0 && coded_h > 0 {
        (coded_w, coded_h)
    } else {
        tk_size?
    };
    let stsz = stsz?;
    let stsc = stsc?;
    let sample_count = be32(stsz, 8)?;
    if sample_count == 0 {
        return None;
    }
    let candidates = pick_sync_samples(stss, stts, timescale, sample_count);
    for sample_num in candidates {
        let Some((offset, length)) = locate_sample(sample_num, stsc, stsz, stco, co64) else {
            continue;
        };
        if length > 0 && length <= MAX_HEVC_SAMPLE {
            return Some(HevcPoster {
                width,
                height,
                irot,
                offset,
                length,
                hvcc,
            });
        }
    }
    None
}

fn parse_hevc_stsd(stsd: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let entries = stsd.get(8..)?;
    for (kind, p) in children(entries) {
        if !matches!(&kind, b"hvc1" | b"hev1" | b"dvh1" | b"dvhe") {
            continue;
        }
        // VisualSampleEntry fixed fields: 78 bytes; width @ 24, height @ 26.
        let w = u32::from(be16(p, 24)?);
        let h = u32::from(be16(p, 26)?);
        let sub = p.get(78..)?;
        for (sk, sp) in children(sub) {
            if &sk == b"hvcC" && sp.len() >= 23 && sp.len() <= 64 * 1024 {
                return Some((w, h, sp.to_vec()));
            }
        }
    }
    None
}

fn sample_time(stts: &[u8], sample_1based: u32) -> Option<u64> {
    let count = be32(stts, 4)? as usize;
    let target = u64::from(sample_1based.checked_sub(1)?);
    let mut seen = 0u64;
    let mut ticks = 0u64;
    for i in 0..count.min(1_000_000) {
        let off = 8 + i * 8;
        let sc = u64::from(be32(stts, off)?);
        let delta = u64::from(be32(stts, off + 4)?);
        if seen.saturating_add(sc) > target {
            return Some(ticks.saturating_add((target - seen).saturating_mul(delta)));
        }
        seen = seen.saturating_add(sc);
        ticks = ticks.saturating_add(sc.saturating_mul(delta));
    }
    Some(ticks)
}

/// Returns candidate 1-based sync sample numbers: prefers a sync sample near
/// 1 second (not past the middle of the clip) so we skip black fade-in frames,
/// with sample #1 (or first sync sample) as fallback.
fn pick_sync_samples(
    stss: Option<&[u8]>,
    stts: Option<&[u8]>,
    timescale: u32,
    sample_count: u32,
) -> Vec<u32> {
    let mut syncs = Vec::new();
    if let Some(stss) = stss {
        let count = be32(stss, 4).unwrap_or(0) as usize;
        for i in 0..count.min(256) {
            if let Some(s) = be32(stss, 8 + i * 4)
                && s >= 1
                && s <= sample_count
            {
                syncs.push(s);
            }
        }
    } else {
        // No stss box means every sample is a sync sample.
        let step = (sample_count / 32).max(1);
        let mut s = 1u32;
        while s <= sample_count && syncs.len() < 32 {
            syncs.push(s);
            s = s.saturating_add(step);
        }
    }
    if syncs.is_empty() {
        syncs.push(1);
    }
    let mut out = Vec::with_capacity(4);
    if let Some(stts) = stts
        && timescale > 0
        && syncs.len() > 1
    {
        let target = u64::from(timescale);
        // Pick the latest sync sample at or before ~1.5 s (preferring > 0).
        let mut chosen = None;
        for &s in &syncs {
            let Some(t) = sample_time(stts, s) else { break };
            if t > 0 && t <= target.saturating_mul(3) / 2 {
                chosen = Some(s);
            } else if t > target.saturating_mul(3) / 2 {
                break;
            }
        }
        if let Some(s) = chosen {
            out.push(s);
        }
    }
    for &s in syncs.iter().take(3) {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

fn stsz_size(stsz: &[u8], sample_1based: u32) -> Option<u32> {
    let default = be32(stsz, 4)?;
    let count = be32(stsz, 8)?;
    if sample_1based == 0 || sample_1based > count {
        return None;
    }
    if default != 0 {
        return Some(default);
    }
    let idx = usize::try_from(sample_1based - 1).ok()?;
    be32(stsz, 12usize.checked_add(idx.checked_mul(4)?)?)
}

fn chunk_offset(chunk_1based: u64, stco: Option<&[u8]>, co64: Option<&[u8]>) -> Option<u64> {
    let idx = usize::try_from(chunk_1based.checked_sub(1)?).ok()?;
    if let Some(co64) = co64 {
        let count = be32(co64, 4)? as usize;
        if idx < count {
            return be64(co64, 8usize.checked_add(idx.checked_mul(8)?)?);
        }
    }
    if let Some(stco) = stco {
        let count = be32(stco, 4)? as usize;
        if idx < count {
            return be32(stco, 8usize.checked_add(idx.checked_mul(4)?)?).map(u64::from);
        }
    }
    None
}

fn locate_sample(
    sample_1based: u32,
    stsc: &[u8],
    stsz: &[u8],
    stco: Option<&[u8]>,
    co64: Option<&[u8]>,
) -> Option<(u64, u32)> {
    let entry_count = be32(stsc, 4)? as usize;
    if entry_count == 0 || entry_count > 1_000_000 {
        return None;
    }
    let target = u64::from(sample_1based);
    let mut cur_sample = 1u64;
    let mut found: Option<(u64, u64)> = None; // (chunk_1based, chunk_first_sample_1based)
    for i in 0..entry_count {
        let off = 8usize.checked_add(i.checked_mul(12)?)?;
        let first_chunk = u64::from(be32(stsc, off)?);
        let spc = u64::from(be32(stsc, off + 4)?);
        if first_chunk == 0 || spc == 0 {
            return None;
        }
        let next_first_chunk = if i + 1 < entry_count {
            u64::from(be32(stsc, off + 12)?)
        } else {
            u64::MAX
        };
        if next_first_chunk <= first_chunk {
            return None;
        }
        let run_chunks = next_first_chunk - first_chunk;
        let run_samples = run_chunks.saturating_mul(spc);
        if target < cur_sample.saturating_add(run_samples) {
            let delta = target - cur_sample;
            let chunk_in_run = delta / spc;
            let chunk = first_chunk.checked_add(chunk_in_run)?;
            let chunk_first_sample = cur_sample.checked_add(chunk_in_run.checked_mul(spc)?)?;
            found = Some((chunk, chunk_first_sample));
            break;
        }
        cur_sample = cur_sample.checked_add(run_samples)?;
    }
    let (chunk, chunk_first_sample) = found?;
    let base = chunk_offset(chunk, stco, co64)?;
    if target < chunk_first_sample || target - chunk_first_sample > 100_000 {
        return None;
    }
    let mut in_chunk = 0u64;
    for s in chunk_first_sample..target {
        let sz = stsz_size(stsz, u32::try_from(s).ok()?)?;
        in_chunk = in_chunk.checked_add(u64::from(sz))?;
    }
    let len = stsz_size(stsz, sample_1based)?;
    Some((base.checked_add(in_chunk)?, len))
}

/// Ensures `hvcC` carries VPS/SPS/PPS arrays (for `hev1` streams that store
/// parameter sets in-band inside the sync sample rather than in `hvcC`).
fn ensure_hvcc_params(hvcc: &[u8], sample: &[u8]) -> Option<Vec<u8>> {
    if hvcc.len() < 23 {
        return None;
    }
    if hvcc[22] > 0 {
        return Some(hvcc.to_vec());
    }
    let len_size = usize::from((hvcc[21] & 3) + 1);
    let mut vps: Vec<&[u8]> = Vec::new();
    let mut sps: Vec<&[u8]> = Vec::new();
    let mut pps: Vec<&[u8]> = Vec::new();
    let mut at = 0usize;
    while at.checked_add(len_size).is_some_and(|e| e <= sample.len()) {
        let mut nalu_len = 0usize;
        for &b in &sample[at..at + len_size] {
            nalu_len = (nalu_len << 8) | usize::from(b);
        }
        at += len_size;
        let end = at.checked_add(nalu_len)?;
        if end > sample.len() || nalu_len == 0 {
            break;
        }
        let nalu = &sample[at..end];
        let nalu_type = (nalu[0] >> 1) & 0x3f;
        match nalu_type {
            32 if vps.len() < 4 => vps.push(nalu),
            33 if sps.len() < 4 => sps.push(nalu),
            34 if pps.len() < 4 => pps.push(nalu),
            _ => {}
        }
        at = end;
    }
    let mut out = hvcc[..23].to_vec();
    let mut arrays = 0u8;
    for (nalu_type, list) in [(32u8, vps), (33u8, sps), (34u8, pps)] {
        if list.is_empty() {
            continue;
        }
        arrays += 1;
        out.push(0x80 | nalu_type);
        out.extend_from_slice(&(list.len() as u16).to_be_bytes());
        for n in list {
            let l = u16::try_from(n.len()).ok()?;
            out.extend_from_slice(&l.to_be_bytes());
            out.extend_from_slice(n);
        }
    }
    out[22] = arrays;
    Some(out)
}

fn write_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

fn write_fullbox(kind: &[u8; 4], ver: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + payload.len());
    body.extend_from_slice(&((u32::from(ver) << 24) | (flags & 0x00ff_ffff)).to_be_bytes());
    body.extend_from_slice(payload);
    write_box(kind, &body)
}

/// Wraps a single HEVC sync sample (HVCC length-prefixed NALUs) and its `hvcC`
/// payload into a minimal valid HEIC file so `libheif` + `libde265` can decode
/// it to RGBA with rotation applied.
pub fn wrap_hevc_as_heic(width: u32, height: u32, irot: u8, hvcc: &[u8], sample: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || sample.is_empty() || sample.len() > MAX_HEVC_SAMPLE as usize {
        return None;
    }
    let hvcc = ensure_hvcc_params(hvcc, sample)?;
    let ftyp = write_box(b"ftyp", b"mif1\0\0\0\0mif1heic");
    let mut hdlr_p = vec![0u8; 4];
    hdlr_p.extend_from_slice(b"pict");
    hdlr_p.extend_from_slice(&[0u8; 13]);
    let hdlr = write_fullbox(b"hdlr", 0, 0, &hdlr_p);
    let pitm = write_fullbox(b"pitm", 0, 0, &[0, 1]);
    let infe = write_fullbox(b"infe", 2, 0, b"\x00\x01\x00\x00hvc1\0");
    let mut iinf_p = vec![0u8, 1];
    iinf_p.extend_from_slice(&infe);
    let iinf = write_fullbox(b"iinf", 0, 0, &iinf_p);

    let mut ispe_p = Vec::with_capacity(8);
    ispe_p.extend_from_slice(&width.to_be_bytes());
    ispe_p.extend_from_slice(&height.to_be_bytes());
    let ispe = write_fullbox(b"ispe", 0, 0, &ispe_p);
    let hvcc_box = write_box(b"hvcC", &hvcc);

    let mut ipco_p = Vec::with_capacity(ispe.len() + hvcc_box.len() + 9);
    ipco_p.extend_from_slice(&ispe);
    ipco_p.extend_from_slice(&hvcc_box);
    let has_rot = (irot & 3) != 0;
    if has_rot {
        ipco_p.extend_from_slice(&write_box(b"irot", &[irot & 3]));
    }
    let ipco = write_box(b"ipco", &ipco_p);

    let mut ipma_p = vec![0, 0, 0, 1, 0, 1, if has_rot { 3 } else { 2 }, 1, 0x80 | 2];
    if has_rot {
        ipma_p.push(3);
    }
    let ipma = write_fullbox(b"ipma", 0, 0, &ipma_p);
    let mut iprp_p = Vec::with_capacity(ipco.len() + ipma.len());
    iprp_p.extend_from_slice(&ipco);
    iprp_p.extend_from_slice(&ipma);
    let iprp = write_box(b"iprp", &iprp_p);

    let make_meta = |mdat_offset: u32| -> Vec<u8> {
        let mut iloc_p = Vec::with_capacity(18);
        iloc_p.extend_from_slice(&[0x44, 0x00, 0, 1, 0, 1, 0, 0, 0, 1]);
        iloc_p.extend_from_slice(&mdat_offset.to_be_bytes());
        iloc_p.extend_from_slice(&(sample.len() as u32).to_be_bytes());
        let iloc = write_fullbox(b"iloc", 0, 0, &iloc_p);
        let mut meta_p = Vec::with_capacity(hdlr.len() + pitm.len() + iinf.len() + iprp.len() + iloc.len());
        meta_p.extend_from_slice(&hdlr);
        meta_p.extend_from_slice(&pitm);
        meta_p.extend_from_slice(&iinf);
        meta_p.extend_from_slice(&iprp);
        meta_p.extend_from_slice(&iloc);
        write_fullbox(b"meta", 0, 0, &meta_p)
    };
    let meta_len = make_meta(0).len();
    let mdat_data_offset = u32::try_from(ftyp.len() + meta_len + 8).ok()?;
    let meta = make_meta(mdat_data_offset);
    let mdat = write_box(b"mdat", sample);

    let mut out = Vec::with_capacity(ftyp.len() + meta.len() + mdat.len());
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&meta);
    out.extend_from_slice(&mdat);
    Some(out)
}

/// Walks a whole file held in memory: for tests and fuzzing. Browsers use
/// [`box_header`] and [`parse_moov`] on pieces instead.
pub fn read(file: &[u8]) -> VideoInfo {
    let mut at = 0usize;
    for _ in 0..MAX_BOXES {
        let Some((kind, size, _)) = file.get(at..).and_then(box_header) else {
            break;
        };
        let end = if size == 0 {
            file.len()
        } else {
            match usize::try_from(size).ok().and_then(|s| at.checked_add(s)) {
                Some(e) if e <= file.len() => e,
                _ => break,
            }
        };
        if &kind == b"moov" {
            return parse_moov(&file[at..end]);
        }
        at = end;
    }
    VideoInfo::default()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn bx(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(kind);
        v.extend_from_slice(payload);
        v
    }

    /// A file with ftyp, mdat and a moov at the end: version 0 mvhd at
    /// 2024-07-20T10:00:00Z, 2.5 s, and a rotated 1920x1080 video track.
    pub(crate) fn sample(rotated: bool) -> Vec<u8> {
        let created = (1_721_469_600 + EPOCH_1904) as u32;
        let mut mvhd = vec![0, 0, 0, 0];
        mvhd.extend_from_slice(&created.to_be_bytes());
        mvhd.extend_from_slice(&created.to_be_bytes());
        mvhd.extend_from_slice(&600u32.to_be_bytes());
        mvhd.extend_from_slice(&1500u32.to_be_bytes());
        mvhd.resize(100, 0);
        let mut tkhd = vec![0, 0, 0, 7];
        tkhd.extend_from_slice(&[0; 20]);
        tkhd.extend_from_slice(&[0; 16]);
        let one = 1i32 << 16;
        let m: [i32; 9] = if rotated {
            [0, one, 0, -one, 0, 0, 0, 0, 1 << 30]
        } else {
            [one, 0, 0, 0, one, 0, 0, 0, 1 << 30]
        };
        for x in m {
            tkhd.extend_from_slice(&x.to_be_bytes());
        }
        tkhd.extend_from_slice(&(1920u32 << 16).to_be_bytes());
        tkhd.extend_from_slice(&(1080u32 << 16).to_be_bytes());
        let audio = {
            let mut t = tkhd.clone();
            let n = t.len();
            t[n - 8..].fill(0);
            t
        };
        let moov = bx(
            b"moov",
            &[
                bx(b"mvhd", &mvhd),
                bx(b"trak", &bx(b"tkhd", &audio)),
                bx(b"trak", &bx(b"tkhd", &tkhd)),
            ]
            .concat(),
        );
        [
            bx(b"ftyp", b"isom\0\0\0\x01isom"),
            bx(b"mdat", &[0u8; 1000]),
            moov,
        ]
        .concat()
    }

    #[test]
    fn reads_creation_duration_and_size() {
        let v = read(&sample(false));
        assert_eq!(v.taken, Some(1_721_469_600_000));
        assert_eq!(v.duration, Some(2500));
        assert_eq!((v.width, v.height), (Some(1920), Some(1080)));
        let v = read(&sample(true));
        assert_eq!((v.width, v.height), (Some(1080), Some(1920)));
    }

    #[test]
    fn junk_is_empty() {
        assert_eq!(read(b""), VideoInfo::default());
        assert_eq!(
            read(&[0, 0, 0, 1, b'm', b'o', b'o', b'v', 0, 0, 0, 0]),
            VideoInfo::default()
        );
        let mut s = sample(false);
        let n = s.len();
        s.truncate(n - 10);
        assert_eq!(read(&s), VideoInfo::default());
        assert_eq!(box_header(&[0, 0, 0, 3, b'a', b'b', b'c', b'd']), None);
        assert_eq!(parse_hevc_poster(b""), None);
        assert_eq!(wrap_hevc_as_heic(0, 10, 0, &[0; 23], &[1, 2, 3]), None);
    }

    #[test]
    fn extracts_hevc_poster_and_wraps_heic() {
        let mut hvcc = vec![1u8; 23];
        hvcc[21] = 0xff; // lengthSizeMinusOne = 3 (4-byte lengths)
        hvcc[22] = 1; // 1 parameter array
        hvcc.extend_from_slice(&[0xa0, 0, 1, 0, 2, 0x40, 0x01]);

        let mut hvc1_p = vec![0u8; 78];
        hvc1_p[24..26].copy_from_slice(&1920u16.to_be_bytes());
        hvc1_p[26..28].copy_from_slice(&1080u16.to_be_bytes());
        hvc1_p.extend_from_slice(&bx(b"hvcC", &hvcc));
        let stsd = write_fullbox(
            b"stsd",
            0,
            0,
            &[&1u32.to_be_bytes()[..], &bx(b"hvc1", &hvc1_p)].concat(),
        );
        // 30 fps, 60 frames: sample 1 at t=0, sample 31 at t=1s
        let mut stts_p = Vec::new();
        stts_p.extend_from_slice(&1u32.to_be_bytes());
        stts_p.extend_from_slice(&60u32.to_be_bytes());
        stts_p.extend_from_slice(&1000u32.to_be_bytes());
        let stts = write_fullbox(b"stts", 0, 0, &stts_p);
        let mut stss_p = Vec::new();
        stss_p.extend_from_slice(&2u32.to_be_bytes());
        stss_p.extend_from_slice(&1u32.to_be_bytes());
        stss_p.extend_from_slice(&31u32.to_be_bytes());
        let stss = write_fullbox(b"stss", 0, 0, &stss_p);
        // 10 samples per chunk -> sample 31 is 1st sample of chunk 4
        let mut stsc_p = Vec::new();
        stsc_p.extend_from_slice(&1u32.to_be_bytes());
        stsc_p.extend_from_slice(&1u32.to_be_bytes());
        stsc_p.extend_from_slice(&10u32.to_be_bytes());
        stsc_p.extend_from_slice(&1u32.to_be_bytes());
        let stsc = write_fullbox(b"stsc", 0, 0, &stsc_p);
        // Variable sample sizes: sample 31 has size 12345
        let mut stsz_p = Vec::new();
        stsz_p.extend_from_slice(&0u32.to_be_bytes());
        stsz_p.extend_from_slice(&60u32.to_be_bytes());
        for i in 1..=60u32 {
            stsz_p.extend_from_slice(&(if i == 31 { 12345u32 } else { 100u32 }).to_be_bytes());
        }
        let stsz = write_fullbox(b"stsz", 0, 0, &stsz_p);
        let mut co64_p = Vec::new();
        co64_p.extend_from_slice(&6u32.to_be_bytes());
        for c in 0..6u64 {
            co64_p.extend_from_slice(&(5000 + c * 10_000).to_be_bytes());
        }
        let co64 = write_fullbox(b"co64", 0, 0, &co64_p);
        let stbl = bx(b"stbl", &[stsd, stts, stss, stsc, stsz, co64].concat());
        let minf = bx(b"minf", &stbl);
        let mut mdhd_p = vec![0u8; 24];
        mdhd_p[12..16].copy_from_slice(&30_000u32.to_be_bytes()); // timescale = 30000
        let mdhd = bx(b"mdhd", &mdhd_p);
        let mdia = bx(b"mdia", &[mdhd, minf].concat());

        // 90° CW rotation matrix (a=0, b=+1, c=-1, d=0 -> irot=3)
        let mut tkhd_p = vec![0, 0, 0, 7];
        tkhd_p.extend_from_slice(&[0; 36]);
        let one = 1i32 << 16;
        for x in [0, one, 0, -one, 0, 0, 0, 0, 1 << 30] {
            tkhd_p.extend_from_slice(&x.to_be_bytes());
        }
        tkhd_p.extend_from_slice(&(1920u32 << 16).to_be_bytes());
        tkhd_p.extend_from_slice(&(1080u32 << 16).to_be_bytes());
        let trak = bx(b"trak", &[bx(b"tkhd", &tkhd_p), mdia].concat());
        let moov = bx(b"moov", &trak);

        let p = parse_hevc_poster(&moov).expect("hevc poster");
        assert_eq!((p.width, p.height, p.irot), (1920, 1080, 3));
        assert_eq!(p.offset, 5000 + 3 * 10_000);
        assert_eq!(p.length, 12345);
        assert_eq!(p.hvcc, hvcc);

        let heic = wrap_hevc_as_heic(p.width, p.height, p.irot, &p.hvcc, &[0, 0, 0, 2, 0x26, 0x01])
            .expect("synthetic heic");
        assert_eq!(&heic[4..8], b"ftyp");
        assert!(heic.windows(4).any(|w| w == b"hvcC"));
        assert!(heic.windows(4).any(|w| w == b"irot"));
        assert!(heic.windows(4).any(|w| w == b"mdat"));
    }

    #[test]
    fn extracts_inband_hev1_parameter_sets() {
        let mut hvcc = vec![1u8; 23];
        hvcc[21] = 0xff; // 4-byte NALU lengths
        hvcc[22] = 0; // no arrays in hvcC (in-band hev1)
        // Build sample with VPS (type 32 -> 0x40), SPS (type 33 -> 0x42), PPS (type 34 -> 0x44), IDR (type 19 -> 0x26)
        let mut sample = Vec::new();
        for nal in [
            &[0x40u8, 0x01, 0xaa][..],
            &[0x42, 0x01, 0xbb],
            &[0x44, 0x01, 0xcc],
            &[0x26, 0x01, 0xdd],
        ] {
            sample.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            sample.extend_from_slice(nal);
        }
        let patched = ensure_hvcc_params(&hvcc, &sample).expect("patched");
        assert_eq!(patched[22], 3);
    }
}
