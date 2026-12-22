//! `kerosene media`: thumbnails for what browsers cannot decode (HEIC
//! without Safari, codecs a browser cannot play, RAW without a usable
//! preview), made on this machine. It is a client of the running server
//! with the vault password, like a browser tab running the backfill; the
//! decoding happens in the sandboxed `kerosene-media-worker` process
//! (libheif, LibRaw, FFmpeg), never in this one.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use kerosene_client::BlobRef;
use kerosene_client::media::{Derivative, MediaInfo, MediaType, MediaUpdate, NewDerivative, media_type};
use kerosene_crypto::{MediaKind, NodeId};
use kerosene_media::{MediaWorker, Output, WorkError, WorkerCommand};

use crate::remote::{Blobs, Remote};
use crate::secrets::anyhow_lite::Result;

/// Largest photo read whole into memory.
const MAX_PHOTO: u64 = 256 * 1024 * 1024;

/// The worker binary: given, else next to this executable, else on PATH.
pub fn worker_command(given: Option<&Path>, allow_unlocked: bool) -> Result<WorkerCommand> {
    let program = match given {
        Some(p) => p.to_path_buf(),
        None => {
            let here = std::env::current_exe()?.with_file_name("kerosene-media-worker");
            if here.exists() {
                here
            } else {
                std::env::var_os("PATH")
                    .into_iter()
                    .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
                    .map(|d| d.join("kerosene-media-worker"))
                    .find(|p| p.exists())
                    .ok_or("kerosene-media-worker not found: build it with `cargo build --release -p kerosene-media --features heif,video,raw --bin kerosene-media-worker` and pass --worker, or put it next to kerosene")?
            }
        }
    };
    // The worker starts in /: a relative path would resolve there.
    let program = std::fs::canonicalize(&program).map_err(|e| format!("{}: {e}", program.display()))?;
    let mut args = Vec::new();
    if allow_unlocked {
        args.push(kerosene_media::worker::ALLOW_UNLOCKED.into());
    }
    Ok(WorkerCommand { program, args })
}

/// What a run did.
#[derive(Default)]
pub struct Report {
    pub waiting: usize,
    pub done: usize,
    pub unsupported: usize,
    pub failed: usize,
    pub bytes_read: u64,
    /// Time spent, summed over workers: reading, decoding, uploading.
    pub times: [Duration; 3],
    /// Time spent in writes (main thread).
    pub write_time: Duration,
}

fn info_of(out: &Output, kind: MediaType) -> MediaInfo {
    let i = &out.info;
    MediaInfo {
        kind: Some(match kind {
            MediaType::Photo => MediaKind::Photo,
            MediaType::Video => MediaKind::Video,
        }),
        taken: i.taken_ms,
        // Records hold the wall clock (FORMAT.md field 15).
        taken_fallback: i
            .taken_utc_ms
            .and_then(|ms| kerosene_vault::utc_secs_to_local_wall_ms(ms.div_euclid(1000))),
        width: (i.width > 0).then_some(u64::from(i.width)),
        height: (i.height > 0).then_some(u64::from(i.height)),
        duration: i.duration_ms.and_then(|d| u64::try_from(d).ok()),
        camera: i.camera.clone(),
        position: i
            .gps
            .map(|(lat, lon)| ((lat * 1e7).round() as i64, (lon * 1e7).round() as i64)),
        thumbhash: (!out.thumbhash.is_empty() && out.thumbhash.len() <= 64).then(|| out.thumbhash.clone()),
    }
}

/// One file to work on.
struct Job {
    id: NodeId,
    kind: MediaType,
    blob: BlobRef,
    size: u64,
}

enum Outcome {
    Made(Box<MediaUpdate>),
    Unsupported,
    Failed,
}

/// Updates per write: one sealed state per batch instead of per file.
const BATCH: usize = 64;

/// Reads, decodes (in the sandboxed worker) and uploads one file's media.
fn work(
    blobs: &mut Blobs,
    w: &mut MediaWorker,
    scratch: &mut [u8],
    job: &Job,
    read: &mut u64,
    times: &mut [Duration; 3],
) -> Result<Outcome> {
    let t = Instant::now();
    let mut r = blobs.reader(&job.blob, job.size)?;
    let size = r.size();
    let out = match job.kind {
        MediaType::Photo if size > MAX_PHOTO => Err(WorkError::TooLarge),
        MediaType::Photo => {
            let mut bytes = vec![0u8; size as usize];
            let n = r.read_at(blobs, 0, &mut bytes)?;
            *read += n as u64;
            times[0] += t.elapsed();
            let t = Instant::now();
            let out = w.process_image(&bytes[..n]);
            times[1] += t.elapsed();
            bytes.fill(0);
            out
        }
        MediaType::Video => {
            let mut failed = None;
            let out = w.process_video(size, scratch, &mut |off, buf| match r.read_at(blobs, off, buf) {
                Ok(n) => Ok(n),
                Err(e) => {
                    failed = Some(e.to_string());
                    Err(std::io::Error::other("read failed"))
                }
            });
            scratch.fill(0);
            *read += w.last_video_read;
            times[1] += t.elapsed();
            if let Some(e) = failed {
                return Err(e.into());
            }
            out
        }
    };
    let out = match out {
        Ok(o) => o,
        Err(WorkError::Unsupported) => return Ok(Outcome::Unsupported),
        Err(WorkError::Spawn(e)) => return Err(format!("could not start the media worker: {e}").into()),
        Err(_) => return Ok(Outcome::Failed),
    };
    let t = Instant::now();
    let (tb, tk) = blobs.upload(&out.thumb)?;
    let (pb, pk) = blobs.upload(&out.preview)?;
    times[2] += t.elapsed();
    Ok(Outcome::Made(Box::new(MediaUpdate {
        info: info_of(&out, job.kind),
        derivatives: vec![
            NewDerivative {
                kind: Derivative::Thumb,
                blob: tb,
                key: blobs.wrap(&tk, &tb),
                size: out.thumb.len() as u64,
            },
            NewDerivative {
                kind: Derivative::Preview,
                blob: pb,
                key: blobs.wrap(&pk, &pb),
                size: out.preview.len() as u64,
            },
        ],
        done: true,
    })))
}

/// Attaches a batch in one write. A file purged meanwhile is skipped.
fn flush(
    remote: &mut Remote,
    batch: &mut Vec<(NodeId, Box<MediaUpdate>)>,
    report: &mut Report,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let t = Instant::now();
    let mut skipped = 0;
    remote.change(&mut |e| {
        skipped = 0;
        for (id, u) in batch.iter() {
            if e.set_media(id, u).is_err() {
                skipped += 1;
            }
        }
        Ok(())
    })?;
    report.done += batch.len() - skipped;
    report.failed += skipped;
    report.write_time += t.elapsed();
    batch.clear();
    Ok(())
}

/// Works through every live file still waiting for media, newest first,
/// with `workers` worker processes. `limit` stops after that many files
/// (0: all).
pub fn run(
    remote: &mut Remote,
    worker: WorkerCommand,
    workers: usize,
    limit: usize,
    progress: &mut dyn FnMut(&Report),
) -> Result<Report> {
    let mut queue: Vec<(i64, Job)> = remote
        .tree()
        .iter()
        .filter(|(_, e)| e.needs_media && e.is_live() && !e.is_folder())
        .filter_map(|(id, e)| {
            Some((
                e.record.taken.unwrap_or(e.record.modified),
                Job {
                    id: *id,
                    kind: media_type(e.name())?,
                    blob: e.blob.clone()?,
                    size: e.record.size.unwrap_or(0),
                },
            ))
        })
        .collect();
    let mut report = Report {
        unsupported: remote
            .tree()
            .iter()
            .filter(|(_, e)| e.needs_media && e.is_live() && !e.is_folder() && media_type(e.name()).is_none())
            .count(),
        ..Report::default()
    };
    queue.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
    if limit > 0 {
        queue.truncate(limit);
    }
    report.waiting = queue.len() + report.unsupported;
    // Before the threads below convert video times with it.
    kerosene_vault::init_local_zone();
    let jobs = Mutex::new(queue.into_iter().map(|(_, j)| j).collect::<VecDeque<Job>>());
    let (tx, rx) = mpsc::channel::<(NodeId, Result<Outcome>, u64, [Duration; 3])>();
    std::thread::scope(|scope| -> Result<()> {
        for _ in 0..workers.max(1) {
            let tx = tx.clone();
            let mut blobs = remote.blobs();
            let (jobs, cmd) = (&jobs, worker.clone());
            scope.spawn(move || {
                let mut w = MediaWorker::new(cmd, Duration::from_secs(60));
                let mut scratch = vec![0u8; kerosene_media::protocol::READ_MAX];
                loop {
                    let Some(job) = jobs.lock().unwrap_or_else(|e| e.into_inner()).pop_front() else {
                        break;
                    };
                    let (mut read, mut times) = (0, [Duration::ZERO; 3]);
                    let out = work(&mut blobs, &mut w, &mut scratch, &job, &mut read, &mut times);
                    let fatal = out.is_err();
                    if tx.send((job.id, out, read, times)).is_err() || fatal {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut batch = Vec::new();
        let mut first_error = None;
        for (id, out, read, times) in rx {
            report.bytes_read += read;
            for (a, b) in report.times.iter_mut().zip(times) {
                *a += b;
            }
            match out {
                Ok(Outcome::Made(u)) => batch.push((id, u)),
                Ok(Outcome::Unsupported) => report.unsupported += 1,
                Ok(Outcome::Failed) => report.failed += 1,
                Err(e) => {
                    // Stop handing out work; finish what is in flight.
                    jobs.lock().unwrap_or_else(|e| e.into_inner()).clear();
                    first_error.get_or_insert(e);
                }
            }
            if batch.len() >= BATCH {
                flush(remote, &mut batch, &mut report)?;
            }
            progress(&report);
        }
        flush(remote, &mut batch, &mut report)?;
        progress(&report);
        first_error.map_or(Ok(()), Err)
    })?;
    Ok(report)
}

/// Formats a run's result.
pub fn summary(r: &Report, took: Instant) -> String {
    let [read, decode, upload] = r.times.map(|d| d.as_secs_f64());
    format!(
        "{} waiting: {} made, {} not decodable here, {} failed; {:.1} MB read in {:.1} s\n\
         worker time: reading {read:.1} s, decoding {decode:.1} s, uploading {upload:.1} s; writes {:.1} s\n",
        r.waiting,
        r.done,
        r.unsupported,
        r.failed,
        r.bytes_read as f64 / 1e6,
        took.elapsed().as_secs_f64(),
        r.write_time.as_secs_f64()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TZ` is process-wide, so the check runs in a child with it set.
    #[test]
    fn video_utc_time_becomes_a_local_fallback() {
        if std::env::var_os("KEROSENE_TZ_CHILD").is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .env("TZ", "Europe/Berlin")
                .env("KEROSENE_TZ_CHILD", "1")
                .args(["--exact", "media::tests::video_utc_time_becomes_a_local_fallback"])
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
            return;
        }
        kerosene_vault::init_local_zone();
        let mut out = Output::default();
        // 2023-07-15 12:00 UTC is 14:00 in Berlin (summer time).
        out.info.taken_utc_ms = Some(1_689_422_400_000);
        let i = info_of(&out, MediaType::Video);
        assert_eq!(i.taken, None);
        assert_eq!(i.taken_fallback, Some(1_689_429_600_000));
        // Apple's local creation date is authoritative.
        out.info.taken_ms = Some(5);
        assert_eq!(info_of(&out, MediaType::Video).taken, Some(5));
    }
}
