//! The server's side: a supervised worker process.

use std::ffi::OsString;
use std::io::{self, BufReader, BufWriter};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::process::Output;
use crate::protocol::*;

/// How to start a worker: the `kerosene` binary with `__media-worker`, or
/// the stand-alone test binary.
#[derive(Debug, Clone)]
pub struct WorkerCommand {
    /// Executable.
    pub program: PathBuf,
    /// Arguments.
    pub args: Vec<OsString>,
}

impl WorkerCommand {
    /// This executable, re-run as a worker.
    pub fn current_exe() -> io::Result<Self> {
        Ok(WorkerCommand {
            program: std::env::current_exe()?,
            args: vec!["__media-worker".into()],
        })
    }
}

/// Why a request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkError {
    /// Not an image this build decodes.
    Unsupported,
    /// Too many bytes or pixels.
    TooLarge,
    /// The decoder rejected the data.
    Malformed(String),
    /// The worker died (crash, abort, out of memory). It is restarted.
    Crashed,
    /// The worker took too long and was killed. It is restarted.
    Timeout,
    /// The worker could not be started.
    Spawn(String),
}

impl std::fmt::Display for WorkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkError::Unsupported => f.write_str("unsupported format"),
            WorkError::TooLarge => f.write_str("too large"),
            WorkError::Malformed(m) => write!(f, "malformed: {m}"),
            WorkError::Crashed => f.write_str("media worker crashed"),
            WorkError::Timeout => f.write_str("media worker timed out"),
            WorkError::Spawn(e) => write!(f, "could not start media worker: {e}"),
        }
    }
}

/// Fills a buffer from an offset; returns the count (short only at the end).
pub type RangeRead<'a> = dyn FnMut(u64, &mut [u8]) -> io::Result<usize> + 'a;

struct Running {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

/// One supervised worker. Not shared between threads; run several for
/// parallelism.
pub struct MediaWorker {
    cmd: WorkerCommand,
    timeout: Duration,
    running: Option<Running>,
    /// Workers started so far (1 plus restarts).
    pub spawned: u64,
    /// Bytes the worker read for the last video.
    pub last_video_read: u64,
}

/// Most bytes a worker may read from one video: the index and the frames
/// around the poster, never a whole long video.
pub const VIDEO_READ_BUDGET: u64 = 256 * 1024 * 1024;

impl MediaWorker {
    /// A worker that starts on first use. `timeout` bounds each request.
    pub fn new(cmd: WorkerCommand, timeout: Duration) -> Self {
        MediaWorker {
            cmd,
            timeout,
            running: None,
            spawned: 0,
            last_video_read: 0,
        }
    }

    fn spawn(&mut self) -> Result<&mut Running, WorkError> {
        if self.running.is_none() {
            let mut child = Command::new(&self.cmd.program)
                .args(&self.cmd.args)
                .env_clear()
                // LibRaw is built with OpenMP: one thread per worker, as for
                // libheif and FFmpeg (the server runs several workers).
                .env("OMP_NUM_THREADS", "1")
                .current_dir("/")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| WorkError::Spawn(e.to_string()))?;
            let stdin = BufWriter::with_capacity(1 << 20, child.stdin.take().expect("piped"));
            let stdout = BufReader::with_capacity(1 << 20, child.stdout.take().expect("piped"));
            self.running = Some(Running { child, stdin, stdout });
            self.spawned += 1;
        }
        Ok(self.running.as_mut().expect("just set"))
    }

    fn kill(&mut self) {
        if let Some(mut r) = self.running.take() {
            let _ = r.child.kill();
            let _ = r.child.wait();
        }
    }

    /// Sends one request and waits for the answer, killing the worker if it
    /// does not answer within the timeout.
    pub fn request(&mut self, kind: u8, body: &[u8]) -> Result<(u8, Vec<u8>), WorkError> {
        self.exchange(kind, body, self.timeout, None)
    }

    /// One request, serving the worker's range reads with `read` until it
    /// answers. Everything, reads included, runs under one watchdog.
    fn exchange(
        &mut self,
        kind: u8,
        body: &[u8],
        timeout: Duration,
        mut read: Option<(&mut [u8], &mut RangeRead<'_>)>,
    ) -> Result<(u8, Vec<u8>), WorkError> {
        let running = self.spawn()?;
        let pid = running.child.id() as libc::pid_t;
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let watchdog = thread::spawn(move || {
            if done_rx.recv_timeout(timeout).is_err() {
                // SAFETY: kill on our own child's pid.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                return true;
            }
            false
        });
        let mut over_budget = false;
        let mut served = 0u64;
        let result = (|| -> io::Result<Option<(u8, Vec<u8>)>> {
            write_frame(&mut running.stdin, kind, body)?;
            loop {
                let frame = read_frame(&mut running.stdout)?;
                let Some((RESP_READ, req)) = frame else {
                    return Ok(frame);
                };
                let (scratch, read) = read.as_mut().ok_or_else(|| io::Error::other("unexpected read"))?;
                let (offset, len) = match <[u8; 12]>::try_from(req.as_slice()) {
                    Ok(r) => (
                        u64::from_le_bytes(r[..8].try_into().unwrap()),
                        u32::from_le_bytes(r[8..].try_into().unwrap()) as usize,
                    ),
                    Err(_) => return Err(io::Error::other("bad read request")),
                };
                if len > READ_MAX || len > scratch.len() {
                    return Err(io::Error::other("read too large"));
                }
                served += len as u64;
                if served > VIDEO_READ_BUDGET {
                    over_budget = true;
                    return Err(io::Error::other("read budget spent"));
                }
                let n = read(offset, &mut scratch[..len])?.min(len);
                write_frame(&mut running.stdin, REQ_DATA, &scratch[..n])?;
            }
        })();
        let _ = done_tx.send(());
        let timed_out = watchdog.join().unwrap_or(false);
        self.last_video_read = served;
        match result {
            Ok(Some(frame)) if !timed_out => Ok(frame),
            _ => {
                self.kill();
                Err(if timed_out {
                    WorkError::Timeout
                } else if over_budget {
                    WorkError::TooLarge
                } else {
                    WorkError::Crashed
                })
            }
        }
    }

    /// Poster frame, duration and metadata of a video of `size` bytes.
    /// `read(offset, buf)` fills `buf` from `offset` and returns the count
    /// (short only at the end). `scratch` (at least [`READ_MAX`] bytes, the
    /// caller's choice of memory) holds each range on its way to the worker.
    /// Videos get four times the image timeout.
    pub fn process_video(
        &mut self,
        size: u64,
        scratch: &mut [u8],
        read: &mut dyn FnMut(u64, &mut [u8]) -> io::Result<usize>,
    ) -> Result<Output, WorkError> {
        let answer = self.exchange(
            REQ_VIDEO,
            &size.to_le_bytes(),
            self.timeout * 4,
            Some((scratch, read)),
        )?;
        self.decode_answer(answer)
    }

    /// Decodes an image and produces its thumbnail, preview and metadata.
    pub fn process_image(&mut self, bytes: &[u8]) -> Result<Output, WorkError> {
        let answer = self.request(REQ_IMAGE, bytes)?;
        self.decode_answer(answer)
    }

    fn decode_answer(&mut self, (kind, body): (u8, Vec<u8>)) -> Result<Output, WorkError> {
        match kind {
            RESP_OK => decode_output(&body).map_err(|_| {
                // A worker that answers nonsense is not trusted again.
                self.kill();
                WorkError::Crashed
            }),
            RESP_UNSUPPORTED => Err(WorkError::Unsupported),
            RESP_TOO_LARGE => Err(WorkError::TooLarge),
            RESP_MALFORMED => Err(WorkError::Malformed(
                String::from_utf8_lossy(&body).chars().take(200).collect(),
            )),
            _ => {
                self.kill();
                Err(WorkError::Crashed)
            }
        }
    }
}

impl Drop for MediaWorker {
    fn drop(&mut self) {
        self.kill();
    }
}
