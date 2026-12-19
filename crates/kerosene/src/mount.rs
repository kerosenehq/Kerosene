//! `kerosene mount`: local-only RAM FUSE mount for both local vaults (`--data`)
//! and running servers (`--url` + `--ca`), with password or `--device-key`.

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kerosene_client::{NewFile, OnConflict, Tree};
use kerosene_crypto::{BlobId, NodeId};
use kerosene_fuse::{FsError, LocalBackend, MountExit, MountOptions, VaultBackend, run_mount};

use crate::remote::{BlobRead, Blobs, Http, Remote, SeenOptions};
use crate::secrets::anyhow_lite::Result;

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() -> Arc<AtomicBool> {
    SIGNAL_STOP.store(false, Ordering::SeqCst);
    // SAFETY: handle_stop_signal only performs an atomic store (async-signal-safe).
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_stop_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_stop_signal as *const () as libc::sighandler_t,
        );
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if SIGNAL_STOP.load(Ordering::Relaxed) {
                stop_clone.store(true, Ordering::Relaxed);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    stop
}

fn prepare_mountpoint(mountpoint: &Path) -> Result<()> {
    if !mountpoint.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(mountpoint)?;
        return Ok(());
    }
    if !mountpoint.is_dir() {
        return Err(format!("mountpoint '{}' is not a directory", mountpoint.display()).into());
    }
    if fs::read_dir(mountpoint)?.next().is_some() {
        return Err(format!(
            "mountpoint '{}' is not empty; choose an empty directory",
            mountpoint.display()
        )
        .into());
    }
    Ok(())
}

/// Remote HTTPS backend wrapping [`Remote`] for mounting a running server over LAN.
struct RemoteBackend {
    remote: Remote,
    blobs: Blobs,
    readers: Vec<(NodeId, BlobId, BlobRead)>,
}

impl RemoteBackend {
    fn new(remote: Remote) -> Self {
        let blobs = remote.blobs();
        RemoteBackend {
            remote,
            blobs,
            readers: Vec::new(),
        }
    }

    fn evict(&mut self, id: &NodeId) {
        self.readers.retain(|(nid, _, _)| nid != id);
    }
}

impl VaultBackend for RemoteBackend {
    fn tree(&self) -> &Tree {
        self.remote.tree()
    }

    fn refresh(&mut self) -> std::result::Result<(), FsError> {
        self.remote
            .refresh()
            .map_err(|e| FsError::new(libc::EIO, e.to_string()))
    }

    fn read_range(&mut self, id: &NodeId, offset: u64, len: usize) -> std::result::Result<Vec<u8>, FsError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let entry = self
            .remote
            .tree()
            .get(id)
            .ok_or_else(|| FsError::new(libc::ENOENT, "not found"))?;
        let blob = entry
            .blob
            .as_ref()
            .ok_or_else(|| FsError::new(libc::EISDIR, "is a directory"))?
            .clone();
        let exact_size = entry.record.size.unwrap_or(0);
        if offset >= exact_size {
            return Ok(Vec::new());
        }

        let pos = self
            .readers
            .iter()
            .position(|(nid, bid, _)| nid == id && *bid == blob.id);
        let mut reader = if let Some(i) = pos {
            self.readers.remove(i).2
        } else {
            self.blobs
                .reader(&blob, exact_size)
                .map_err(|e| FsError::new(libc::EIO, e.to_string()))?
        };

        let want = (len as u64).min(exact_size - offset) as usize;
        let mut buf = vec![0u8; want];
        let n = reader
            .read_at(&mut self.blobs, offset, &mut buf)
            .map_err(|e| FsError::new(libc::EIO, e.to_string()))?;
        buf.truncate(n);

        if self.readers.len() >= 8 {
            self.readers.remove(0);
        }
        self.readers.push((*id, blob.id, reader));
        Ok(buf)
    }

    fn mkdir(&mut self, parent: &NodeId, name: &str) -> std::result::Result<NodeId, FsError> {
        let mut created = None;
        self.remote
            .change(&mut |e| {
                created = Some(e.mkdir(parent, name)?);
                Ok(())
            })
            .map_err(map_remote_err)?;
        Ok(created.expect("created"))
    }

    fn rename(
        &mut self,
        id: &NodeId,
        new_parent: &NodeId,
        new_name: &str,
    ) -> std::result::Result<(), FsError> {
        let current_parent = self
            .remote
            .tree()
            .get(id)
            .and_then(|e| e.record.parent)
            .ok_or_else(|| FsError::new(libc::ENOENT, "not found"))?;
        self.remote
            .change(&mut |e| {
                if current_parent != *new_parent {
                    e.move_to(&[*id], new_parent)?;
                }
                e.rename(id, new_name)?;
                Ok(())
            })
            .map_err(map_remote_err)
    }

    fn trash(&mut self, id: &NodeId) -> std::result::Result<(), FsError> {
        self.evict(id);
        self.remote
            .change(&mut |e| e.trash(&[*id]))
            .map_err(map_remote_err)
    }

    fn create_file(
        &mut self,
        parent: &NodeId,
        name: &str,
        data: &[u8],
        modified_ms: i64,
    ) -> std::result::Result<NodeId, FsError> {
        let (blob, fk) = self
            .blobs
            .upload(data)
            .map_err(|e| FsError::new(libc::EIO, e.to_string()))?;
        let key = self.blobs.wrap(&fk, &blob);
        let mut created = None;
        self.remote
            .change(&mut |e| {
                let (id, _) = e.add_file(
                    parent,
                    name,
                    NewFile {
                        size: data.len() as u64,
                        modified_ms,
                        blob,
                        key: key.clone(),
                        padded: true,
                    },
                    OnConflict::Fail,
                )?;
                created = Some(id);
                Ok(())
            })
            .map_err(map_remote_err)?;
        Ok(created.expect("created"))
    }

    fn replace_file(
        &mut self,
        id: &NodeId,
        data: &[u8],
        modified_ms: i64,
    ) -> std::result::Result<(), FsError> {
        self.evict(id);
        let (blob, fk) = self
            .blobs
            .upload(data)
            .map_err(|e| FsError::new(libc::EIO, e.to_string()))?;
        let key = self.blobs.wrap(&fk, &blob);
        self.remote
            .change(&mut |e| {
                e.replace_file_content(
                    id,
                    NewFile {
                        size: data.len() as u64,
                        modified_ms,
                        blob,
                        key: key.clone(),
                        padded: true,
                    },
                )
            })
            .map_err(map_remote_err)
    }
}

fn map_remote_err(e: Box<dyn std::error::Error + Send + Sync>) -> FsError {
    if let Some(c) = e.downcast_ref::<kerosene_client::Error>() {
        return FsError::from_client(*c);
    }
    FsError::new(libc::EIO, e.to_string())
}

/// Runs `kerosene mount` in either local (`--data`) or remote (`--url`) mode.
#[allow(clippy::too_many_arguments)]
pub fn run_mount_cmd(
    data_dir: &Path,
    mountpoint: &Path,
    url: Option<&str>,
    ca: Option<&Path>,
    read_only: bool,
    allow_kernel_cache: bool,
    idle_lock_mins: u64,
    device_key: Option<&Path>,
    pw_source: crate::secrets::Source,
    seen_dir: Option<&Path>,
    accept_older_state: bool,
    open_local: impl FnOnce() -> Result<kerosene_vault::Vault>,
) -> Result<()> {
    prepare_mountpoint(mountpoint)?;
    let opts = MountOptions {
        read_only,
        direct_io: !allow_kernel_cache,
        idle_lock: if idle_lock_mins == 0 {
            None
        } else {
            Some(Duration::from_secs(idle_lock_mins.saturating_mul(60)))
        },
        fs_name: "kerosene".to_owned(),
    };
    let stop = install_signal_handlers();

    let mode = if read_only { "read-only" } else { "read-write" };
    let cache_note = if opts.direct_io {
        "direct I/O (no kernel page cache)"
    } else {
        "kernel cache enabled"
    };

    let exit = if let Some(u) = url {
        let ca_path = ca
            .map(Path::to_path_buf)
            .unwrap_or_else(|| kerosene_server::tls::default_ca_path(data_dir));
        let http = Http::new(u, &ca_path)?;
        let seen = SeenOptions {
            dir: seen_dir,
            accept_older_state,
        };
        let remote = if let Some(dk) = device_key {
            let pair = crate::device::open_keyfile(dk, pw_source)?;
            Remote::unlock_device(http, &pair, seen)?
        } else {
            let pw = crate::secrets::password(pw_source, "Vault password: ")?;
            Remote::unlock(http, &pw, seen)?
        };
        eprintln!(
            "mounted {u} at {} ({mode}, {cache_note}); press Ctrl-C to unmount and wipe keys",
            mountpoint.display()
        );
        run_mount(RemoteBackend::new(remote), mountpoint, opts, stop)?
    } else {
        let vault = open_local()?;
        eprintln!(
            "mounted {} at {} ({mode}, {cache_note}); press Ctrl-C to unmount and wipe keys",
            data_dir.display(),
            mountpoint.display()
        );
        run_mount(LocalBackend::new(vault), mountpoint, opts, stop)?
    };

    match exit {
        MountExit::Signal => eprintln!("unmounted {} and wiped keys", mountpoint.display()),
        MountExit::IdleLock => {
            eprintln!(
                "idle timeout reached; unmounted {} and wiped keys",
                mountpoint.display()
            )
        }
    }
    Ok(())
}
