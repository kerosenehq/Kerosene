//! The `kerosene` command.

mod detect_listen;
mod device;
mod doctor;
mod media;
mod memlock;
mod mount;
mod remote;
mod secrets;
mod setup;
mod trust;
mod verify_release;
mod versions;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use kerosene_crypto::AuthTarget;
use kerosene_crypto::KdfParams;
use kerosene_crypto::secret::{LockPolicy, set_lock_policy, unlocked_bytes};
use kerosene_vault::{ImportOptions, ImportReport, OpenOptions, Unlock, Vault};

use secrets::anyhow_lite::Result;
use secrets::{Source, is_tty, say};

#[derive(Parser)]
#[command(
    name = "kerosene",
    version,
    about = "A self-hosted encrypted drive for files and photos."
)]
struct Cli {
    /// The vault directory (default: /var/lib/kerosene for `doctor`,
    /// `setup`, and `setup-code`; kerosene-data for other commands).
    #[arg(long = "data", global = true, env = "KEROSENE_DATA")]
    data_arg: Option<PathBuf>,

    #[arg(skip)]
    data: PathBuf,

    /// Read the vault password (or recovery phrase) from this file
    /// descriptor instead of the terminal, one line.
    #[arg(long, global = true, value_name = "FD")]
    password_fd: Option<i32>,

    /// Read the new password from this file descriptor (init, change-password).
    #[arg(long, global = true, value_name = "FD")]
    new_password_fd: Option<i32>,

    /// Continue when memory cannot be locked (RLIMIT_MEMLOCK too low).
    /// Secrets may then reach swap. Prefer raising the limit.
    #[arg(long, global = true)]
    allow_unlocked_memory: bool,

    /// Where this client remembers each vault's newest state and Argon2id
    /// cost, to refuse a vault rolled back or weakened behind its back.
    /// Default: $XDG_STATE_HOME/kerosene or ~/.local/state/kerosene.
    #[arg(long, global = true, env = "KEROSENE_STATE_DIR", value_name = "DIR")]
    state_dir: Option<PathBuf>,

    /// Open a vault whose state is older than one this client has seen, for
    /// example after restoring a backup on purpose.
    #[arg(long, global = true)]
    accept_older_state: bool,

    /// Unlock with an enrolled post-quantum device keyfile (KRSD) instead of
    /// the vault password. Prompts for the device keyfile's passphrase.
    #[arg(
        long,
        alias = "device",
        global = true,
        env = "KEROSENE_DEVICE_KEY",
        value_name = "FILE"
    )]
    device_key: Option<PathBuf>,

    /// Read a 32-byte hardware second-factor secret (as 64 hex chars, one line)
    /// from this file descriptor when opening a hardware-2FA vault (FORMAT.md 14).
    #[arg(long, global = true, value_name = "FD")]
    hw_secret_fd: Option<i32>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new vault and show its recovery phrase once.
    Init,
    /// Import files or folders into the vault. Re-running resumes.
    ///
    /// With --photos, unpacked Google Takeout and iCloud Photos exports are
    /// detected automatically (pass all unpacked part folders together so
    /// sidecars and duplicates match across parts). Sidecar and CSV capture
    /// times are converted from UTC using the host's local time zone (set TZ,
    /// e.g. TZ=Europe/Istanbul, if running in a UTC host or container); EXIF
    /// times extracted later still take precedence.
    Import {
        /// Files or folders to import.
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        /// Folder in Files to import into, created if missing.
        #[arg(long, default_value = "/")]
        into: String,
        /// Import into Photos instead: photos and videos only, from every
        /// folder below the sources (Photos has no folders). Automatically
        /// reads Google Takeout JSON sidecars and iCloud Photos CSVs for
        /// capture times, favorites, albums and duplicate merging.
        #[arg(long, conflicts_with = "into")]
        photos: bool,
        /// Encryption threads.
        #[arg(long)]
        workers: Option<usize>,
        /// Replace files that changed (another size or time) instead of
        /// skipping them; the old content is kept as a version.
        #[arg(long)]
        replace: bool,
    },
    /// Write decrypted copies of vault contents to a directory. This is a
    /// deliberate plaintext export, like a download. Without --from or
    /// --photos, the whole vault: DEST/Files and DEST/Photos.
    Export {
        /// Destination directory (missing or empty), or file.
        dest: PathBuf,
        /// Only this folder or file in Files, e.g. / or /Documents.
        #[arg(long)]
        from: Option<String>,
        /// Only Photos.
        #[arg(long, conflicts_with = "from")]
        photos: bool,
        /// Also write each file's kept versions beside it, as
        /// "name (version YYYY-MM-DD HH.MM.SS).ext".
        #[arg(long)]
        versions: bool,
    },
    /// A file's earlier contents, newest first: list, restore or delete
    /// them. With --settings, how long versions are kept.
    Versions {
        /// The file, e.g. /Documents/report.pdf.
        #[arg(required_unless_present = "settings")]
        path: Option<String>,
        /// Make version N the file's content again (1 = newest). The
        /// content it replaces becomes a version.
        #[arg(long, value_name = "N", conflicts_with = "delete")]
        restore: Option<usize>,
        /// Delete version N for good.
        #[arg(long, value_name = "N")]
        delete: Option<usize>,
        /// Show the retention settings and space used; change them with
        /// --keep and --days.
        #[arg(long, conflicts_with_all = ["path", "restore", "delete"])]
        settings: bool,
        /// Keep at least this many versions of each file (default 10).
        #[arg(long, requires = "settings")]
        keep: Option<u64>,
        /// Keep every version younger than this many days (default 30).
        #[arg(long, requires = "settings")]
        days: Option<u64>,
        /// Work against a running server instead of local --data.
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
    /// Check the index and every blob. Exits 2 if anything is wrong.
    Verify {
        /// Check lengths and headers only; skip decrypting every chunk.
        #[arg(long)]
        quick: bool,
        /// Decryption threads.
        #[arg(long)]
        workers: Option<usize>,
        /// Print the paths of damaged files (only to a terminal).
        #[arg(long)]
        show_names: bool,
    },
    /// Check a server installation without needing the vault password.
    /// Exits 1 if any check fails.
    Doctor {
        /// Output the report as JSON for scripts.
        #[arg(long)]
        json: bool,
        /// Server URL to query for /api/status (default: from kerosene.service
        /// or KEROSENE_LISTEN).
        #[arg(long)]
        url: Option<String>,
        /// Backup directory to check (default: from kerosene.service --backup-dir).
        #[arg(long, value_name = "DIR")]
        backup_dir: Option<PathBuf>,
    },
    /// Verify a downloaded release's SHA256SUMS.sig (Ed25519, ML-DSA-65 and
    /// ML-DSA-87) against this binary's compiled-in release keys, then check
    /// the downloaded file(s) before unpacking.
    VerifyRelease {
        /// Path to the release's SHA256SUMS file.
        sums: PathBuf,
        /// Path to the detached SHA256SUMS.sig signature file.
        sig: PathBuf,
        /// Specific downloaded file(s) to check. When omitted, checks every
        /// file listed in SHA256SUMS that is present beside it.
        files: Vec<PathBuf>,
    },
    /// Take a signed generational backup (offline or against a running server
    /// with --url), or verify one (`kerosene backup verify DEST [--deep]`).
    #[command(args_conflicts_with_subcommands = true)]
    Backup {
        #[command(subcommand)]
        action: Option<BackupAction>,
        /// Backup directory (required offline; optional with --url to pull a
        /// local backup instead of snapshotting the server's --backup-dir).
        dest: Option<PathBuf>,
        /// Work against a running server instead of local --data.
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// Number of generations to keep (default 7).
        #[arg(long)]
        keep: Option<usize>,
    },
    /// Restore a verified backup snapshot (`DEST/snapshots/N`) into a new or
    /// empty vault directory. Refuses an older counter without --allow-older.
    Restore {
        /// Snapshot directory to restore, e.g. DEST/snapshots/42.
        snapshot: PathBuf,
        /// New or empty directory to restore the vault into.
        new_dir: PathBuf,
        /// Allow restoring a generation older than the highest state this
        /// client has seen for the vault.
        #[arg(long)]
        allow_older: bool,
        /// Decrypt and authenticate every chunk of every blob before restoring.
        #[arg(long)]
        deep: bool,
        /// Verification threads.
        #[arg(long)]
        workers: Option<usize>,
    },
    /// Change the vault password. No file is re-encrypted.
    ChangePassword {
        /// Unlock with the recovery phrase instead of the current password.
        #[arg(long)]
        recovery: bool,
    },
    /// Recovery phrase management.
    Recovery {
        #[command(subcommand)]
        action: RecoveryAction,
    },
    /// Show the vault's sealed device activity log (newest first).
    Log {
        /// Read and ingest activity from a running server instead of local --data.
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// Maximum number of entries to show (0 for all).
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Lock a running server at once, even while it is locked, and
    /// optionally block a lost device. Signs with --device-key; needs no
    /// vault password.
    Panic {
        /// The server (https://HOST:PORT).
        #[arg(long, required_unless_present = "local")]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// Also block this device (32-hex ID): it cannot unlock or panic
        /// until a key holder revokes or keeps it.
        #[arg(long, value_name = "DEVICE_ID")]
        block: Option<String>,
        /// On the server host: send SIGUSR1 to the server running on --data
        /// (needs permission to signal it, for example root).
        #[arg(long, conflicts_with_all = ["url", "block"])]
        local: bool,
    },
    /// Serve the web UI over HTTPS. Starts locked when a vault exists, or in
    /// browser setup mode on an empty data directory.
    Serve {
        /// Address to listen on; repeat for several. Use the LAN address
        /// (for example 192.168.1.10:8443) to reach it from other devices.
        /// When omitted, reads KEROSENE_LISTEN (comma-separated) if set,
        /// otherwise listens on 127.0.0.1:8443.
        #[arg(long)]
        listen: Vec<std::net::SocketAddr>,
        /// Lock after this many minutes without activity.
        #[arg(long, default_value_t = 15)]
        idle_lock: u64,
        /// Backup destination directory (added to Landlock; mounted USB, NFS,
        /// or sshfs set up before starting). Enables online backup routes and
        /// scheduled backups.
        #[arg(long, value_name = "DIR")]
        backup_dir: Option<PathBuf>,
        /// How often to take an online snapshot while unlocked (e.g. 6h, 30m,
        /// 1d, or 0 for on-demand only).
        #[arg(long, default_value = "6h", value_name = "DURATION")]
        backup_every: String,
        /// Number of backup generations to keep in --backup-dir (default 7).
        #[arg(long, default_value_t = kerosene_vault::DEFAULT_KEEP_GENERATIONS)]
        backup_keep: usize,
        /// Storage quota for locked background drop uploads in drop/blobs/
        /// (e.g. 10G, 500M, or bytes; default 10G).
        #[arg(long, default_value = "10G", value_name = "SIZE")]
        drop_quota: String,
    },
    /// Configure and start the Kerosene systemd service (requires root).
    /// Starts in browser setup mode by default when no vault exists yet.
    Setup {
        /// Pin explicit listen address(es), e.g. 192.168.1.20:8443 (repeatable;
        /// disables automatic detect-listen and the 60 s address-change timer).
        #[arg(long, value_name = "HOST:PORT")]
        listen: Vec<std::net::SocketAddr>,
        /// Also listen on this machine's Tailscale IPv6 address and order
        /// kerosene.service after tailscaled.service.
        #[arg(long)]
        tailscale: bool,
        /// Restrict avahi-daemon allow-interfaces to the detected LAN interface
        /// without prompting (backs up /etc/avahi/avahi-daemon.conf).
        #[arg(long, conflicts_with = "no_configure_avahi")]
        configure_avahi: bool,
        /// Do not modify /etc/avahi/avahi-daemon.conf and do not prompt.
        #[arg(long, conflicts_with = "configure_avahi")]
        no_configure_avahi: bool,
        /// Start in browser setup mode to create the vault in the browser (default).
        #[arg(long, conflicts_with_all = ["init", "no_init"])]
        browser_setup: bool,
        /// Run interactive terminal `kerosene init` instead of browser setup mode.
        #[arg(long, conflicts_with_all = ["browser_setup", "no_init"])]
        init: bool,
        /// Skip vault initialization and do not start the service if no vault exists.
        #[arg(long, conflicts_with_all = ["browser_setup", "init"])]
        no_init: bool,
        /// Port to bind when detecting LAN addresses automatically.
        #[arg(long, default_value_t = 8443)]
        port: u16,
    },
    /// Print the one-time setup code and QR code for browser vault setup
    /// (only while the server is in setup mode, before a vault exists).
    SetupCode {
        /// Server URL to encode in the setup QR (default: detected from
        /// kerosene.service or KEROSENE_LISTEN).
        #[arg(long)]
        url: Option<String>,
    },
    /// Detect private LAN listen addresses and write KEROSENE_LISTEN to an
    /// environment file (default: /run/kerosene/listen.env).
    DetectListen {
        /// Port to bind on every detected address.
        #[arg(long, default_value_t = 8443)]
        port: u16,
        /// Environment file to write (or read in --check mode).
        #[arg(
            long,
            default_value = detect_listen::DEFAULT_LISTEN_ENV_PATH,
            value_name = "FILE"
        )]
        out: PathBuf,
        /// Extra listen address(es) to include alongside detected addresses
        /// (for example a Tailscale IPv6 address); repeatable.
        #[arg(long, value_name = "HOST:PORT")]
        extra: Vec<std::net::SocketAddr>,
        /// Print detected interface and addresses to stdout instead of writing
        /// the environment file.
        #[arg(long)]
        print: bool,
        /// Compare the host's detected private addresses with --out and restart
        /// kerosene.service only when they differ.
        #[arg(long, conflicts_with = "print")]
        check: bool,
    },
    /// Enters the server's sandbox and reports what is still possible
    /// (for tests).
    #[command(name = "__sandbox-probe", hide = true)]
    SandboxProbe {
        /// The port the sandbox allows binding.
        port: u16,
    },
    /// Trust a Kerosene server's local CA certificate on this Linux machine
    /// after verifying its SHA-256 fingerprint (browser NSS stores, or the
    /// system store with --system). Pass --remove to undo.
    Trust {
        /// Server URL, e.g. https://192.168.1.20:8443.
        #[arg(long)]
        url: Option<String>,
        /// Expected SHA-256 CA fingerprint (from `kerosene tls show` or setup QR).
        #[arg(long)]
        fingerprint: Option<String>,
        /// Install into (or remove from) the OS system trust store (requires root).
        #[arg(long)]
        system: bool,
        /// Remove the Kerosene CA from the trust store(s) instead of adding it.
        #[arg(long)]
        remove: bool,
    },
    /// Show or renew the local certificate authority.
    Tls {
        #[command(subcommand)]
        action: TlsAction,
    },
    /// Make thumbnails for files browsers could not (HEIC, codecs a
    /// browser cannot play, RAW): a client of the running server, with the
    /// vault password. Decoding runs in the sandboxed kerosene-media-worker.
    Media {
        /// The server, e.g. https://192.168.1.10:8443.
        #[arg(long)]
        url: String,
        /// The vault's CA certificate (from the device setup page, or
        /// /etc/kerosene/tls/ca.crt or DATA/tls/ca.crt). Default: system TLS or --data.
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// The kerosene-media-worker binary. Default: next to this one, or
        /// on PATH.
        #[arg(long, value_name = "FILE")]
        worker: Option<PathBuf>,
        /// Stop after this many files (0: all).
        #[arg(long, default_value_t = 0)]
        limit: usize,
        /// Worker processes (default: half the CPUs).
        #[arg(long)]
        workers: Option<usize>,
    },
    /// Post-quantum device identities, enrollment, revocation and first-contact anchors.
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
    /// Mount the encrypted vault as a local RAM-only FUSE filesystem (Files/ and Photos/).
    /// Decrypts STREAM chunks on demand without writing plaintext copies to disk.
    Mount {
        /// Empty directory (or new path) to mount the vault at.
        mountpoint: PathBuf,
        /// Mount a running Kerosene server over HTTPS instead of local --data.
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// Mount strictly read-only.
        #[arg(long)]
        read_only: bool,
        /// Allow Linux kernel page cache (disables FOPEN_DIRECT_IO). Off by default
        /// so decrypted file contents do not linger in kernel memory.
        #[arg(long)]
        allow_kernel_cache: bool,
        /// Automatically unmount and wipe keys after this many idle minutes (0 to disable).
        #[arg(long, default_value_t = 15)]
        idle_lock: u64,
    },
}

#[derive(Subcommand)]
enum BackupAction {
    /// Verify a backup directory (DEST) or generation (DEST/snapshots/N):
    /// hybrid signature, rollback counter, header/index hashes, blob lengths
    /// and headers, plus full chunk decryption with --deep. Exits 2 on problems.
    Verify {
        /// Backup directory (DEST) or snapshot directory (DEST/snapshots/N).
        dest: PathBuf,
        /// Decrypt and authenticate every chunk and run SQLCipher integrity checks.
        #[arg(long)]
        deep: bool,
        /// Verification threads.
        #[arg(long)]
        workers: Option<usize>,
        /// Accept a backup older than the highest state this client has seen.
        #[arg(long)]
        allow_older: bool,
    },
}

#[derive(Subcommand)]
enum RecoveryAction {
    /// Generate a new 24-word recovery phrase and invalidate the old one.
    Rotate {
        /// Rotate against a running server instead of local --data.
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum DeviceAction {
    /// Generate a new hybrid PQ device identity and save it encrypted (KRSD, mode 0600).
    Init {
        /// Path to write the encrypted device.key file.
        keyfile: PathBuf,
        /// Also write the 3,218-byte public bundle to this file for enrollment.
        #[arg(long = "pub", value_name = "FILE")]
        pub_out: Option<PathBuf>,
    },
    /// Show a device keyfile's ID and fingerprint without unlocking it.
    Show {
        /// Path to the encrypted device.key file.
        keyfile: PathBuf,
        /// Also write the 3,218-byte public bundle to this file.
        #[arg(long = "pub", value_name = "FILE")]
        pub_out: Option<PathBuf>,
    },
    /// Enroll a device into the vault and print its first-contact rollback anchor.
    Enroll {
        /// Public bundle (or KRSD keyfile) of the device to enroll.
        pubfile: PathBuf,
        /// Human-readable device label (kept encrypted in the sealed roster).
        #[arg(long)]
        name: String,
        /// Device role: client (default) or sync.
        #[arg(long, default_value = "client")]
        role: String,
        /// Do not add a vault-unlock slot (signing identity only, e.g. for sync peers).
        #[arg(long)]
        no_unlock: bool,
        /// Enroll against a running server instead of local --data.
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
    /// List enrolled devices from the authenticated sealed roster.
    List {
        /// Query a running server instead of local --data.
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
    /// Revoke an enrolled device by ID or exact name and bump roster_version.
    Revoke {
        /// 32-hex device ID or exact device name.
        target: String,
        /// Revoke against a running server (also cuts off its active sessions).
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
    /// Keep a device a panic blocked: lift the block without revoking it.
    /// (Revoking a blocked device also lifts the block.)
    Keep {
        /// 32-hex device ID or exact device name.
        target: String,
        /// The running server that holds the block.
        #[arg(long)]
        url: String,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
    /// Print this vault's first-contact anchor, or pin one received from a trusted device.
    Anchor {
        /// Anchor token (`kero-anchor:v1:...` or `/setup#...` URL) to pin into --state-dir.
        /// Omit to print the vault's current anchor.
        token: Option<String>,
        /// Read the anchor from a running server instead of local --data.
        #[arg(long)]
        url: Option<String>,
        /// The server's CA certificate (default: /etc/kerosene/tls/ca.crt, or DATA/tls/ca.crt).
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TlsAction {
    /// Print the CA certificate path, fingerprint and covered names.
    Show,
    /// Make a new CA and server certificate (devices must install the new CA).
    Renew {
        /// Extra host names or addresses to include; repeat for several.
        #[arg(long = "name")]
        names: Vec<String>,
    },
}

fn harden_process() {
    // SAFETY: plain syscalls on this process with valid arguments.
    unsafe {
        // No core dumps, and no ptrace attach by other processes of this user.
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        // Anything this process creates is private.
        libc::umask(0o077);
    }
}

fn main() -> ExitCode {
    harden_process();
    let mut cli = Cli::parse();
    cli.data = cli.data_arg.clone().unwrap_or_else(|| {
        if matches!(
            cli.command,
            Command::Doctor { .. } | Command::Setup { .. } | Command::SetupCode { .. }
        ) {
            PathBuf::from("/var/lib/kerosene")
        } else {
            PathBuf::from("kerosene-data")
        }
    });
    if cli.allow_unlocked_memory {
        set_lock_policy(LockPolicy::BestEffort);
    }
    // Commands that never touch a key or plaintext need no locked memory.
    // `Setup` locks memory itself right after verifying it runs as root.
    let handles_secrets = !matches!(
        cli.command,
        Command::Panic { local: true, .. }
            | Command::Tls { .. }
            | Command::Trust { .. }
            | Command::Doctor { .. }
            | Command::Setup { .. }
            | Command::DetectListen { .. }
            | Command::VerifyRelease { .. }
            | Command::Device {
                action: DeviceAction::Show { .. } | DeviceAction::Anchor { token: Some(_), .. }
            }
    );
    if let Some(Err(e)) = handles_secrets.then(memlock::lock_all) {
        if !cli.allow_unlocked_memory {
            eprintln!("kerosene: error: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("warning: memory is not locked (--allow-unlocked-memory): {e}");
    }
    match run(&cli) {
        Ok(code) => {
            if unlocked_bytes() > 0 {
                eprintln!("warning: some secrets were held in unlocked memory (--allow-unlocked-memory)");
            }
            code
        }
        Err(e) => {
            eprintln!("kerosene: error: {e}");
            if matches!(
                e.downcast_ref::<kerosene_vault::Error>(),
                Some(kerosene_vault::Error::Crypto(kerosene_crypto::Error::MemoryLock))
            ) || matches!(
                e.downcast_ref::<kerosene_crypto::Error>(),
                Some(kerosene_crypto::Error::MemoryLock)
            ) {
                eprintln!(
                    "hint: Argon2id needs 256 MiB of lockable memory. Raise the limit (ulimit -l, LimitMEMLOCK=) or pass --allow-unlocked-memory."
                );
            }
            ExitCode::FAILURE
        }
    }
}

fn source(fd: Option<i32>) -> Source {
    fd.map_or(Source::Tty, Source::Fd)
}

fn options(cli: &Cli) -> OpenOptions {
    OpenOptions {
        seen_dir: cli.state_dir.clone().or_else(kerosene_vault::seen::default_dir),
        enforce_kdf_floor: true,
        accept_older_state: cli.accept_older_state,
    }
}

fn read_hw_secret_fd(fd: i32) -> Result<[u8; 32]> {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use zeroize::Zeroize;
    if fd < 0 {
        return Err("invalid --hw-secret-fd".into());
    }
    // SAFETY: caller passed an open inherited file descriptor via CLI.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut raw = String::new();
    let res = f.read_to_string(&mut raw);
    // Avoid closing stdin/stdout/stderr if caller passed 0/1/2.
    if fd <= 2 {
        let _ = std::os::fd::IntoRawFd::into_raw_fd(f);
    }
    res?;
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        raw.zeroize();
        return Err("hardware secret must be 64 hex characters (32 bytes)".into());
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&trimmed[2 * i..2 * i + 2], 16)
            .map_err(|_| "invalid hex in hardware secret")?;
    }
    raw.zeroize();
    Ok(out)
}

fn open(cli: &Cli) -> Result<Vault> {
    let vault = if let Some(dk) = &cli.device_key {
        let pair = device::open_keyfile(dk, source(cli.password_fd))?;
        Vault::open(&cli.data, Unlock::Device(&pair), &options(cli))?
    } else if let Some(fd) = cli.hw_secret_fd {
        let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
        let mut hw = read_hw_secret_fd(fd)?;
        let res = Vault::open(&cli.data, Unlock::PasswordWithHw(&password, &hw), &options(cli));
        zeroize::Zeroize::zeroize(&mut hw);
        res?
    } else {
        let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
        Vault::open(&cli.data, Unlock::Password(&password), &options(cli))?
    };
    report_cleanup(&vault);
    Ok(vault)
}

/// Unlocks a running server as this CLI does everywhere: `--device-key`,
/// `--hw-secret-fd` with the password, or the password.
fn open_remote(cli: &Cli, url: &str, ca: Option<&Path>) -> Result<remote::Remote> {
    let ca = ca.map_or_else(
        || kerosene_server::tls::default_ca_path(&cli.data),
        Path::to_path_buf,
    );
    if !ca.exists() {
        return Err(format!("no CA certificate at {}: pass --ca", ca.display()).into());
    }
    let http = remote::Http::new(url, &ca)?;
    let seen = options(cli).seen_dir;
    let seen_opts = remote::SeenOptions {
        dir: seen.as_deref(),
        accept_older_state: cli.accept_older_state,
    };
    Ok(if let Some(dk) = &cli.device_key {
        let pair = device::open_keyfile(dk, source(cli.password_fd))?;
        remote::Remote::unlock_device(http, &pair, seen_opts)?
    } else if let Some(fd) = cli.hw_secret_fd {
        let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
        let mut hw = read_hw_secret_fd(fd)?;
        let res = remote::Remote::unlock_with_hw(http, &password, &hw, seen_opts);
        zeroize::Zeroize::zeroize(&mut hw);
        res?
    } else {
        let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
        remote::Remote::unlock(http, &password, seen_opts)?
    })
}

fn report_cleanup(vault: &Vault) {
    let c = vault.store().cleanup();
    if c.orphan_blobs + c.staging_files > 0 {
        eprintln!(
            "recovered from an interrupted write: removed {} orphan blob(s) and {} staging file(s)",
            c.orphan_blobs, c.staging_files
        );
    }
    if c.unknown_files > 0 {
        eprintln!(
            "warning: {} unexpected entries under blobs/ were left alone",
            c.unknown_files
        );
    }
}

fn calibrate() -> Result<KdfParams> {
    eprintln!("Measuring this machine for Argon2id (about 2 seconds)...");
    let epoch = Instant::now();
    Ok(KdfParams::calibrate(Duration::from_secs(1), || epoch.elapsed())?)
}

fn run(cli: &Cli) -> Result<ExitCode> {
    match &cli.command {
        Command::Init => init(cli),
        Command::Import {
            sources,
            into,
            photos,
            workers,
            replace,
        } => import(cli, sources, into, *photos, *workers, *replace),
        Command::Export {
            dest,
            from,
            photos,
            versions,
        } => export(cli, dest, from.as_deref(), *photos, *versions),
        Command::Versions {
            path,
            restore,
            delete,
            settings,
            keep,
            days,
            url,
            ca,
        } => {
            let target = match url {
                Some(url) => versions::Target::Remote(Box::new(open_remote(cli, url, ca.as_deref())?)),
                None => versions::Target::Local(Box::new(open(cli)?)),
            };
            versions::run(
                target,
                &versions::Request {
                    path: path.as_deref(),
                    restore: *restore,
                    delete: *delete,
                    settings: *settings,
                    keep: *keep,
                    days: *days,
                },
            )
        }
        Command::Verify {
            quick,
            workers,
            show_names,
        } => verify(cli, *quick, *workers, *show_names),
        Command::Doctor {
            json,
            url,
            backup_dir,
        } => Ok(doctor::run(&doctor::DoctorOptions {
            explicit_data_dir: cli.data_arg.clone(),
            json: *json,
            url: url.clone(),
            backup_dir: backup_dir.clone(),
        })),
        Command::VerifyRelease { sums, sig, files } => {
            verify_release::run(sums, sig, files)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Backup {
            action:
                Some(BackupAction::Verify {
                    dest,
                    deep,
                    workers,
                    allow_older,
                }),
            ..
        } => backup_verify(cli, dest, *deep, *workers, *allow_older),
        Command::Backup {
            action: None,
            dest,
            url,
            ca,
            keep,
        } => backup(
            cli,
            dest.as_deref(),
            url.as_deref(),
            ca.as_deref(),
            keep.unwrap_or(kerosene_vault::DEFAULT_KEEP_GENERATIONS),
        ),
        Command::Restore {
            snapshot,
            new_dir,
            allow_older,
            deep,
            workers,
        } => restore(cli, snapshot, new_dir, *allow_older, *deep, *workers),
        Command::ChangePassword { recovery } => change_password(cli, *recovery),
        Command::Recovery {
            action: RecoveryAction::Rotate { url, ca },
        } => recovery_rotate(cli, url.as_deref(), ca.as_deref()),
        Command::Log { url, ca, limit } => log_cmd(cli, url.as_deref(), ca.as_deref(), *limit),
        Command::Serve {
            listen,
            idle_lock,
            backup_dir,
            backup_every,
            backup_keep,
            drop_quota,
        } => serve(
            cli,
            listen,
            *idle_lock,
            backup_dir.as_deref(),
            backup_every,
            *backup_keep,
            drop_quota,
        ),
        Command::Panic {
            url,
            ca,
            block,
            local,
        } => {
            if *local {
                panic_local(&cli.data)
            } else {
                let url = url.as_deref().ok_or("pass --url or --local")?;
                let dk = cli
                    .device_key
                    .as_deref()
                    .ok_or("panic signs with an enrolled device key: pass --device-key FILE")?;
                let ca = ca
                    .clone()
                    .unwrap_or_else(|| kerosene_server::tls::default_ca_path(&cli.data));
                if !ca.exists() {
                    return Err(format!("no CA certificate at {}: pass --ca", ca.display()).into());
                }
                let (action, target) = match block {
                    Some(b) => (
                        kerosene_crypto::PanicAction::LockAndBlock,
                        kerosene_crypto::DeviceId::from_hex(b)
                            .map_err(|_| "--block takes a 32-hex device ID")?,
                    ),
                    None => (
                        kerosene_crypto::PanicAction::Lock,
                        kerosene_crypto::DeviceId::from_bytes([0; 16]),
                    ),
                };
                let pair = device::open_keyfile(dk, source(cli.password_fd))?;
                let http = remote::Http::new(url, &ca)?;
                remote::Remote::panic(http, &pair, action, &target)?;
                match block {
                    Some(b) => println!("server locked; device {b} blocked"),
                    None => println!("server locked"),
                }
                Ok(ExitCode::SUCCESS)
            }
        }
        Command::SandboxProbe { port } => sandbox_probe(cli, *port),
        Command::Setup {
            listen,
            tailscale,
            configure_avahi,
            no_configure_avahi,
            browser_setup: _,
            init,
            no_init,
            port,
        } => {
            let avahi = if *configure_avahi {
                setup::AvahiMode::Yes
            } else if *no_configure_avahi {
                setup::AvahiMode::No
            } else {
                setup::AvahiMode::Ask
            };
            let mode = if *init {
                setup::SetupMode::Init
            } else if *no_init {
                setup::SetupMode::NoInit
            } else {
                setup::SetupMode::BrowserSetup
            };
            setup::run(&setup::SetupOptions {
                data_dir: cli.data.clone(),
                listen: listen.clone(),
                tailscale: *tailscale,
                avahi,
                mode,
                port: *port,
                allow_unlocked_memory: cli.allow_unlocked_memory,
            })
        }
        Command::SetupCode { url } => print_setup_code(&cli.data, url.as_deref()),
        Command::DetectListen {
            port,
            out,
            extra,
            print,
            check,
        } => detect_listen::run(*port, out, extra, *print, *check),
        Command::Trust {
            url,
            fingerprint,
            system,
            remove,
        } => {
            trust::run(&trust::TrustOptions {
                url: url.clone(),
                fingerprint: fingerprint.clone(),
                system: *system,
                remove: *remove,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Tls {
            action: TlsAction::Show,
        } => tls_show(cli),
        Command::Tls {
            action: TlsAction::Renew { names },
        } => tls_renew(cli, names),
        Command::Media {
            url,
            ca,
            worker,
            limit,
            workers,
        } => media_cmd(cli, url, ca.as_deref(), worker.as_deref(), *limit, *workers),
        Command::Device { action } => match action {
            DeviceAction::Init { keyfile, pub_out } => device::init_device(
                keyfile,
                pub_out.as_deref(),
                source(cli.new_password_fd.or(cli.password_fd)),
            ),
            DeviceAction::Show { keyfile, pub_out } => device::show_device(keyfile, pub_out.as_deref()),
            DeviceAction::Enroll {
                pubfile,
                name,
                role,
                no_unlock,
                url,
                ca,
            } => {
                let role = match role.as_str() {
                    "client" => kerosene_crypto::DeviceRole::Client,
                    "sync" => kerosene_crypto::DeviceRole::Sync,
                    "uploader" => kerosene_crypto::DeviceRole::Uploader,
                    _ => return Err("role must be 'client', 'sync' or 'uploader'".into()),
                };
                let can_unlock = role != kerosene_crypto::DeviceRole::Uploader && !*no_unlock;
                device::enroll(
                    &cli.data,
                    url.as_deref(),
                    ca.as_deref(),
                    pubfile,
                    name,
                    role,
                    can_unlock,
                    source(cli.password_fd),
                    &options(cli),
                )
            }
            DeviceAction::List { url, ca } => device::list(
                &cli.data,
                url.as_deref(),
                ca.as_deref(),
                cli.device_key.as_deref(),
                source(cli.password_fd),
                &options(cli),
            ),
            DeviceAction::Keep { target, url, ca } => device::keep(
                &cli.data,
                url,
                ca.as_deref(),
                target,
                cli.device_key.as_deref(),
                source(cli.password_fd),
                &options(cli),
            ),
            DeviceAction::Revoke { target, url, ca } => device::revoke(
                &cli.data,
                url.as_deref(),
                ca.as_deref(),
                target,
                source(cli.password_fd),
                &options(cli),
            ),
            DeviceAction::Anchor { token, url, ca } => device::anchor_cmd(
                &cli.data,
                url.as_deref(),
                ca.as_deref(),
                cli.device_key.as_deref(),
                token.as_deref(),
                source(cli.password_fd),
                &options(cli),
            ),
        },
        Command::Mount {
            mountpoint,
            url,
            ca,
            read_only,
            allow_kernel_cache,
            idle_lock,
        } => {
            let opts = options(cli);
            mount::run_mount_cmd(
                &cli.data,
                mountpoint,
                url.as_deref(),
                ca.as_deref(),
                *read_only,
                *allow_kernel_cache,
                *idle_lock,
                cli.device_key.as_deref(),
                source(cli.password_fd),
                opts.seen_dir.as_deref(),
                opts.accept_older_state,
                || open(cli),
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn init(cli: &Cli) -> Result<ExitCode> {
    let password = secrets::new_password(source(cli.new_password_fd.or(cli.password_fd)))?;
    let params = calibrate()?;
    let (vault, recovery) = Vault::init(&cli.data, &password, params, &options(cli))?;
    drop(vault);
    let use_sys_tls = cli.data == Path::new(kerosene_server::tls::DEFAULT_SYSTEM_DATA_DIR)
        || std::env::var_os("KEROSENE_USE_SYSTEM_TLS").is_some();
    let tls_paths = if use_sys_tls {
        kerosene_server::tls::TlsPaths::new(&cli.data)
    } else {
        kerosene_server::tls::TlsPaths::in_data_dir(&cli.data)
    };
    let (reused_tls, fingerprint) =
        if use_sys_tls && tls_paths.server_cert.exists() && tls_paths.ca_cert.exists() {
            (true, kerosene_server::tls::ca_fingerprint(&cli.data)?)
        } else {
            (
                false,
                kerosene_server::tls::generate(&cli.data, &kerosene_server::tls::default_names())?,
            )
        };
    let ca_path = if use_sys_tls {
        kerosene_server::tls::TlsPaths::new(&cli.data).ca_cert
    } else {
        kerosene_server::tls::TlsPaths::in_data_dir(&cli.data).ca_cert
    };
    if reused_tls {
        eprintln!("Using existing local certificate authority for HTTPS (fingerprint {fingerprint}).");
    } else {
        eprintln!("Created a local certificate authority for HTTPS (fingerprint {fingerprint}).");
        eprintln!(
            "Install {} on each device that will use Kerosene.",
            ca_path.display()
        );
    }
    show_phrase(
        &recovery,
        "Vault created. This is your recovery phrase. It is shown once and is the only way\n\
         back in if you forget the password. Write it down and keep it somewhere safe.",
    )?;
    eprintln!(
        "Argon2id: {} MiB, {} passes, {} lane",
        params.m_cost_kib() / 1024,
        params.t_cost(),
        params.p_cost()
    );
    Ok(ExitCode::SUCCESS)
}

fn show_phrase(recovery: &kerosene_crypto::RecoveryKey, intro: &str) -> Result<()> {
    let phrase = recovery.phrase()?;
    if !is_tty(1) {
        eprintln!(
            "warning: standard output is not a terminal; the recovery phrase goes wherever it is redirected"
        );
    }
    let mut text = format!("\n{intro}\n\n");
    for (i, word) in phrase.words().enumerate() {
        text.push_str(&format!("{:>4}. {word:<10}", i + 1));
        if i % 4 == 3 {
            text.push('\n');
        }
    }
    text.push('\n');
    say(&text);
    // The phrase text was on the heap only for printing; overwrite it.
    // SAFETY: zero bytes are valid UTF-8.
    unsafe { text.as_bytes_mut() }.fill(0);
    Ok(())
}

fn progress_line(r: &ImportReport) {
    eprint!(
        "\r{} files, {:.2} GB imported, {} already present, {} skipped",
        r.files,
        r.bytes as f64 / 1e9,
        r.skipped_existing,
        r.conflicts + r.unsupported + r.read_errors
    );
}

fn import(
    cli: &Cli,
    sources: &[PathBuf],
    into: &str,
    photos: bool,
    workers: Option<usize>,
    replace: bool,
) -> Result<ExitCode> {
    let mut vault = open(cli)?;
    let dest = if photos {
        vault.tree().photos_root()
    } else {
        vault.change(|e| e.mkdir_p(into))?
    };
    let mut opts = ImportOptions {
        replace,
        ..ImportOptions::default()
    };
    if let Some(w) = workers {
        opts.workers = w.max(1);
    }
    let interactive = is_tty(2);
    let start = Instant::now();
    let total = kerosene_vault::import_many(&mut vault, sources, dest, opts, &mut |r| {
        if interactive {
            progress_line(r)
        }
    })?;
    let secs = start.elapsed().as_secs_f64();
    if interactive {
        eprintln!();
    }
    say(&format!(
        "imported {} files ({:.2} GB) and {} folders in {:.1} s ({:.0} MB/s)\n\
         already present: {}, name conflicts: {}, unsupported: {}, unreadable: {}\n",
        total.files,
        total.bytes as f64 / 1e9,
        total.folders,
        secs,
        total.bytes as f64 / 1e6 / secs.max(1e-9),
        total.skipped_existing,
        total.conflicts,
        total.unsupported,
        total.read_errors
    ));
    if photos {
        say(&format!("not photos or videos (left out): {}\n", total.not_media));
        let has_export_counts = total.metadata_matched > 0
            || total.metadata_missing > 0
            || total.duplicates_merged > 0
            || total.already_in_vault > 0
            || total.albums_created > 0
            || total.album_items_created > 0
            || total.favorites_set > 0
            || total.unrecognized_csv > 0;
        if has_export_counts {
            say(&format!(
                "metadata matched: {}, no metadata found: {}, duplicates merged: {}\n\
                 already in Photos under another name: {}\n\
                 albums created: {}, album items created: {}, favorites set: {}\n",
                total.metadata_matched,
                total.metadata_missing,
                total.duplicates_merged,
                total.already_in_vault,
                total.albums_created,
                total.album_items_created,
                total.favorites_set
            ));
        }
        if total.unrecognized_csv > 0 {
            say(&format!(
                "unrecognized CSV layouts (files imported without that metadata): {}\n",
                total.unrecognized_csv
            ));
        }
        if total.metadata_ambiguous > 0 {
            say(&format!(
                "photos with some metadata left out (their file name fits several photos): {}\n",
                total.metadata_ambiguous
            ));
        }
        if let Some(tz) = total.time_zone {
            say(&format!("time zone for sidecar/CSV times: {tz}\n"));
            if tz.is_utc {
                say(
                    "warning: host time zone is UTC, so sidecar/CSV times were stored as UTC; \
                     set TZ for your local zone (for example: TZ=Europe/Istanbul kerosene import --photos ...)\n",
                );
            }
        }
    }
    if replace {
        say(&format!(
            "replaced (old content kept as a version): {}\n",
            total.replaced
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn export(cli: &Cli, dest: &Path, from: Option<&str>, photos: bool, versions: bool) -> Result<ExitCode> {
    let vault = open(cli)?;
    eprintln!("note: export writes decrypted files to the destination");
    let o = kerosene_vault::ExportOptions { versions };
    let r = match (from, photos) {
        (_, true) => kerosene_vault::export_with(&vault, vault.tree().photos_root(), dest, o)?,
        (Some(from), false) => kerosene_vault::export_with(&vault, vault.tree().resolve(from)?, dest, o)?,
        (None, false) => kerosene_vault::export_all_with(&vault, dest, o)?,
    };
    say(&format!(
        "exported {} files ({:.2} GB) and {} folders\n",
        r.files,
        r.bytes as f64 / 1e9,
        r.folders
    ));
    Ok(ExitCode::SUCCESS)
}

fn verify(cli: &Cli, quick: bool, workers: Option<usize>, show_names: bool) -> Result<ExitCode> {
    let vault = open(cli)?;
    let workers = workers.unwrap_or_else(|| ImportOptions::default().workers);
    let interactive = is_tty(2);
    let start = Instant::now();
    let r = kerosene_vault::verify(&vault, !quick, workers, &mut |done, total| {
        if interactive {
            eprint!(
                "\r{:.2} / {:.2} GB checked",
                done as f64 / 1e9,
                total as f64 / 1e9
            );
        }
    })?;
    if interactive {
        eprintln!();
    }
    say(&format!(
        "records, name tags and the vault state: checked (change {})\n\
         {} files, {:.2} GB {} in {:.1} s\nindex problems: {}, tree problems: {}, missing blobs: {}, damaged blobs: {}\n",
        vault.tree().seq(),
        r.files,
        r.bytes as f64 / 1e9,
        if quick { "checked (quick)" } else { "authenticated" },
        start.elapsed().as_secs_f64(),
        r.index_problems,
        r.rule_problems.len(),
        r.missing.len(),
        r.damaged.len()
    ));
    for p in &r.rule_problems {
        say(&format!("tree: {p}\n"));
    }
    let names = show_names && is_tty(1);
    if show_names && !names {
        eprintln!("--show-names only prints to a terminal; listing node IDs instead");
    }
    for (label, ids) in [("missing", &r.missing), ("damaged", &r.damaged)] {
        for id in ids {
            if names {
                say(&format!("{label}: /{}\n", vault.tree().path_of(id).join("/")));
            } else {
                say(&format!("{label}: node {id:?}\n"));
            }
        }
    }
    say(if r.is_ok() { "OK\n" } else { "PROBLEMS FOUND\n" });
    Ok(if r.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn backup(
    cli: &Cli,
    dest: Option<&Path>,
    url: Option<&str>,
    ca: Option<&Path>,
    keep: usize,
) -> Result<ExitCode> {
    let start = Instant::now();
    let interactive = is_tty(2);
    if let Some(url) = url {
        let mut remote = open_remote(cli, url, ca)?;
        if let Some(dest) = dest {
            let r = remote.backup_to_local(dest, keep, &mut |r| {
                if interactive {
                    eprint!(
                        "\r{} blobs copied ({:.2} GB)",
                        r.copied,
                        r.copied_bytes as f64 / 1e9
                    );
                }
            })?;
            if interactive {
                eprintln!();
            }
            say(&format!(
                "backup generation #{} (signed) done in {:.1} s: {} blobs copied ({:.2} GB), {} unchanged, {} pruned\n",
                r.counter,
                start.elapsed().as_secs_f64(),
                r.copied,
                r.copied_bytes as f64 / 1e9,
                r.unchanged,
                r.pruned
            ));
        } else {
            let snap = remote.backup_snapshot()?;
            let signed = remote.sign_pending_backups()?;
            let counter = snap["counter"].as_u64().unwrap_or(0);
            let copied = snap["copied"].as_u64().unwrap_or(0);
            let copied_bytes = snap["copied_bytes"].as_u64().unwrap_or(0);
            let unchanged = snap["unchanged"].as_u64().unwrap_or(0);
            let pruned = snap["pruned"].as_u64().unwrap_or(0);
            let already_signed = snap["signed"].as_bool().unwrap_or(false);
            let status = if already_signed || signed.contains(&counter) {
                "signed"
            } else {
                "pending"
            };
            say(&format!(
                "server backup generation #{counter} ({status}) done in {:.1} s: {copied} blobs copied ({:.2} GB), {unchanged} unchanged, {pruned} pruned (signed {} pending)\n",
                start.elapsed().as_secs_f64(),
                copied_bytes as f64 / 1e9,
                signed.len()
            ));
        }
        return Ok(ExitCode::SUCCESS);
    }

    let Some(dest) = dest else {
        return Err("pass DEST for an offline backup, or --url URL for a running server".into());
    };
    let mut vault = match open(cli) {
        Ok(v) => v,
        Err(e)
            if matches!(
                e.downcast_ref::<kerosene_vault::Error>(),
                Some(kerosene_vault::Error::Busy)
            ) =>
        {
            return Err(
                "the vault is in use by a running server; pass --url <URL> to back up while serving".into(),
            );
        }
        Err(e) => return Err(e),
    };
    let r = kerosene_vault::backup_with_keep(&mut vault, dest, keep, &mut |r| {
        if interactive {
            eprint!(
                "\r{} blobs copied ({:.2} GB)",
                r.copied,
                r.copied_bytes as f64 / 1e9
            );
        }
    })?;
    if interactive {
        eprintln!();
    }
    say(&format!(
        "backup generation #{} (signed) done in {:.1} s: {} blobs copied ({:.2} GB), {} unchanged, {} pruned\n",
        r.counter,
        start.elapsed().as_secs_f64(),
        r.copied,
        r.copied_bytes as f64 / 1e9,
        r.unchanged,
        r.pruned
    ));
    Ok(ExitCode::SUCCESS)
}

enum OwnedUnlock {
    Password(kerosene_crypto::Password),
    PasswordWithHw(kerosene_crypto::Password, [u8; 32]),
    Device(kerosene_crypto::DeviceKeyPair),
}

impl Drop for OwnedUnlock {
    fn drop(&mut self) {
        if let OwnedUnlock::PasswordWithHw(_, hw) = self {
            zeroize::Zeroize::zeroize(hw);
        }
    }
}

impl OwnedUnlock {
    fn as_unlock(&self) -> Unlock<'_> {
        match self {
            OwnedUnlock::Password(p) => Unlock::Password(p),
            OwnedUnlock::PasswordWithHw(p, h) => Unlock::PasswordWithHw(p, h),
            OwnedUnlock::Device(d) => Unlock::Device(d),
        }
    }
}

fn read_unlock(cli: &Cli) -> Result<OwnedUnlock> {
    if let Some(dk) = &cli.device_key {
        let pair = device::open_keyfile(dk, source(cli.password_fd))?;
        Ok(OwnedUnlock::Device(pair))
    } else if let Some(fd) = cli.hw_secret_fd {
        let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
        let hw = read_hw_secret_fd(fd)?;
        Ok(OwnedUnlock::PasswordWithHw(password, hw))
    } else {
        let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
        Ok(OwnedUnlock::Password(password))
    }
}

fn backup_verify(
    cli: &Cli,
    dest: &Path,
    deep: bool,
    workers: Option<usize>,
    allow_older: bool,
) -> Result<ExitCode> {
    let cred = read_unlock(cli)?;
    let workers = workers.unwrap_or_else(|| ImportOptions::default().workers);
    let interactive = is_tty(2);
    let start = Instant::now();
    let seen_dir = options(cli).seen_dir;
    let vopts = kerosene_vault::BackupVerifyOptions {
        deep,
        workers,
        seen_dir: seen_dir.as_deref(),
        enforce_kdf_floor: true,
        allow_older: allow_older || cli.accept_older_state,
    };
    let r = kerosene_vault::verify_backup(dest, cred.as_unlock(), &vopts, &mut |done, total| {
        if interactive {
            eprint!(
                "\r{:.2} / {:.2} GB checked",
                done as f64 / 1e9,
                total as f64 / 1e9
            );
        }
    })?;
    if interactive {
        eprintln!();
    }
    say(&format!(
        "backup verified ({} generation(s), newest #{}, {} blobs, {:.2} GB {}) in {:.1} s\n\
         index problems: {}, tree problems: {}, missing blobs: {}, damaged blobs: {}\n",
        r.generations,
        r.newest_counter,
        r.blobs_checked,
        r.bytes as f64 / 1e9,
        if deep { "authenticated (deep)" } else { "checked" },
        start.elapsed().as_secs_f64(),
        r.index_problems,
        r.rule_problems.len(),
        r.missing.len(),
        r.damaged.len()
    ));
    for p in &r.rule_problems {
        say(&format!("tree: {p}\n"));
    }
    for (label, ids) in [("missing", &r.missing), ("damaged", &r.damaged)] {
        for id in ids {
            say(&format!("{label}: node {id:?}\n"));
        }
    }
    say(if r.is_ok() { "OK\n" } else { "PROBLEMS FOUND\n" });
    Ok(if r.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn restore(
    cli: &Cli,
    snapshot: &Path,
    new_dir: &Path,
    allow_older: bool,
    deep: bool,
    workers: Option<usize>,
) -> Result<ExitCode> {
    let cred = read_unlock(cli)?;
    let workers = workers.unwrap_or_else(|| ImportOptions::default().workers);
    let interactive = is_tty(2);
    let start = Instant::now();
    let seen_dir = options(cli).seen_dir;
    let ropts = kerosene_vault::RestoreOptions {
        deep,
        workers,
        seen_dir: seen_dir.as_deref(),
        enforce_kdf_floor: true,
        allow_older: allow_older || cli.accept_older_state,
    };
    let r = kerosene_vault::restore_backup(snapshot, new_dir, cred.as_unlock(), &ropts, &mut |r| {
        if interactive {
            eprint!("\r{} blobs restored ({:.2} GB)", r.blobs, r.bytes as f64 / 1e9);
        }
    })?;
    if interactive {
        eprintln!();
    }
    say(&format!(
        "restored generation #{} into {} in {:.1} s ({} blobs, {:.2} GB)\n",
        r.counter,
        new_dir.display(),
        start.elapsed().as_secs_f64(),
        r.blobs,
        r.bytes as f64 / 1e9
    ));
    Ok(ExitCode::SUCCESS)
}

fn change_password(cli: &Cli, recovery: bool) -> Result<ExitCode> {
    let mut vault = if recovery {
        let key = secrets::recovery(source(cli.password_fd))?;
        let v = Vault::open(&cli.data, Unlock::Recovery(&key), &options(cli))?;
        report_cleanup(&v);
        v
    } else {
        open(cli)?
    };
    let new = secrets::new_password(source(cli.new_password_fd))?;
    let params = calibrate()?;
    vault.change_password(&new, params)?;
    say("password changed\n");
    Ok(ExitCode::SUCCESS)
}

fn recovery_rotate(cli: &Cli, url: Option<&str>, ca: Option<&Path>) -> Result<ExitCode> {
    let recovery = if let Some(url) = url {
        let ca = ca.map_or_else(
            || kerosene_server::tls::default_ca_path(&cli.data),
            Path::to_path_buf,
        );
        if !ca.exists() {
            return Err(format!("no CA certificate at {}: pass --ca", ca.display()).into());
        }
        let http = remote::Http::new(url, &ca)?;
        let seen = options(cli).seen_dir;
        let seen_opts = remote::SeenOptions {
            dir: seen.as_deref(),
            accept_older_state: cli.accept_older_state,
        };
        let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
        let mut hw = match cli.hw_secret_fd {
            Some(fd) => Some(read_hw_secret_fd(fd)?),
            None => None,
        };
        let res = (|| -> Result<kerosene_crypto::RecoveryKey> {
            let mut r = match &hw {
                Some(h) => remote::Remote::unlock_with_hw(http, &password, h, seen_opts)?,
                None => remote::Remote::unlock(http, &password, seen_opts)?,
            };
            r.rotate_recovery(&password, hw.as_ref())
        })();
        if let Some(h) = &mut hw {
            zeroize::Zeroize::zeroize(h);
        }
        res?
    } else {
        let mut vault = match open(cli) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.downcast_ref::<kerosene_vault::Error>(),
                    Some(kerosene_vault::Error::Busy)
                ) =>
            {
                return Err(
                    "the vault is in use by a running server; use `kerosene recovery rotate --url <URL>` or Settings -> New recovery phrase in the web app"
                        .into(),
                );
            }
            Err(e) => return Err(e),
        };
        vault.rotate_recovery()?
    };

    let intro = "New recovery phrase is active. The old recovery phrase no longer works.\n\
                 Write these 24 words down and keep them somewhere safe.";
    show_phrase(&recovery, intro)?;
    if cli.password_fd.is_none() {
        confirm_recovery_words(&recovery, intro)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn confirm_recovery_words(recovery: &kerosene_crypto::RecoveryKey, intro: &str) -> Result<()> {
    use rand_core::Rng as _;

    let phrase = recovery.phrase()?;
    let words: Vec<&str> = phrase.words().collect();
    let mut idxs: [usize; 24] = core::array::from_fn(|i| i);
    let mut rng = kerosene_vault::os_rng();
    let mut rb = [0u8; 24];
    rng.fill_bytes(&mut rb);
    for i in (1..24).rev() {
        let j = (rb[i] as usize) % (i + 1);
        idxs.swap(i, j);
    }
    let mut picks = [idxs[0], idxs[1], idxs[2]];
    picks.sort_unstable();

    eprintln!("Confirm you wrote down the new phrase by entering 3 words (input is hidden).");
    loop {
        let mut all_ok = true;
        for &idx in &picks {
            let prompt = format!("Word #{}: ", idx + 1);
            let typed = secrets::prompt_word(&prompt)?;
            let got = std::str::from_utf8(typed.as_slice()).unwrap_or("").trim();
            if !got.eq_ignore_ascii_case(words[idx]) {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            say("Recovery phrase confirmed.\n");
            return Ok(());
        }
        eprintln!("\nThat did not match. Showing the new recovery phrase again (it is already saved):");
        show_phrase(recovery, intro)?;
    }
}

/// `kerosene panic --local`: SIGUSR1 to the server whose pid file is in
/// the vault directory, after checking that the pid is a Kerosene process.
fn panic_local(data: &Path) -> Result<ExitCode> {
    let pid_path = data.join(kerosene_server::PID_FILE);
    let text = std::fs::read_to_string(&pid_path).map_err(|e| {
        format!(
            "no running server for {} ({}: {e})",
            data.display(),
            pid_path.display()
        )
    })?;
    let pid: i32 = text
        .trim()
        .parse()
        .ok()
        .filter(|p| *p > 1)
        .ok_or_else(|| format!("{} holds no process ID", pid_path.display()))?;
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    if !comm.trim().starts_with("kerosene") {
        return Err(format!(
            "process {pid} is not a Kerosene server (stale {})",
            pid_path.display()
        )
        .into());
    }
    // SAFETY: kill with a checked pid and a fixed signal number.
    if unsafe { libc::kill(pid, libc::SIGUSR1) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(format!(
            "could not signal process {pid}: {e} (try sudo, or systemctl kill -s SIGUSR1 kerosene)"
        )
        .into());
    }
    println!("panic lock sent to process {pid}");
    Ok(ExitCode::SUCCESS)
}

fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let (num, mul) = if let Some(v) = s.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600u64)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400u64)
    } else {
        return Err(format!(
            "invalid duration '{s}': use a number followed by s, m, h, or d (e.g. 6h, 30m), or 0"
        )
        .into());
    };
    let n: u64 = num.parse().map_err(|_| {
        format!("invalid duration '{s}': use a number followed by s, m, h, or d (e.g. 6h, 30m), or 0")
    })?;
    let secs = n
        .checked_mul(mul)
        .ok_or_else(|| format!("duration '{s}' is too large"))?;
    Ok(Duration::from_secs(secs))
}

fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty size".into());
    }
    let (num, mul) = match s.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&s[..s.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&s[..s.len() - 1], 1024u64 * 1024),
        Some(b'g' | b'G') => (&s[..s.len() - 1], 1024u64 * 1024 * 1024),
        Some(b't' | b'T') => (&s[..s.len() - 1], 1024u64 * 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid size '{s}': use bytes or a K/M/G/T suffix (e.g. 10G, 500M)"))?;
    n.checked_mul(mul)
        .ok_or_else(|| format!("size '{s}' is too large").into())
}

fn resolve_serve_listen(
    cli_listen: &[std::net::SocketAddr],
    env_listen: Option<&str>,
) -> Result<Vec<std::net::SocketAddr>> {
    let addrs = if !cli_listen.is_empty() {
        cli_listen.to_vec()
    } else if let Some(raw) = env_listen.map(str::trim).filter(|s| !s.is_empty()) {
        detect_listen::parse_listen_list(raw)?
    } else {
        vec!["127.0.0.1:8443".parse().expect("valid default socket addr")]
    };
    if addrs.is_empty() {
        return Err("no listen address configured".into());
    }
    for addr in &addrs {
        if addr.ip().is_unspecified() {
            return Err("refusing to listen on all interfaces; give the LAN address instead".into());
        }
    }
    Ok(addrs)
}

fn serve(
    cli: &Cli,
    listen: &[std::net::SocketAddr],
    idle_lock: u64,
    backup_dir: Option<&Path>,
    backup_every: &str,
    backup_keep: usize,
    drop_quota: &str,
) -> Result<ExitCode> {
    let drop_quota_bytes = parse_size(drop_quota)?;
    let env_listen = std::env::var("KEROSENE_LISTEN").ok();
    let listen_addrs = resolve_serve_listen(listen, env_listen.as_deref())?;
    let listen = listen_addrs.as_slice();
    let header_path = cli.data.join("vault.header");
    let setup_code = if header_path.exists() {
        if !kerosene_vault::read_header(&cli.data)?.has_verifier(AuthTarget::Password) {
            return Err("the vault header is missing its password verifier".into());
        }
        kerosene_server::setup::remove_code_file(&cli.data);
        None
    } else {
        Some(kerosene_server::setup::prepare_setup_dir(&cli.data)?)
    };
    if !kerosene_server::tls::TlsPaths::new(&cli.data)
        .server_cert
        .exists()
    {
        let mut names = kerosene_server::tls::default_names();
        // Inside systemd (`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`),
        // `getifaddrs()` cannot open AF_NETLINK; always include every `--listen`
        // address so the generated server certificate covers them.
        for addr in listen {
            let ip = addr.ip().to_string();
            if !names.contains(&ip) {
                names.push(ip);
            }
        }
        let fp = kerosene_server::tls::generate(&cli.data, &names)?;
        eprintln!("created TLS certificates (CA fingerprint {fp})");
    }
    let every = if backup_dir.is_some() {
        Some(parse_duration(backup_every)?)
    } else {
        None
    };
    let data_dir = std::fs::canonicalize(&cli.data)?;
    let tls_dir = kerosene_server::tls::resolve_dir(&cli.data);
    let canon_tls = if tls_dir.starts_with(&cli.data) || tls_dir.starts_with(&data_dir) {
        None
    } else {
        Some(std::fs::canonicalize(&tls_dir)?)
    };
    let canon_backup = if let Some(dir) = backup_dir {
        std::fs::create_dir_all(dir)?;
        let c = std::fs::canonicalize(dir)?;
        if c.starts_with(&data_dir) || data_dir.starts_with(&c) {
            return Err("--backup-dir and --data directories must not overlap".into());
        }
        Some(c)
    } else {
        None
    };
    eprintln!(
        "CA certificate: {}",
        kerosene_server::tls::TlsPaths::new(&cli.data).ca_cert.display()
    );
    let fingerprint = kerosene_server::tls::ca_fingerprint(&cli.data)?;
    eprintln!("CA fingerprint: {fingerprint}");
    if setup_code.is_some() {
        // Never print or log the setup code itself: it belongs only in
        // DATA/setup-code (0600) and in memory.
        eprintln!(
            "setup mode: no vault exists yet; run `kerosene setup-code` to view the one-time setup code"
        );
    } else {
        // Phones and other computers: scan to open the setup page, which
        // installs and checks the CA (see docs/DEVICES.md).
        let local_name = kerosene_server::tls::cert_local_name(&cli.data);
        for link in kerosene_server::devices::primary_setup_links(listen, local_name.as_deref(), &fingerprint)
        {
            eprintln!("\nAdd a device: scan this code, or open {}", link.url);
            if let Some(qr) = kerosene_server::devices::terminal_qr(&link.url) {
                eprintln!("{qr}");
            }
            for fb in &link.fallbacks {
                let fb_url = kerosene_server::devices::setup_url(fb, &fingerprint);
                eprintln!("  Fallback (IP): {fb_url}");
            }
        }
    }
    // Locked memory counts every thread's whole stack: bound the blocking
    // pool (disk writes, SQLite) instead of tokio's 512 threads.
    let ports: Vec<u16> = listen.iter().map(|a| a.port()).collect();
    let report =
        kerosene_server::sandbox::enter(&data_dir, canon_backup.as_deref(), canon_tls.as_deref(), &ports)?;
    eprintln!(
        "sandbox: landlock {:?}, seccomp denies {} system calls",
        report.landlock, report.denied_syscalls
    );
    if let Some(bdir) = &canon_backup {
        eprintln!(
            "backups: {} (keep {}, every {})",
            bdir.display(),
            backup_keep.max(1),
            backup_every
        );
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(64)
        .build()?;
    runtime.block_on(kerosene_server::run(kerosene_server::ServeOptions {
        data_dir: cli.data.clone(),
        listen: listen.to_vec(),
        idle_lock: Duration::from_secs(idle_lock.max(1) * 60),
        backup_dir: canon_backup,
        backup_every: every,
        backup_keep: backup_keep.max(1),
        drop_quota: drop_quota_bytes,
        setup_code,
    }))?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn print_setup_code(data: &Path, url_override: Option<&str>) -> Result<ExitCode> {
    if data.join("vault.header").exists() {
        return Err(format!(
            "a vault already exists in {}; setup mode is finished",
            data.display()
        )
        .into());
    }
    if !data.join(kerosene_server::setup::SETUP_CODE_FILE).exists() {
        return Err(format!(
            "no setup code found in {}; start `kerosene serve` first to enter setup mode",
            data.display()
        )
        .into());
    }
    let code = kerosene_server::setup::read_code_file(data)?;
    let formatted = kerosene_server::setup::format_code(&code);
    let fingerprint = kerosene_server::tls::ca_fingerprint(data)?;
    let fp_hex: String = fingerprint
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    say(&format!("Setup code:     {}\n", formatted.as_str()));
    say(&format!("CA fingerprint: {fingerprint}\n"));
    if let Some(u) = url_override {
        let base = u.trim().trim_end_matches('/');
        let link = zeroize::Zeroizing::new(format!("{base}/setup#fp={fp_hex}&code={}", formatted.as_str()));
        say(&format!(
            "\nOpen in a browser or scan to set up:\n  {}\n",
            link.as_str()
        ));
        if let Some(qr) = kerosene_server::devices::terminal_qr(link.as_str()) {
            say(&format!("{qr}\n"));
        }
        return Ok(ExitCode::SUCCESS);
    }

    let detected = doctor::detected_listen_addrs();
    let local_name = kerosene_server::tls::cert_local_name(data);
    let primary =
        kerosene_server::devices::primary_setup_links(&detected, local_name.as_deref(), &fingerprint);
    if !primary.is_empty() {
        for item in &primary {
            let link = zeroize::Zeroizing::new(format!("{}&code={}", item.url, formatted.as_str()));
            say(&format!(
                "\nOpen in a browser or scan to set up:\n  {}\n",
                link.as_str()
            ));
            if let Some(qr) = kerosene_server::devices::terminal_qr(link.as_str()) {
                say(&format!("{qr}\n"));
            }
            for fb in &item.fallbacks {
                let fb_link = zeroize::Zeroizing::new(format!(
                    "{}&code={}",
                    kerosene_server::devices::setup_url(fb, &fingerprint),
                    formatted.as_str()
                ));
                say(&format!("  Fallback (IP): {}\n", fb_link.as_str()));
            }
        }
    } else {
        let fallback_bases: Vec<String> = if !detected.is_empty() {
            detected.into_iter().map(|a| format!("https://{a}")).collect()
        } else {
            vec!["https://127.0.0.1:8443".to_owned()]
        };
        for base in &fallback_bases {
            let link =
                zeroize::Zeroizing::new(format!("{base}/setup#fp={fp_hex}&code={}", formatted.as_str()));
            say(&format!(
                "\nOpen in a browser or scan to set up:\n  {}\n",
                link.as_str()
            ));
            if let Some(qr) = kerosene_server::devices::terminal_qr(link.as_str()) {
                say(&format!("{qr}\n"));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Enters the server sandbox, then tries what a compromised server would
/// try. One `name=result` per line; `ok` means the kernel allowed it.
fn sandbox_probe(cli: &Cli, port: u16) -> Result<ExitCode> {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    let exe = std::env::current_exe()?;
    let data_dir = std::fs::canonicalize(&cli.data)?;
    kerosene_server::sandbox::enter(&data_dir, None, None, &[port])?;
    let res = |r: std::io::Result<()>| match r {
        Ok(()) => "ok".to_owned(),
        Err(e) => match e.raw_os_error() {
            Some(libc::EACCES) => "EACCES".to_owned(),
            Some(libc::EPERM) => "EPERM".to_owned(),
            Some(n) => format!("errno{n}"),
            None => format!("{e}"),
        },
    };
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/root".into());
    let tmp = std::env::temp_dir().join(format!("kerosene-probe-{}", std::process::id()));
    let lines = [
        (
            "write_data",
            res(std::fs::write(data_dir.join("probe.tmp"), b"x")),
        ),
        (
            "remove_data",
            res(std::fs::remove_file(data_dir.join("probe.tmp"))),
        ),
        (
            "write_drop",
            res(std::fs::create_dir_all(data_dir.join("drop"))
                .and_then(|()| std::fs::write(data_dir.join("drop/probe.tmp"), b"x"))
                .and_then(|()| std::fs::remove_file(data_dir.join("drop/probe.tmp")))),
        ),
        ("write_tmp", res(std::fs::write(&tmp, b"x"))),
        (
            "write_home",
            res(std::fs::write(home.join(".kerosene-probe"), b"x")),
        ),
        ("read_etc", res(std::fs::read("/etc/hostname").map(drop))),
        ("read_home", res(std::fs::read_dir(&home).map(drop))),
        (
            "read_usr",
            res(std::fs::read_dir("/usr/lib64")
                .or_else(|_| std::fs::read_dir("/usr/lib"))
                .map(drop)),
        ),
        (
            "exec_self",
            // status() inherits stdio: no /dev/null to open, so this
            // measures the exec itself.
            res(std::process::Command::new(&exe)
                .arg("--version")
                .status()
                .map(drop)),
        ),
        (
            "exec_other",
            res(std::process::Command::new("/usr/bin/true").status().map(drop)),
        ),
        (
            "bind_allowed",
            res(TcpListener::bind(("127.0.0.1", port)).map(drop)),
        ),
        (
            "bind_other",
            res(TcpListener::bind(("127.0.0.1", port.wrapping_add(1).max(1024))).map(drop)),
        ),
        (
            "connect_tcp",
            res(TcpStream::connect(("127.0.0.1", port)).map(drop)),
        ),
        ("udp", res(UdpSocket::bind(("127.0.0.1", 0)).map(drop))),
        (
            "memfd",
            res({
                // SAFETY: memfd_create with a valid name; the fd is closed.
                let fd = unsafe { libc::memfd_create(c"probe".as_ptr(), 0) };
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            }),
        ),
        (
            "fork",
            res({
                // SAFETY: fork in a probe; a child, if any, exits at once.
                match unsafe { libc::fork() } {
                    0 => unsafe { libc::_exit(0) },
                    -1 => Err(std::io::Error::last_os_error()),
                    pid => {
                        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
                        Ok(())
                    }
                }
            }),
        ),
        (
            "thread",
            res(std::thread::spawn(|| 7)
                .join()
                .map(drop)
                .map_err(|_| std::io::Error::other("panicked"))),
        ),
        (
            "ptrace",
            res({
                // SAFETY: a harmless ptrace request on the parent; expected to fail.
                let r = unsafe { libc::ptrace(libc::PTRACE_ATTACH, libc::getppid(), 0, 0) };
                if r == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            }),
        ),
    ];
    let _ = std::fs::remove_file(&tmp);
    for (name, r) in lines {
        say(&format!("{name}={r}\n"));
    }
    Ok(ExitCode::SUCCESS)
}

fn tls_show(cli: &Cli) -> Result<ExitCode> {
    let paths = kerosene_server::tls::TlsPaths::new(&cli.data);
    say(&format!(
        "CA certificate: {}\nfingerprint:    {}\nnames:          {}\n",
        paths.ca_cert.display(),
        kerosene_server::tls::ca_fingerprint(&cli.data)?,
        kerosene_server::tls::names(&cli.data)?.join(", ")
    ));
    Ok(ExitCode::SUCCESS)
}

fn media_cmd(
    cli: &Cli,
    url: &str,
    ca: Option<&Path>,
    worker: Option<&Path>,
    limit: usize,
    workers: Option<usize>,
) -> Result<ExitCode> {
    let ca = ca.map_or_else(
        || kerosene_server::tls::default_ca_path(&cli.data),
        Path::to_path_buf,
    );
    if !ca.exists() {
        return Err(format!("no CA certificate at {}: pass --ca", ca.display()).into());
    }
    let worker = media::worker_command(worker, cli.allow_unlocked_memory)?;
    let http = remote::Http::new(url, &ca)?;
    let seen = options(cli).seen_dir;
    let seen_opts = remote::SeenOptions {
        dir: seen.as_deref(),
        accept_older_state: cli.accept_older_state,
    };
    let mut r = if let Some(dk) = &cli.device_key {
        let pair = device::open_keyfile(dk, source(cli.password_fd))?;
        remote::Remote::unlock_device(http, &pair, seen_opts)?
    } else {
        let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
        remote::Remote::unlock(http, &password, seen_opts)?
    };
    let start = Instant::now();
    let interactive = is_tty(2);
    let workers =
        workers.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| (n.get() / 2).max(1)));
    let report = media::run(&mut r, worker, workers, limit, &mut |p| {
        if interactive {
            eprint!("\r{} of {} done", p.done + p.unsupported + p.failed, p.waiting);
        }
    })?;
    if interactive {
        eprintln!();
    }
    say(&media::summary(&report, start));
    Ok(ExitCode::SUCCESS)
}

fn tls_renew(cli: &Cli, extra: &[String]) -> Result<ExitCode> {
    let tls_dir = kerosene_server::tls::resolve_dir(&cli.data);
    let is_system = tls_dir == Path::new(kerosene_server::tls::SYSTEM_TLS_DIR);
    if !is_system {
        kerosene_vault::read_header(&cli.data)?;
    }
    let mut names = kerosene_server::tls::default_names();
    names.extend(extra.iter().cloned());
    names.sort();
    names.dedup();
    let fp = if is_system {
        // SAFETY: geteuid has no preconditions and never fails.
        if unsafe { libc::geteuid() } != 0 {
            return Err("run `sudo kerosene tls renew` as root to update /etc/kerosene/tls".into());
        }
        let (_, gid) = setup::lookup_kerosene_ids()
            .ok_or("system group 'kerosene' does not exist; run `sudo kerosene setup`")?;
        kerosene_server::tls::generate_system(&tls_dir, &names, gid)?
    } else {
        kerosene_server::tls::generate(&cli.data, &names)?
    };
    say(&format!(
        "new CA fingerprint {fp}\ncovers: {}\ninstall the new ca.crt on your devices\n",
        names.join(", ")
    ));
    Ok(ExitCode::SUCCESS)
}

fn format_utc_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn format_log_event(e: &kerosene_crypto::LogEntry, device_name: Option<&str>) -> String {
    use kerosene_crypto::{LogEvent, lock_reason};
    let dev_hex = if e.device_id == [0u8; 16] {
        None
    } else {
        Some(
            e.device_id
                .iter()
                .take(4)
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        )
    };
    let dev = match (device_name, dev_hex) {
        (Some(name), _) => format!(" ({name})"),
        (None, Some(short)) => format!(" ({short})"),
        (None, None) => String::new(),
    };
    match e.event {
        LogEvent::UnlockPassword => "unlocked with password".to_owned(),
        LogEvent::UnlockRecovery => "unlocked with recovery phrase".to_owned(),
        LogEvent::UnlockDevice => format!("unlocked with device{dev}"),
        LogEvent::Unlock2fa => "unlocked with password + hardware 2FA".to_owned(),
        LogEvent::FailedUnlocks => format!(
            "{} failed unlock {}",
            e.detail,
            if e.detail == 1 { "attempt" } else { "attempts" }
        ),
        LogEvent::Lock => {
            let why = match e.detail {
                lock_reason::MANUAL => "manual",
                lock_reason::AUTO => "idle timeout",
                lock_reason::SLEEP => "system sleep",
                lock_reason::PANIC => "panic",
                _ => "other",
            };
            format!("vault locked ({why})")
        }
        LogEvent::PasswordChanged => "password changed".to_owned(),
        LogEvent::RecoveryRotated => "recovery phrase rotated".to_owned(),
        LogEvent::DeviceEnrolled => format!("device enrolled{dev}"),
        LogEvent::DeviceRevoked => format!("device revoked{dev}"),
        LogEvent::Hw2faEnabled => "hardware 2FA enabled".to_owned(),
        LogEvent::Hw2faDisabled => "hardware 2FA disabled".to_owned(),
        LogEvent::ServerStarted => "server started".to_owned(),
        LogEvent::DropOverflow => format!("drop box full ({} dropped)", e.detail),
        LogEvent::Panic => format!("panic lock{dev}"),
        LogEvent::DeviceBlocked => format!("device blocked by panic{dev}"),
        LogEvent::DeviceUnblocked => format!("blocked device kept{dev}"),
        LogEvent::BackupTaken => format!("backup snapshot #{} taken", e.detail),
        LogEvent::BackupSigned => format!("backup snapshot #{} signed", e.detail),
        LogEvent::BackupFailed => "scheduled backup failed".to_owned(),
        LogEvent::DropUploadRejected => {
            use kerosene_crypto::drop_reject_reason as r;
            let why = match e.detail {
                r::MALFORMED => "malformed item",
                r::UNKNOWN_OR_REVOKED => "unknown or revoked uploader",
                r::BAD_SIGNATURE => "invalid signature",
                r::BAD_BLOB => "missing or invalid blob",
                _ => "rejected",
            };
            format!("locked upload rejected ({why}){dev}")
        }
        LogEvent::DropUploadIngested => format!(
            "ingested {} locked {}{dev}",
            e.detail,
            if e.detail == 1 { "upload" } else { "uploads" }
        ),
    }
}

fn log_cmd(cli: &Cli, url: Option<&str>, ca: Option<&Path>, limit: usize) -> Result<ExitCode> {
    if let Some(url) = url {
        let ca = ca.map_or_else(
            || kerosene_server::tls::default_ca_path(&cli.data),
            Path::to_path_buf,
        );
        if !ca.exists() {
            return Err(format!("no CA certificate at {}: pass --ca", ca.display()).into());
        }
        let http = remote::Http::new(url, &ca)?;
        let seen = options(cli).seen_dir;
        let seen_opts = remote::SeenOptions {
            dir: seen.as_deref(),
            accept_older_state: cli.accept_older_state,
        };
        let mut r = if let Some(dk) = &cli.device_key {
            let pair = device::open_keyfile(dk, source(cli.password_fd))?;
            remote::Remote::unlock_device(http, &pair, seen_opts)?
        } else if let Some(fd) = cli.hw_secret_fd {
            let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
            let mut hw = read_hw_secret_fd(fd)?;
            let res = remote::Remote::unlock_with_hw(http, &password, &hw, seen_opts);
            zeroize::Zeroize::zeroize(&mut hw);
            res?
        } else {
            let password = secrets::password(source(cli.password_fd), "Vault password: ")?;
            remote::Remote::unlock(http, &password, seen_opts)?
        };
        let ingest = r.ingest_drop()?;
        if ingest.failed_unlocks > 0 {
            eprintln!(
                "Warning: {} failed unlock {} since your last unlock",
                ingest.failed_unlocks,
                if ingest.failed_unlocks == 1 {
                    "attempt"
                } else {
                    "attempts"
                }
            );
        }
        let entries = r.tree().log_entries_newest_first(limit);
        if entries.is_empty() {
            say("no activity recorded yet\n");
            return Ok(ExitCode::SUCCESS);
        }
        for (seq, entry) in entries {
            let dev = (entry.device_id != [0u8; 16])
                .then(|| r.device_name(&entry.device_id))
                .flatten();
            say(&format!(
                "#{seq:<5} {}  {}\n",
                format_utc_ms(entry.time),
                format_log_event(&entry, dev)
            ));
        }
        Ok(ExitCode::SUCCESS)
    } else {
        let mut vault = match open(cli) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.downcast_ref::<kerosene_vault::Error>(),
                    Some(kerosene_vault::Error::Busy)
                ) =>
            {
                return Err(
                    "the vault is in use by a running server; use `kerosene log --url <URL>` or Settings -> Activity in the web app"
                        .into(),
                );
            }
            Err(e) => return Err(e),
        };
        let ingest = vault.ingest_drop()?;
        if ingest.failed_unlocks > 0 {
            eprintln!(
                "Warning: {} failed unlock {} since your last unlock",
                ingest.failed_unlocks,
                if ingest.failed_unlocks == 1 {
                    "attempt"
                } else {
                    "attempts"
                }
            );
        }
        let roster = vault.roster()?;
        let entries = vault.tree().log_entries_newest_first(limit);
        if entries.is_empty() {
            say("no activity recorded yet\n");
            return Ok(ExitCode::SUCCESS);
        }
        for (seq, entry) in entries {
            let dev = (entry.device_id != [0u8; 16])
                .then(|| {
                    let id = kerosene_crypto::DeviceId::from_bytes(entry.device_id);
                    roster.as_ref().and_then(|r| r.get(&id)).map(|d| d.name.as_str())
                })
                .flatten();
            say(&format!(
                "#{seq:<5} {}  {}\n",
                format_utc_ms(entry.time),
                format_log_event(&entry, dev)
            ));
        }
        Ok(ExitCode::SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_serve_listen_precedence_and_validation() {
        let a1: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let a2: std::net::SocketAddr = "192.168.1.20:8443".parse().unwrap();
        let a3: std::net::SocketAddr = "[fd00::20]:8443".parse().unwrap();

        // No CLI flag, no env -> default 127.0.0.1:8443.
        assert_eq!(resolve_serve_listen(&[], None).unwrap(), vec![a1]);
        assert_eq!(resolve_serve_listen(&[], Some("   ")).unwrap(), vec![a1]);

        // KEROSENE_LISTEN comma-separated list.
        assert_eq!(
            resolve_serve_listen(&[], Some("127.0.0.1:8443,192.168.1.20:8443,[fd00::20]:8443")).unwrap(),
            vec![a1, a2, a3]
        );

        // Explicit --listen overrides KEROSENE_LISTEN.
        assert_eq!(
            resolve_serve_listen(&[a2], Some("127.0.0.1:8443,10.0.0.5:8443")).unwrap(),
            vec![a2]
        );

        // Never 0.0.0.0 or ::.
        assert!(resolve_serve_listen(&[], Some("0.0.0.0:8443")).is_err());
        assert!(resolve_serve_listen(&[], Some("[::]:8443")).is_err());
        assert!(resolve_serve_listen(&["0.0.0.0:8443".parse().unwrap()], None).is_err());
    }

    #[test]
    fn setup_cli_flags_and_conflicts() {
        // Defaults: browser-setup mode, port 8443, empty listens.
        let cli = Cli::try_parse_from(["kerosene", "setup"]).unwrap();
        match cli.command {
            Command::Setup {
                listen,
                tailscale,
                configure_avahi,
                no_configure_avahi,
                browser_setup,
                init,
                no_init,
                port,
            } => {
                assert!(listen.is_empty());
                assert!(!tailscale);
                assert!(!configure_avahi);
                assert!(!no_configure_avahi);
                assert!(!browser_setup);
                assert!(!init);
                assert!(!no_init);
                assert_eq!(port, 8443);
            }
            _ => panic!("expected Setup command"),
        }

        // Repeatable --listen, --tailscale, --configure-avahi, --data, --init.
        let cli = Cli::try_parse_from([
            "kerosene",
            "--data",
            "/srv/vault",
            "setup",
            "--listen",
            "192.168.1.20:8443",
            "--listen",
            "[fd00::20]:8443",
            "--tailscale",
            "--configure-avahi",
            "--init",
        ])
        .unwrap();
        assert_eq!(cli.data_arg, Some(PathBuf::from("/srv/vault")));
        match cli.command {
            Command::Setup {
                listen,
                tailscale,
                configure_avahi,
                init,
                ..
            } => {
                assert_eq!(listen.len(), 2);
                assert!(tailscale);
                assert!(configure_avahi);
                assert!(init);
            }
            _ => panic!("expected Setup command"),
        }

        // Conflicting flag combinations are rejected by clap.
        for bad in [
            vec!["kerosene", "setup", "--configure-avahi", "--no-configure-avahi"],
            vec!["kerosene", "setup", "--browser-setup", "--init"],
            vec!["kerosene", "setup", "--browser-setup", "--no-init"],
            vec!["kerosene", "setup", "--init", "--no-init"],
            vec!["kerosene", "setup", "--listen", "not-an-addr"],
        ] {
            assert!(
                Cli::try_parse_from(bad.clone()).is_err(),
                "expected conflict/error for {bad:?}"
            );
        }
    }

    #[test]
    fn setup_command_refuses_non_root_execution() {
        // SAFETY: geteuid has no preconditions and never fails.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let err = setup::run(&setup::SetupOptions {
            data_dir: PathBuf::from("/var/lib/kerosene"),
            listen: Vec::new(),
            tailscale: false,
            avahi: setup::AvahiMode::No,
            mode: setup::SetupMode::BrowserSetup,
            port: 8443,
            allow_unlocked_memory: true,
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("root") || err.contains("sudo"), "got: {err}");
    }
}
