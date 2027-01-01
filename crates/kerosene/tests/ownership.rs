//! Regression tests for vault file ownership when root runs offline commands
//! against a vault owned by an unprivileged user (e.g. a systemd service user).
//!
//! Requires root (`euid == 0`) so the test can drop to an unprivileged user and
//! run offline commands as root. Skips with a visible message when run without
//! root privileges.
#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The tests copy the binary and then spawn it. Run in parallel, one test
/// can fork while the other still holds its copy open for writing, and exec
/// then fails with "Text file busy". Run them one at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn new(tag: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).expect("random bytes");
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("kerosene-own-{tag}-{hex}"));
        fs::create_dir_all(&path).expect("create temp work dir");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod work dir");
        TempWorkDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        ChildGuard(Some(child))
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let pid = child.id() as libc::pid_t;
            // SAFETY: pid belongs to a live child process we spawned.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if child.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// An unprivileged `(uid, gid)` for one test: the first ID from `base` with no
/// account and no running process. Root refuses to open a vault while its
/// owner has processes running, so `nobody` (often used by system daemons)
/// would make the test depend on the host. Each test also gets its own owner,
/// so a process left over from the other test cannot make it fail.
fn unprivileged_ids(base: u32) -> (u32, u32) {
    let id = (base..base + 1000)
        .find(|&id| {
            // SAFETY: getpwuid/getgrgid only read the account databases; the
            // returned pointers are not used beyond the null check.
            let unused = unsafe { libc::getpwuid(id).is_null() && libc::getgrgid(id).is_null() };
            unused && !uid_has_processes(id)
        })
        .expect("a free uid for the test");
    (id, id)
}

fn uid_has_processes(uid: u32) -> bool {
    fs::read_dir("/proc")
        .expect("read /proc")
        .flatten()
        .filter_map(|e| fs::read_to_string(e.path().join("status")).ok())
        .any(|status| {
            status
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .is_some_and(|ids| ids.split_whitespace().any(|id| id.parse() == Ok(uid)))
        })
}

fn chown_path(path: &Path, uid: u32, gid: u32) {
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("valid path");
    // SAFETY: cpath is a NUL-terminated path we created inside our temp dir.
    let rc = unsafe { libc::lchown(cpath.as_ptr(), uid, gid) };
    assert_eq!(rc, 0, "lchown failed: {}", std::io::Error::last_os_error());
}

/// Returns every path under `root` (including `root` itself) whose lstat uid
/// or gid differs from `(uid, gid)`.
fn find_wrong_owners(root: &Path, uid: u32, gid: u32) -> Vec<(PathBuf, u32, u32)> {
    let mut wrong = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).expect("lstat vault entry");
        if meta.uid() != uid || meta.gid() != gid {
            wrong.push((path.clone(), meta.uid(), meta.gid()));
        }
        if meta.file_type().is_dir() {
            for entry in fs::read_dir(&path).expect("read vault dir") {
                stack.push(entry.expect("dir entry").path());
            }
        }
    }
    wrong
}

fn free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port()
}

fn drop_privs(cmd: &mut Command, uid: u32, gid: u32) {
    // SAFETY: pre_exec only calls async-signal-safe syscalls to drop privileges
    // in the child before exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgid(gid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn run_with_stdin(
    bin: &Path,
    args: &[&str],
    as_user: Option<(u32, u32)>,
    stdin_text: &str,
) -> std::process::Output {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some((uid, gid)) = as_user {
        drop_privs(&mut cmd, uid, gid);
    }
    let mut child = cmd.spawn().expect("spawn kerosene");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(stdin_text.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait kerosene")
}

/// Runs `change-password` with old password on fd 0 and new password on fd 3.
fn run_change_password_as_root(
    bin: &Path,
    vault: &Path,
    state: &Path,
    old_pw: &str,
    new_pw: &str,
    work: &Path,
) -> std::process::Output {
    let new_pw_path = work.join("new-pw.txt");
    fs::write(&new_pw_path, format!("{new_pw}\n")).expect("write temp pw file");
    let new_pw_file = File::open(&new_pw_path).expect("open temp pw file");
    let new_pw_fd = new_pw_file.as_raw_fd();

    let mut cmd = Command::new(bin);
    cmd.args([
        "--data",
        vault.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
        "--allow-unlocked-memory",
        "--password-fd",
        "0",
        "--new-password-fd",
        "3",
        "change-password",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    // SAFETY: pre_exec only calls async-signal-safe dup2/fcntl on an open fd
    // owned by the parent until spawn returns.
    unsafe {
        cmd.pre_exec(move || {
            if new_pw_fd != 3 && libc::dup2(new_pw_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn change-password");
    drop(new_pw_file);
    let _ = fs::remove_file(&new_pw_path);
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(format!("{old_pw}\n").as_bytes())
        .expect("write old password");
    child.wait_with_output().expect("wait change-password")
}

/// Runs a vault command with the password on stdin.
fn vault_cmd(
    bin: &Path,
    vault: &Path,
    state: &Path,
    as_user: Option<(u32, u32)>,
    pw: &str,
    rest: &[&str],
) -> std::process::Output {
    let mut args = vec![
        "--data",
        vault.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
        "--allow-unlocked-memory",
        "--password-fd",
        "0",
    ];
    args.extend_from_slice(rest);
    run_with_stdin(bin, &args, as_user, &format!("{pw}\n"))
}

fn assert_ok(what: &str, out: &std::process::Output) {
    assert!(
        out.status.success(),
        "{what} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Like [`find_wrong_owners`], leaving out symlinks: a snapshot's `blobs`
/// link keeps the owner that made it, which nothing depends on.
fn wrong_owners_in_backup(root: &Path, uid: u32, gid: u32) -> Vec<(PathBuf, u32, u32)> {
    let mut wrong = find_wrong_owners(root, uid, gid);
    wrong.retain(|(p, _, _)| !fs::symlink_metadata(p).expect("lstat").file_type().is_symlink());
    wrong
}

/// A backup root takes into the service's backup folder, offline or with
/// `--url`, must leave the service able to take its own there.
#[test]
fn root_backups_preserve_backup_folder_owner() {
    // SAFETY: geteuid has no preconditions and never fails.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP: root_backups_preserve_backup_folder_owner requires root (euid != 0)");
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (uid, gid) = unprivileged_ids(61000);
    let user = Some((uid, gid));
    let work = TempWorkDir::new("backup");
    let bin = work.path().join("kerosene");
    fs::copy(env!("CARGO_BIN_EXE_kerosene"), &bin).expect("copy kerosene binary");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod binary");

    let [vault, dest, user_state, root_state, src] =
        ["vault", "backup", "user-state", "root-state", "src"].map(|n| work.path().join(n));
    for d in [&vault, &dest, &user_state, &root_state, &src] {
        fs::create_dir(d).expect("create subdir");
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).expect("chmod subdir");
    }
    for d in [&vault, &dest, &user_state] {
        chown_path(d, uid, gid);
    }
    let pw = "ownership test password one";
    let as_root = |rest: &[&str]| vault_cmd(&bin, &vault, &root_state, None, pw, rest);
    // Each change makes the next backup a new generation with a new blob.
    let change = |n: u32| {
        fs::write(src.join(format!("{n}.txt")), format!("file {n}\n")).expect("write source");
        assert_ok("import", &as_root(&["import", src.to_str().unwrap()]));
    };
    let dest_str = dest.to_str().unwrap();
    assert_ok("init", &vault_cmd(&bin, &vault, &user_state, user, pw, &["init"]));

    change(1);
    assert_ok("offline backup as root", &as_root(&["backup", dest_str]));
    assert_eq!(wrong_owners_in_backup(&dest, uid, gid), Vec::new());

    change(2);
    let listen = format!("127.0.0.1:{}", free_loopback_port());
    let url = format!("https://{listen}");
    let serve = || {
        let mut cmd = Command::new(&bin);
        cmd.args([
            "--data",
            vault.to_str().unwrap(),
            "--allow-unlocked-memory",
            "serve",
        ])
        .args([
            "--listen",
            &listen,
            "--backup-dir",
            dest_str,
            "--backup-every",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        drop_privs(&mut cmd, uid, gid);
        let guard = ChildGuard::new(cmd.spawn().expect("spawn server as user"));
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(&listen).is_err() {
            assert!(Instant::now() < deadline, "server did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        guard
    };
    let mut server = serve();
    assert_ok(
        "server backup after an offline one",
        &as_root(&["backup", "--url", &url]),
    );
    server.stop();

    change(3);
    let mut server = serve();
    assert_ok(
        "backup --url into the folder as root",
        &as_root(&["backup", dest_str, "--url", &url]),
    );
    assert_eq!(wrong_owners_in_backup(&dest, uid, gid), Vec::new());
    server.stop();

    change(4);
    let mut server = serve();
    assert_ok(
        "server backup after a --url one",
        &as_root(&["backup", "--url", &url]),
    );
    server.stop();

    assert_ok(
        "deep verify as the service user",
        &vault_cmd(
            &bin,
            &vault,
            &user_state,
            user,
            pw,
            &["backup", "verify", dest_str, "--deep"],
        ),
    );

    // A folder root makes for itself stays out of the service's reach.
    let own = work.path().join("root-backup");
    assert_ok(
        "backup into a new folder",
        &as_root(&["backup", own.to_str().unwrap()]),
    );
    assert_eq!(find_wrong_owners(&own, 0, 0), Vec::new());
}

/// The vault folder can belong to root, such as a mount point the service may
/// write to. A certificate root renews there must stay readable for it.
#[test]
fn root_renews_the_certificate_for_the_service_in_a_root_owned_folder() {
    // SAFETY: geteuid has no preconditions and never fails.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!(
            "SKIP: root_renews_the_certificate_for_the_service_in_a_root_owned_folder requires root (euid != 0)"
        );
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (uid, gid) = unprivileged_ids(63000);
    let work = TempWorkDir::new("tls");
    let bin = work.path().join("kerosene");
    fs::copy(env!("CARGO_BIN_EXE_kerosene"), &bin).expect("copy kerosene binary");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod binary");

    let [vault, user_state, root_state, other] =
        ["vault", "user-state", "root-state", "other"].map(|n| work.path().join(n));
    for d in [&vault, &user_state, &root_state, &other] {
        fs::create_dir(d).expect("create subdir");
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).expect("chmod subdir");
    }
    chown_path(&user_state, uid, gid);
    chown_path(&vault, uid, gid);
    let pw = "ownership test password one";
    assert_ok(
        "init",
        &vault_cmd(&bin, &vault, &user_state, Some((uid, gid)), pw, &["init"]),
    );
    chown_path(&vault, 0, gid);
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o770)).expect("chmod vault");

    let tls = vault.join("tls");
    let renew = || vault_cmd(&bin, &vault, &root_state, None, pw, &["tls", "renew"]);
    let old = fs::read(tls.join("server.key")).expect("read key");
    assert_ok("tls renew as root", &renew());
    assert_ne!(fs::read(tls.join("server.key")).expect("read key"), old);
    assert_eq!(find_wrong_owners(&tls, uid, gid), Vec::new());

    // The service can put a link there; root must not follow it.
    fs::rename(&tls, vault.join("tls.old")).expect("move tls");
    std::os::unix::fs::symlink(&other, &tls).expect("link tls");
    chown_path(&tls, uid, gid);
    let out = renew();
    assert!(!out.status.success(), "root followed the link");
    assert_eq!(fs::read_dir(&other).expect("read dir").count(), 0);
}

#[test]
fn root_offline_commands_preserve_vault_owner() {
    // SAFETY: geteuid has no preconditions and never fails.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP: root_offline_commands_preserve_vault_owner requires root (euid != 0)");
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    let (uid, gid) = unprivileged_ids(62000);
    let work = TempWorkDir::new("regression");

    // Copy the test binary into the 0755 work dir so the unprivileged user can
    // always exec it even when the build tree lives under a 0700 home folder.
    let bin = work.path().join("kerosene");
    fs::copy(env!("CARGO_BIN_EXE_kerosene"), &bin).expect("copy kerosene binary");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod binary");

    let vault = work.path().join("vault");
    let user_state = work.path().join("user-state");
    let root_state = work.path().join("root-state");
    let src = work.path().join("private-src");

    for (d, mode, own) in [
        (&vault, 0o700, Some((uid, gid))),
        (&user_state, 0o700, Some((uid, gid))),
        (&root_state, 0o700, None),
        (&src, 0o700, None),
    ] {
        fs::create_dir(d).expect("create subdir");
        fs::set_permissions(d, fs::Permissions::from_mode(mode)).expect("chmod subdir");
        if let Some((u, g)) = own {
            chown_path(d, u, g);
        }
    }
    fs::write(src.join("secret-photo.txt"), b"hello from root-only folder\n").expect("write source");

    let pw1 = "ownership test password one";
    let pw2 = "ownership test password two";

    // 1. Create the vault as the unprivileged user.
    let init = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            user_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "init",
        ],
        Some((uid, gid)),
        &format!("{pw1}\n"),
    );
    assert!(
        init.status.success(),
        "init as unprivileged user failed:\n{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert_eq!(find_wrong_owners(&vault, uid, gid), Vec::new());

    // 2. Import as root from a root-only directory.
    let imp = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "import",
            src.to_str().unwrap(),
        ],
        None,
        &format!("{pw1}\n"),
    );
    assert!(
        imp.status.success(),
        "import as root failed:\n{}",
        String::from_utf8_lossy(&imp.stderr)
    );
    let wrong_after_import = find_wrong_owners(&vault, uid, gid);
    assert!(
        wrong_after_import.is_empty(),
        "import as root left wrongly owned entries in vault: {wrong_after_import:?}"
    );

    // 3. Rewrite vault.header via change-password as root.
    let chpw = run_change_password_as_root(&bin, &vault, &root_state, pw1, pw2, work.path());
    assert!(
        chpw.status.success(),
        "change-password as root failed:\n{}",
        String::from_utf8_lossy(&chpw.stderr)
    );
    let wrong_after_chpw = find_wrong_owners(&vault, uid, gid);
    assert!(
        wrong_after_chpw.is_empty(),
        "change-password as root left wrongly owned entries in vault: {wrong_after_chpw:?}"
    );

    // 4. Renew TLS certificates as root.
    let renew = Command::new(&bin)
        .args(["--data", vault.to_str().unwrap(), "tls", "renew"])
        .output()
        .expect("run tls renew");
    assert!(
        renew.status.success(),
        "tls renew as root failed:\n{}",
        String::from_utf8_lossy(&renew.stderr)
    );
    let wrong_after_tls = find_wrong_owners(&vault, uid, gid);
    assert!(
        wrong_after_tls.is_empty(),
        "tls renew as root left wrongly owned entries in vault: {wrong_after_tls:?}"
    );

    // 4b. Rotate recovery phrase and enroll/revoke a device as root.
    let rot = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "recovery",
            "rotate",
        ],
        None,
        &format!("{pw2}\n"),
    );
    assert!(
        rot.status.success(),
        "recovery rotate as root failed:\n{}",
        String::from_utf8_lossy(&rot.stderr)
    );
    assert_eq!(find_wrong_owners(&vault, uid, gid), Vec::new());

    let dev_key = work.path().join("dev.key");
    let dev_pub = work.path().join("dev.pub");
    let dev_init = run_with_stdin(
        &bin,
        &[
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "device",
            "init",
            dev_key.to_str().unwrap(),
            "--pub",
            dev_pub.to_str().unwrap(),
        ],
        None,
        "device key password\n",
    );
    assert!(dev_init.status.success(), "device init failed");
    let enroll = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "device",
            "enroll",
            dev_pub.to_str().unwrap(),
            "--name",
            "laptop",
        ],
        None,
        &format!("{pw2}\n"),
    );
    assert!(
        enroll.status.success(),
        "device enroll as root failed:\n{}",
        String::from_utf8_lossy(&enroll.stderr)
    );
    assert_eq!(find_wrong_owners(&vault, uid, gid), Vec::new());
    let revoke = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "device",
            "revoke",
            "laptop",
        ],
        None,
        &format!("{pw2}\n"),
    );
    assert!(
        revoke.status.success(),
        "device revoke as root failed:\n{}",
        String::from_utf8_lossy(&revoke.stderr)
    );
    assert_eq!(find_wrong_owners(&vault, uid, gid), Vec::new());

    // 5. Start the server as the unprivileged user and unlock through it.
    let port = free_loopback_port();
    let listen = format!("127.0.0.1:{port}");
    let url = format!("https://{listen}");
    let mut serve_cmd = Command::new(&bin);
    serve_cmd
        .args([
            "--data",
            vault.to_str().unwrap(),
            "--allow-unlocked-memory",
            "serve",
            "--listen",
            &listen,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    drop_privs(&mut serve_cmd, uid, gid);
    let mut server = ChildGuard::new(serve_cmd.spawn().expect("spawn server as user"));

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(&listen).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let unlock = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            user_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "log",
            "--url",
            &url,
            "--ca",
            vault.join("tls/ca.crt").to_str().unwrap(),
        ],
        Some((uid, gid)),
        &format!("{pw2}\n"),
    );
    assert!(
        unlock.status.success(),
        "unlock through server running as unprivileged user failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&unlock.stdout),
        String::from_utf8_lossy(&unlock.stderr)
    );

    // 6. While the vault's owner has processes running (here the server, with
    //    the vault unlocked), offline import as root must be refused.
    let busy = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "import",
            src.to_str().unwrap(),
        ],
        None,
        &format!("{pw2}\n"),
    );
    assert!(
        !busy.status.success(),
        "offline import should be refused while vault is unlocked"
    );
    let busy_err = String::from_utf8_lossy(&busy.stderr);
    assert!(
        busy_err.contains("has processes running"),
        "expected the owner-busy refusal while the server runs, got: {busy_err}"
    );

    server.stop();

    // 6b. A `staging/` swapped for a symlink must not let root empty the
    //     directory it points to.
    let decoy = work.path().join("decoy");
    fs::create_dir(&decoy).expect("create decoy dir");
    fs::write(decoy.join("keep-me"), b"x").expect("write decoy file");
    let staging = vault.join("staging");
    let staging_bak = vault.join("staging.bak");
    fs::rename(&staging, &staging_bak).expect("move staging aside");
    std::os::unix::fs::symlink(&decoy, &staging).expect("plant staging symlink");
    let swapped = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "import",
            src.to_str().unwrap(),
        ],
        None,
        &format!("{pw2}\n"),
    );
    assert!(
        !swapped.status.success(),
        "root import must refuse a symlinked staging directory"
    );
    assert!(
        decoy.join("keep-me").exists(),
        "root followed the staging symlink"
    );
    fs::remove_file(&staging).expect("remove staging symlink");
    fs::rename(&staging_bak, &staging).expect("restore staging");

    // 6c. A vault reached through a symlink: an admin's root-owned link in a
    //     root-owned directory works; the same link owned by the vault's
    //     owner is refused (it could point root anywhere).
    let link = work.path().join("vault-link");
    std::os::unix::fs::symlink(&vault, &link).expect("create vault symlink");
    let import_via = |data: &Path, tag: &str| {
        // A fresh folder each time, so the import never meets existing names.
        let from = work.path().join(format!("src-{tag}"));
        fs::create_dir(&from).expect("create import source");
        fs::write(from.join(format!("{tag}.txt")), tag).expect("write import source");
        run_with_stdin(
            &bin,
            &[
                "--data",
                data.to_str().unwrap(),
                "--state-dir",
                root_state.to_str().unwrap(),
                "--allow-unlocked-memory",
                "--password-fd",
                "0",
                "import",
                from.to_str().unwrap(),
            ],
            None,
            &format!("{pw2}\n"),
        )
    };
    let via_root_link = import_via(&link, "root-link");
    assert_ok("import through a root-owned vault symlink", &via_root_link);
    assert_eq!(find_wrong_owners(&vault, uid, gid), Vec::new());
    chown_path(&link, uid, gid);
    assert!(
        !import_via(&link, "user-link").status.success(),
        "root must refuse a vault symlink owned by the vault's owner"
    );
    fs::remove_file(&link).expect("remove vault symlink");

    // 7. Doctor ownership check must report OK on the healthy vault, then FAIL
    //    if a pre-existing root-owned entry is planted (and offline commands
    //    must not silently repair it).
    let doc_ok = Command::new(&bin)
        .args(["--data", vault.to_str().unwrap(), "doctor", "--json"])
        .output()
        .expect("run doctor --json");
    let json_ok: serde_json::Value = serde_json::from_slice(&doc_ok.stdout).expect("parse doctor json");
    let own_ok = json_ok["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "ownership")
        .expect("ownership check present in doctor --json");
    assert_eq!(own_ok["status"], "OK", "expected ownership OK: {own_ok}");

    let stray = vault.join("blobs").join("root-stray-marker");
    fs::write(&stray, b"broken").expect("plant root-owned marker");

    // Running an offline verify as root must not silently repair the marker.
    let verify = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "verify",
            "--quick",
        ],
        None,
        &format!("{pw2}\n"),
    );
    assert!(verify.status.success(), "verify --quick failed");
    assert_eq!(
        fs::symlink_metadata(&stray).expect("stat stray").uid(),
        0,
        "offline command must not silently repair pre-existing wrongly owned file"
    );

    let doc_fail = Command::new(&bin)
        .args(["--data", vault.to_str().unwrap(), "doctor", "--json"])
        .output()
        .expect("run doctor --json on broken vault");
    assert!(
        !doc_fail.status.success(),
        "doctor should exit non-zero when ownership check fails"
    );
    let json_fail: serde_json::Value = serde_json::from_slice(&doc_fail.stdout).expect("parse doctor json");
    let own_fail = json_fail["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "ownership")
        .expect("ownership check present in doctor --json");
    assert_eq!(own_fail["status"], "FAIL", "expected ownership FAIL: {own_fail}");
    let msg = own_fail["message"].as_str().unwrap_or("");
    let fix = own_fail["fix"].as_str().unwrap_or("");
    assert!(
        !msg.contains("root-stray-marker"),
        "must not leak filenames: {msg}"
    );
    assert!(
        !fix.contains("root-stray-marker"),
        "must not leak filenames: {fix}"
    );
    assert!(
        fix.contains("sudo chown -R ") && fix.contains(vault.to_str().unwrap()),
        "expected repair command in fix, got: {fix}"
    );

    // 8. Symlink safety: a symlink planted by the vault owner inside the vault
    //    must never trick root into chowning a target outside the vault.
    let _ = fs::remove_file(&stray);
    let outside_secret = work.path().join("outside-root-file");
    fs::write(&outside_secret, b"root-secret").expect("write outside file");
    let lock_path = vault.join("vault.lock");
    let _ = fs::remove_file(&lock_path);
    std::os::unix::fs::symlink(&outside_secret, &lock_path).expect("plant vault.lock symlink");
    chown_path(&lock_path, uid, gid);

    let sym_lock = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "verify",
            "--quick",
        ],
        None,
        &format!("{pw2}\n"),
    );
    assert!(
        !sym_lock.status.success(),
        "root must refuse to follow vault.lock symlink"
    );
    assert_eq!(
        fs::symlink_metadata(&outside_secret).expect("stat outside").uid(),
        0,
        "outside target must stay owned by root"
    );
    fs::remove_file(&lock_path).expect("remove lock symlink");

    let outside_dir = work.path().join("outside-root-dir");
    fs::create_dir(&outside_dir).expect("create outside dir");
    let staging_path = vault.join("staging");
    fs::remove_dir_all(&staging_path).expect("remove staging dir");
    std::os::unix::fs::symlink(&outside_dir, &staging_path).expect("plant staging symlink");
    chown_path(&staging_path, uid, gid);

    let sym_staging = run_with_stdin(
        &bin,
        &[
            "--data",
            vault.to_str().unwrap(),
            "--state-dir",
            root_state.to_str().unwrap(),
            "--allow-unlocked-memory",
            "--password-fd",
            "0",
            "import",
            src.to_str().unwrap(),
        ],
        None,
        &format!("{pw2}\n"),
    );
    assert!(
        !sym_staging.status.success(),
        "root must refuse to follow staging/ symlink"
    );
    assert_eq!(
        fs::symlink_metadata(&outside_dir)
            .expect("stat outside dir")
            .uid(),
        0,
        "outside dir must stay owned by root"
    );
    assert!(
        fs::read_dir(&outside_dir)
            .expect("read outside dir")
            .next()
            .is_none(),
        "nothing must be created inside outside dir"
    );
}
