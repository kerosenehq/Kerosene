//! The worker process: enter the sandbox, then answer requests on
//! stdin/stdout until stdin closes.

use std::fs::File;
use std::io::{self, BufReader, BufWriter};
use std::os::fd::FromRawFd;
#[cfg(feature = "video")]
use std::sync::{Arc, Mutex};

use crate::process::process_image;
use crate::protocol::*;
#[cfg(feature = "video")]
use crate::video::Pipe;

/// The worker's ends of the pipe (the video module shares it).
#[cfg(not(feature = "video"))]
struct Pipe {
    input: BufReader<File>,
    output: BufWriter<File>,
}

/// Argument that lets the worker run when its memory cannot be locked
/// (the server passes it on from its own `--allow-unlocked-memory`).
pub const ALLOW_UNLOCKED: &str = "--allow-unlocked-memory";

/// Locks the worker's memory: it holds decoded plaintext. Not inherited
/// from the server across exec, so the worker does it itself, before the
/// sandbox (which forbids mlockall). An allocation past the limit then
/// fails and the worker aborts, which costs one thumbnail.
fn lock_memory() {
    // SAFETY: mlockall takes flags only.
    let r = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT) };
    if r != 0 && !std::env::args().any(|a| a == ALLOW_UNLOCKED) {
        eprintln!(
            "kerosene media worker: mlockall failed: {}",
            io::Error::last_os_error()
        );
        std::process::exit(71);
    }
}

/// Worker entry point. Never returns.
pub fn main() -> ! {
    lock_memory();
    // libheif loads its decoder plugins from disk: before the sandbox.
    #[cfg(feature = "heif")]
    crate::heif::init();
    #[cfg(feature = "video")]
    crate::video::init();
    #[cfg(target_os = "linux")]
    if let Err(e) = crate::sandbox::enter() {
        eprintln!("kerosene media worker: {e}");
        std::process::exit(70);
    }
    // SAFETY: the worker owns fds 0 and 1 and nothing else uses them.
    let (stdin, stdout) = unsafe { (File::from_raw_fd(0), File::from_raw_fd(1)) };
    // Mutated in place without the video feature, shared behind a lock with it.
    #[allow(unused_mut)]
    let mut pipe = Pipe {
        input: BufReader::with_capacity(1 << 20, stdin),
        output: BufWriter::with_capacity(1 << 20, stdout),
    };
    #[cfg(feature = "video")]
    let pipe = Arc::new(Mutex::new(pipe));
    loop {
        #[cfg(feature = "video")]
        let mut guard = pipe.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(feature = "video")]
        let Pipe { input, output } = &mut *guard;
        #[cfg(not(feature = "video"))]
        let Pipe { input, output } = &mut pipe;
        let (kind, body) = match read_frame(input) {
            Ok(Some(f)) => f,
            Ok(None) => std::process::exit(0),
            Err(_) => std::process::exit(65),
        };
        let written = match kind {
            REQ_IMAGE => answer(output, process_image(&body)),
            REQ_VIDEO => {
                let size = body
                    .try_into()
                    .map(u64::from_le_bytes)
                    .unwrap_or_else(|_| std::process::exit(64));
                #[cfg(feature = "video")]
                {
                    // The video reader takes the pipe for its range requests.
                    drop(guard);
                    let result = crate::video::process_video(Arc::clone(&pipe), size);
                    guard = pipe.lock().unwrap_or_else(|e| e.into_inner());
                    answer(&mut guard.output, result)
                }
                #[cfg(not(feature = "video"))]
                {
                    let _ = size;
                    answer(output, Err(crate::process::ProcessError::Unsupported))
                }
            }
            #[cfg(feature = "test-hooks")]
            k if k >= 0xF0 => test_hook(k, output),
            _ => std::process::exit(64),
        };
        if written.is_err() {
            std::process::exit(74);
        }
    }
}

fn answer(
    output: &mut impl io::Write,
    result: Result<crate::Output, crate::process::ProcessError>,
) -> io::Result<()> {
    match result {
        Ok(out) => write_frame(output, RESP_OK, &encode_output(&out)),
        Err(e) => {
            let (k, b) = encode_error(&e);
            write_frame(output, k, &b)
        }
    }
}

#[cfg(feature = "test-hooks")]
fn test_hook(kind: u8, output: &mut impl io::Write) -> io::Result<()> {
    match kind {
        REQ_TEST_SEGFAULT => {
            // SAFETY: deliberately not safe: a test of crash containment.
            unsafe { std::ptr::null_mut::<u64>().write_volatile(1) };
            unreachable!()
        }
        REQ_TEST_ABORT => std::process::abort(),
        REQ_TEST_SPIN => loop {
            std::hint::spin_loop();
        },
        REQ_TEST_ALLOC => {
            let mut hog: Vec<Vec<u8>> = Vec::new();
            loop {
                hog.push(vec![1u8; 64 * 1024 * 1024]);
            }
        }
        REQ_TEST_PROBE => write_frame(output, RESP_REPORT, probe().as_bytes()),
        _ => std::process::exit(64),
    }
}

/// Tries what a compromised decoder would try, and reports each result.
#[cfg(feature = "test-hooks")]
fn probe() -> String {
    fn res(r: libc::c_long) -> String {
        if r >= 0 {
            "ALLOWED".into()
        } else {
            io::Error::last_os_error()
                .raw_os_error()
                .map_or("?".into(), |e| match e {
                    libc::EPERM => "EPERM".into(),
                    libc::EACCES => "EACCES".into(),
                    e => format!("errno {e}"),
                })
        }
    }
    // SAFETY: raw syscalls with valid arguments; each is expected to fail.
    unsafe {
        let read = res(libc::open(c"/etc/hostname".as_ptr(), libc::O_RDONLY) as libc::c_long);
        let create = res(libc::open(
            c"/tmp/kerosene-escape".as_ptr(),
            libc::O_CREAT | libc::O_WRONLY,
            0o600,
        ) as libc::c_long);
        let socket = res(libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) as libc::c_long);
        let argv = [c"/bin/true".as_ptr(), std::ptr::null()];
        let exec = res(libc::execve(c"/bin/true".as_ptr(), argv.as_ptr(), std::ptr::null()) as libc::c_long);
        let fork = res(libc::fork() as libc::c_long);
        let kill = res(libc::kill(libc::getppid(), 0) as libc::c_long);
        let ptrace = res(libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0));
        // Threads are allowed (decoders use them) and stay sandboxed.
        let thread =
            std::thread::spawn(|| libc::open(c"/etc/hostname".as_ptr(), libc::O_RDONLY) as libc::c_long)
                .join()
                .map_or("spawn failed".to_owned(), |r| format!("thread-open={}", res(r)));
        format!(
            "open={read} create={create} socket={socket} execve={exec} fork={fork} kill={kill} ptrace={ptrace} {thread}"
        )
    }
}
