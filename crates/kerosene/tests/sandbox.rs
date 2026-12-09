//! The server sandbox, through the real binary: inside it, a compromised
//! server can still use its data directory, listen on its port and start
//! threads, and nothing else. It cannot read /usr, start a process or run
//! any program, itself included.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::process::Command;

#[test]
fn server_sandbox_blocks_writes_reads_exec_and_network() {
    let dir = std::env::temp_dir().join(format!("kerosene-sandbox-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_kerosene"))
        .args(["--allow-unlocked-memory", "--data"])
        .arg(&dir)
        .args(["__sandbox-probe", "18731"])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r: HashMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
    let expect = [
        ("write_data", "ok"),
        ("remove_data", "ok"),
        ("write_drop", "ok"),
        ("write_tmp", "EACCES"),
        ("write_home", "EACCES"),
        ("read_etc", "EACCES"),
        ("read_home", "EACCES"),
        ("read_usr", "EACCES"),
        ("exec_self", "EPERM"),
        ("exec_other", "EPERM"),
        ("bind_allowed", "ok"),
        ("bind_other", "EACCES"),
        ("connect_tcp", "EACCES"),
        ("udp", "EPERM"),
        ("memfd", "EPERM"),
        ("fork", "EPERM"),
        ("thread", "ok"),
        ("ptrace", "EPERM"),
    ];
    for (name, want) in expect {
        assert_eq!(r.get(name).copied(), Some(want), "{name}\n{text}");
    }
}
