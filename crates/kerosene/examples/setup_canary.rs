//! Canary helper for browser setup mode (`POST /api/setup`).
//!
//! Reads the formatted 26-char setup code from `--code-fd` and the vault
//! password from `--password-fd`, builds the exact length-prefixed binary
//! `POST /api/setup` body at the full 256 MiB Argon2id cost (`MIN_M_COST_KIB`),
//! and writes the raw body to stdout (never logging secrets) so
//! `tools/canary.sh` can submit it via `curl` and scan disk/RAM/swap.

use std::io::{Read, Write};
use std::os::fd::FromRawFd;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use kerosene_client::Tree;
use kerosene_crypto::secret::{LockPolicy, set_lock_policy};
use kerosene_crypto::{KdfParams, Password, create_vault};
use serde_json::json;
use zeroize::Zeroize;

fn read_line_fd(fd: i32) -> String {
    // SAFETY: caller passed an open inherited file descriptor via CLI.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut raw = String::new();
    f.read_to_string(&mut raw).expect("read secret fd");
    if fd <= 2 {
        let _ = std::os::fd::IntoRawFd::into_raw_fd(f);
    }
    let trimmed = raw.trim().to_owned();
    raw.zeroize();
    trimmed
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn main() {
    set_lock_policy(LockPolicy::BestEffort);
    let mut args = std::env::args().skip(1);
    let mut code_fd: Option<i32> = None;
    let mut pass_fd: Option<i32> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--code-fd" => code_fd = Some(args.next().expect("--code-fd").parse().expect("fd")),
            "--password-fd" => pass_fd = Some(args.next().expect("--password-fd").parse().expect("fd")),
            other => panic!("unknown arg: {other}"),
        }
    }
    let mut code_text = read_line_fd(code_fd.expect("missing --code-fd"));
    let code = kerosene_server::setup::parse_code(&code_text).expect("parse setup code");
    code_text.zeroize();

    let mut pass_text = read_line_fd(pass_fd.expect("missing --password-fd"));
    let pw = Password::new(&pass_text).expect("password");
    pass_text.zeroize();

    let params = KdfParams::new(256 * 1024, 1, 1).expect("kdf params");
    let mut rng = kerosene_vault::os_rng();
    let new = create_vault(&mut rng, &pw, params).expect("create_vault");
    let mut header = new.header;
    let pk = header
        .public_params()
        .expect("public params")
        .derive(&pw)
        .expect("derive");
    header
        .set_verifiers(&new.keys, &pk, Some(&new.recovery))
        .expect("verifiers");
    header.set_drop_key(&new.keys, 1).expect("drop key");
    header.set_vault_sign_key(&new.keys, 1).expect("vault sign key");

    let tree = Tree::empty();
    let mut edit = tree.edit(1_700_000_000_000);
    edit.create_roots().expect("create roots");
    let prepared = edit.finish(&new.keys, &mut rng).expect("finish roots");
    let w = &prepared.write;
    let write_json = json!({
        "base_seq": w.base_seq,
        "upserts": w.upserts.iter().map(|u| json!({
            "id": hex(u.id.as_bytes()),
            "tag": B64.encode(u.name_tag),
            "record": B64.encode(&u.record),
        })).collect::<Vec<_>>(),
        "deletes": Vec::<String>::new(),
        "state": B64.encode(&w.state),
    })
    .to_string();

    let hdr_ct = header.to_bytes();
    let hdr_bytes = hdr_ct.as_bytes();
    let write_bytes = write_json.as_bytes();
    let server_key = new.keys.server_key().expect("server_key");

    let mut out = Vec::with_capacity(16 + 32 + 4 + hdr_bytes.len() + 4 + write_bytes.len());
    out.extend_from_slice(&code[..]);
    out.extend_from_slice(server_key.as_slice());
    out.extend_from_slice(&(hdr_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(hdr_bytes);
    out.extend_from_slice(&(write_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(write_bytes);

    std::io::stdout().write_all(&out).expect("write setup body");
    out.zeroize();
}
