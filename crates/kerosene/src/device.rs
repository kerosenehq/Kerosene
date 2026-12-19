//! `kerosene device`: post-quantum device identities, enrollment, revocation
//! and first-contact rollback anchors (FORMAT.md section 13).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use kerosene_crypto::{
    DeviceId, DeviceKeyPair, DevicePublicKey, DeviceRole, DeviceRoster, KdfParams, VaultHeader,
};
use kerosene_vault::seen::Seen;
use kerosene_vault::{OpenOptions as VaultOpenOptions, Unlock, Vault, os_rng};

use crate::remote::{self, Remote};
use crate::secrets::anyhow_lite::Result;
use crate::secrets::{self, Source, say};

/// Opens an encrypted `KRSD` device keyfile into locked memory.
pub fn open_keyfile(path: &Path, src: Source) -> Result<DeviceKeyPair> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (_, params) = DeviceKeyPair::parse_keyfile_public(&bytes)?;
    if params.m_cost_kib() < 262_144 || params.p_cost() != 1 {
        return Err("device keyfile has weaker Argon2id parameters than allowed".into());
    }
    let pw = secrets::password(src, "Device key passphrase: ")?;
    Ok(DeviceKeyPair::open_keyfile(&bytes, &pw)?)
}

/// First-contact rollback anchor parsed from `kero-anchor:v1:...` or a
/// `/setup#fp=...&v=...&c=...&d=...&m=...&t=...` link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub vault_id: [u8; 16],
    pub counter: u64,
    pub digest: [u8; 32],
    pub roster_version: u64,
    pub m_cost_kib: u32,
    pub t_cost: u32,
}

impl Anchor {
    pub fn format_token(&self) -> String {
        format!(
            "kero-anchor:v1:v={}&c={}&d={}&rv={}&m={}&t={}",
            hex(&self.vault_id),
            self.counter,
            hex(&self.digest),
            self.roster_version,
            self.m_cost_kib,
            self.t_cost,
        )
    }

    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        let query = if let Some(rest) = s.strip_prefix("kero-anchor:v1:") {
            rest
        } else if let Some((_, frag)) = s.split_once('#') {
            frag
        } else {
            return Err("expected kero-anchor:v1:... or a Kerosene setup URL with #...".into());
        };
        let (mut v, mut c, mut d, mut rv, mut m, mut t) = (None, None, None, 0u64, None, None);
        for part in query.split('&') {
            let Some((k, val)) = part.split_once('=') else {
                continue;
            };
            match k {
                "v" => v = parse_hex16(val),
                "c" => c = val.parse::<u64>().ok(),
                "d" => d = parse_hex32(val),
                "rv" => rv = val.parse::<u64>().map_err(|_| "bad rv in anchor")?,
                "m" => m = val.parse::<u32>().ok(),
                "t" => t = val.parse::<u32>().ok(),
                _ => {}
            }
        }
        let vault_id = v.ok_or("anchor is missing vault ID (v)")?;
        let counter = c
            .filter(|&x| x >= 1)
            .ok_or("anchor is missing valid counter (c)")?;
        let digest = d.ok_or("anchor is missing state digest (d)")?;
        let m_cost_kib = m
            .filter(|&x| x >= 262_144)
            .ok_or("anchor has missing or weak Argon2id memory cost (m)")?;
        let t_cost = t
            .filter(|&x| x >= 1)
            .ok_or("anchor has missing or zero Argon2id time cost (t)")?;
        Ok(Anchor {
            vault_id,
            counter,
            digest,
            roster_version: rv,
            m_cost_kib,
            t_cost,
        })
    }
}

pub fn format_anchor(header: &VaultHeader, counter: u64, digest: &[u8; 32]) -> Result<String> {
    let kdf = header.public_params().ok_or("header has no password slot")?.kdf();
    let a = Anchor {
        vault_id: header.vault_id(),
        counter,
        digest: *digest,
        roster_version: header.roster_digest().map_or(0, |d| d.version),
        m_cost_kib: kdf.m_cost_kib(),
        t_cost: kdf.t_cost(),
    };
    Ok(a.format_token())
}

pub fn init_device(keyfile: &Path, pub_out: Option<&Path>, pass_src: Source) -> Result<ExitCode> {
    if keyfile.exists() {
        return Err(format!("{}: already exists", keyfile.display()).into());
    }
    let passphrase = secrets::new_password(pass_src)?;
    eprintln!("Measuring this machine for Argon2id (about 2 seconds)...");
    let epoch = Instant::now();
    let params = KdfParams::calibrate(Duration::from_secs(1), || epoch.elapsed())?;
    let mut rng = os_rng();
    let pair = DeviceKeyPair::generate(&mut rng)?;
    let sealed = pair.seal_keyfile(&mut rng, &passphrase, params)?;
    if let Some(parent) = keyfile.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(keyfile)
        .map_err(|e| format!("{}: {e}", keyfile.display()))?;
    f.write_all(sealed.as_bytes())?;
    f.sync_all()?;
    if let Some(p) = pub_out {
        write_pub(p, pair.public())?;
    }
    say(&format!(
        "created device key: {}\ndevice ID:          {}\nfingerprint:        {}\n",
        keyfile.display(),
        pair.device_id(),
        pair.public().fingerprint_short(),
    ));
    if let Some(p) = pub_out {
        say(&format!("public bundle:      {}\n", p.display()));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn show_device(keyfile: &Path, pub_out: Option<&Path>) -> Result<ExitCode> {
    let bytes = fs::read(keyfile).map_err(|e| format!("{}: {e}", keyfile.display()))?;
    let (public, _) = DeviceKeyPair::parse_keyfile_public(&bytes)?;
    if let Some(p) = pub_out {
        write_pub(p, &public)?;
    }
    say(&format!(
        "device ID:   {}\nfingerprint: {}\n",
        public.device_id,
        public.fingerprint_short(),
    ));
    if let Some(p) = pub_out {
        say(&format!("wrote public bundle to {}\n", p.display()));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn read_public_bundle(path: &Path) -> Result<DevicePublicKey> {
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Accept raw 3,218-byte binary, a KRSD keyfile (extracting its public prefix),
    // or base64 text.
    if raw.len() == kerosene_crypto::DEVICE_PUBLIC_LEN {
        return Ok(DevicePublicKey::from_bytes(&raw)?);
    }
    if raw.len() == kerosene_crypto::DEVICE_KEYFILE_LEN && raw.starts_with(b"KRSD") {
        return Ok(DeviceKeyPair::parse_keyfile_public(&raw)?.0);
    }
    let text = std::str::from_utf8(&raw).map_err(|_| "unrecognized device public key file")?;
    let decoded = B64
        .decode(text.trim())
        .map_err(|_| "unrecognized device public key file")?;
    Ok(DevicePublicKey::from_bytes(&decoded)?)
}

fn write_pub(path: &Path, public: &DevicePublicKey) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(&public.to_bytes())?;
    f.sync_all()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn enroll(
    data_dir: &Path,
    url: Option<&str>,
    ca: Option<&Path>,
    pub_path: &Path,
    name: &str,
    role: DeviceRole,
    can_unlock: bool,
    pass_src: Source,
    opts: &VaultOpenOptions,
) -> Result<ExitCode> {
    let public = read_public_bundle(pub_path)?;
    let password = secrets::password(pass_src, "Vault password: ")?;
    let (roster, anchor) = if let Some(url) = url {
        let ca = resolve_ca(data_dir, ca)?;
        let http = remote::Http::new(url, &ca)?;
        let mut r = Remote::unlock(
            http,
            &password,
            remote::SeenOptions {
                dir: opts.seen_dir.as_deref(),
                accept_older_state: opts.accept_older_state,
            },
        )?;
        let roster = r.enroll_device(&password, public.clone(), name.to_owned(), role, can_unlock)?;
        let anchor = format_anchor(r.header(), r.tree().seq(), r.tree().state_digest())?;
        (roster, anchor)
    } else {
        let mut vault = Vault::open(data_dir, Unlock::Password(&password), opts)?;
        let roster = vault.enroll_device(public.clone(), name.to_owned(), role, can_unlock)?;
        let anchor = format_anchor(vault.header(), vault.tree().seq(), vault.tree().state_digest())?;
        (roster, anchor)
    };
    say(&format!(
        "enrolled device '{}' ({})\nfingerprint:    {}\nrole:           {}\nunlock slot:    {}\nroster version: {}\nfirst-contact anchor:\n  {anchor}\n",
        name,
        public.device_id,
        public.fingerprint_short(),
        match role {
            DeviceRole::Client => "client",
            DeviceRole::Sync => "sync",
            DeviceRole::Uploader => "uploader",
        },
        if can_unlock { "yes" } else { "no" },
        roster.version,
    ));
    Ok(ExitCode::SUCCESS)
}

pub fn list(
    data_dir: &Path,
    url: Option<&str>,
    ca: Option<&Path>,
    device_key: Option<&Path>,
    pass_src: Source,
    opts: &VaultOpenOptions,
) -> Result<ExitCode> {
    let blocked: Vec<DeviceId>;
    let roster: Option<DeviceRoster> = if let Some(url) = url {
        let ca = resolve_ca(data_dir, ca)?;
        let http = remote::Http::new(url, &ca)?;
        let seen = remote::SeenOptions {
            dir: opts.seen_dir.as_deref(),
            accept_older_state: opts.accept_older_state,
        };
        let mut r = if let Some(dk) = device_key {
            let pair = open_keyfile(dk, pass_src)?;
            Remote::unlock_device(http, &pair, seen)?
        } else {
            let pw = secrets::password(pass_src, "Vault password: ")?;
            Remote::unlock(http, &pw, seen)?
        };
        blocked = r.blocked()?;
        r.roster().cloned()
    } else {
        let vault = if let Some(dk) = device_key {
            let pair = open_keyfile(dk, pass_src)?;
            Vault::open(data_dir, Unlock::Device(&pair), opts)?
        } else {
            let pw = secrets::password(pass_src, "Vault password: ")?;
            Vault::open(data_dir, Unlock::Password(&pw), opts)?
        };
        blocked = kerosene_vault::read_blocked(data_dir)?;
        vault.roster()?
    };
    match roster {
        None => say("no devices enrolled\n"),
        Some(r) if r.entries.is_empty() => {
            say(&format!("no devices enrolled (roster version {})\n", r.version));
        }
        Some(r) => {
            say(&format!("roster version {}\n", r.version));
            for e in &r.entries {
                say(&format!(
                    "{}  {:16}  {:6}  unlock={:<3}  fp={}{}\n",
                    e.public.device_id,
                    e.name,
                    match e.role {
                        DeviceRole::Client => "client",
                        DeviceRole::Sync => "sync",
                        DeviceRole::Uploader => "uploader",
                    },
                    if e.can_unlock { "yes" } else { "no" },
                    e.public.fingerprint_short(),
                    if blocked.contains(&e.public.device_id) {
                        "  BLOCKED by panic: `kerosene device revoke` or `kerosene device keep`"
                    } else {
                        ""
                    },
                ));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `kerosene device keep`: lifts a panic block on a running server.
pub fn keep(
    data_dir: &Path,
    url: &str,
    ca: Option<&Path>,
    target: &str,
    device_key: Option<&Path>,
    pass_src: Source,
    opts: &VaultOpenOptions,
) -> Result<ExitCode> {
    let ca = resolve_ca(data_dir, ca)?;
    let http = remote::Http::new(url, &ca)?;
    let seen = remote::SeenOptions {
        dir: opts.seen_dir.as_deref(),
        accept_older_state: opts.accept_older_state,
    };
    let mut r = if let Some(dk) = device_key {
        let pair = open_keyfile(dk, pass_src)?;
        Remote::unlock_device(http, &pair, seen)?
    } else {
        let pw = secrets::password(pass_src, "Vault password: ")?;
        Remote::unlock(http, &pw, seen)?
    };
    let id = resolve_device_id(r.roster(), target)?;
    if r.unblock(&id)? {
        say(&format!("device {id} kept; it can unlock again\n"));
    } else {
        say(&format!("device {id} was not blocked\n"));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn revoke(
    data_dir: &Path,
    url: Option<&str>,
    ca: Option<&Path>,
    target: &str,
    pass_src: Source,
    opts: &VaultOpenOptions,
) -> Result<ExitCode> {
    let password = secrets::password(pass_src, "Vault password: ")?;
    let (id, roster) = if let Some(url) = url {
        let ca = resolve_ca(data_dir, ca)?;
        let http = remote::Http::new(url, &ca)?;
        let mut r = Remote::unlock(
            http,
            &password,
            remote::SeenOptions {
                dir: opts.seen_dir.as_deref(),
                accept_older_state: opts.accept_older_state,
            },
        )?;
        let id = resolve_device_id(r.roster(), target)?;
        let (removed, roster) = r.revoke_device(&password, &id)?;
        if !removed {
            return Err("device not found in roster".into());
        }
        (id, roster)
    } else {
        let mut vault = Vault::open(data_dir, Unlock::Password(&password), opts)?;
        let current = vault.roster()?;
        let id = resolve_device_id(current.as_ref(), target)?;
        let (removed, roster) = vault.revoke_device(&id)?;
        if !removed {
            return Err("device not found in roster".into());
        }
        (id, roster)
    };
    say(&format!(
        "revoked device {} (roster version {})\n",
        id, roster.version
    ));
    Ok(ExitCode::SUCCESS)
}

pub fn anchor_cmd(
    data_dir: &Path,
    url: Option<&str>,
    ca: Option<&Path>,
    device_key: Option<&Path>,
    token: Option<&str>,
    pass_src: Source,
    opts: &VaultOpenOptions,
) -> Result<ExitCode> {
    if let Some(tok) = token {
        let a = Anchor::parse(tok)?;
        let dir = opts
            .seen_dir
            .as_deref()
            .ok_or("no state directory configured (pass --state-dir or set HOME)")?;
        let seen = Seen::new(dir, &a.vault_id);
        let kdf = KdfParams::read(a.m_cost_kib, a.t_cost, 1)?;
        seen.raise_all(a.counter, Some(kdf), a.roster_version, Some(a.digest))?;
        say(&format!(
            "pinned first-contact anchor for vault {}\n  counter >= {}, roster >= {}, Argon2id >= {} KiB / {} passes\n",
            hex(&a.vault_id),
            a.counter,
            a.roster_version,
            a.m_cost_kib,
            a.t_cost,
        ));
        return Ok(ExitCode::SUCCESS);
    }
    let anchor = if let Some(url) = url {
        let ca = resolve_ca(data_dir, ca)?;
        let http = remote::Http::new(url, &ca)?;
        let seen = remote::SeenOptions {
            dir: opts.seen_dir.as_deref(),
            accept_older_state: opts.accept_older_state,
        };
        let r = if let Some(dk) = device_key {
            let pair = open_keyfile(dk, pass_src)?;
            Remote::unlock_device(http, &pair, seen)?
        } else {
            let pw = secrets::password(pass_src, "Vault password: ")?;
            Remote::unlock(http, &pw, seen)?
        };
        format_anchor(r.header(), r.tree().seq(), r.tree().state_digest())?
    } else {
        let vault = if let Some(dk) = device_key {
            let pair = open_keyfile(dk, pass_src)?;
            Vault::open(data_dir, Unlock::Device(&pair), opts)?
        } else {
            let pw = secrets::password(pass_src, "Vault password: ")?;
            Vault::open(data_dir, Unlock::Password(&pw), opts)?
        };
        format_anchor(vault.header(), vault.tree().seq(), vault.tree().state_digest())?
    };
    say(&format!("{anchor}\n"));
    Ok(ExitCode::SUCCESS)
}

fn resolve_device_id(roster: Option<&DeviceRoster>, target: &str) -> Result<DeviceId> {
    if let Ok(id) = DeviceId::from_hex(target) {
        return Ok(id);
    }
    let Some(r) = roster else {
        return Err("no devices enrolled".into());
    };
    let matches: Vec<DeviceId> = r
        .entries
        .iter()
        .filter(|e| e.name == target)
        .map(|e| e.public.device_id)
        .collect();
    match matches.as_slice() {
        [id] => Ok(*id),
        [] => Err(format!("no enrolled device matching '{target}'").into()),
        _ => Err(format!("more than one device named '{target}'; pass its 32-hex device ID").into()),
    }
}

fn resolve_ca(data_dir: &Path, ca: Option<&Path>) -> Result<PathBuf> {
    let p = ca.map_or_else(
        || kerosene_server::tls::default_ca_path(data_dir),
        Path::to_path_buf,
    );
    if !p.exists() {
        return Err(format!("no CA certificate at {}: pass --ca", p.display()).into());
    }
    Ok(p)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
