//! `kerosene versions`: list, restore and delete a file's earlier contents,
//! and set how long they are kept (FORMAT.md 15.4). Offline on `--data`, or
//! against a running server with `--url`.

use std::process::ExitCode;

use kerosene_client::{Edit, Tree, VersionSettings, time};
use kerosene_crypto::NodeId;
use kerosene_vault::Vault;

use crate::remote::Remote;
use crate::secrets::anyhow_lite::Result;
use crate::secrets::say;

/// A vault opened offline or through a server.
pub enum Target {
    /// `--data`, server stopped.
    Local(Box<Vault>),
    /// `--url`.
    Remote(Box<Remote>),
}

impl Target {
    fn tree(&self) -> &Tree {
        match self {
            Target::Local(v) => v.tree(),
            Target::Remote(r) => r.tree(),
        }
    }

    fn change(&mut self, f: &mut dyn FnMut(&mut Edit<'_>) -> kerosene_client::Result<()>) -> Result<()> {
        match self {
            Target::Local(v) => {
                v.change(|e| f(e))?;
                Ok(())
            }
            Target::Remote(r) => r.change(f),
        }
    }
}

/// What to do.
pub struct Request<'a> {
    /// The file, as a path below the Files root.
    pub path: Option<&'a str>,
    /// Restore version N (1 = newest).
    pub restore: Option<usize>,
    /// Delete version N.
    pub delete: Option<usize>,
    /// Show (and with `keep`/`days`, change) the retention settings.
    pub settings: bool,
    /// New `keep_versions`.
    pub keep: Option<u64>,
    /// New `keep_days`.
    pub days: Option<u64>,
}

fn size(b: u64) -> String {
    match b {
        b if b >= 1 << 30 => format!("{:.2} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.1} KB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

fn stamp(ms: i64) -> String {
    let (y, mo, d, h, mi, s) = time::civil(ms);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

/// Runs the request.
pub fn run(mut t: Target, req: &Request<'_>) -> Result<ExitCode> {
    if req.settings {
        if req.keep.is_some() || req.days.is_some() {
            let cur = t.tree().version_settings();
            let s = VersionSettings {
                keep_versions: req.keep.unwrap_or(cur.keep_versions),
                keep_days: req.days.unwrap_or(cur.keep_days),
            };
            let before = t.tree().version_space().0;
            t.change(&mut |e| e.set_version_settings(s).map(drop))?;
            let after = t.tree().version_space().0;
            say(&format!("pruned {} version(s)\n", before.saturating_sub(after)));
        }
        let s = t.tree().version_settings();
        let (n, bytes) = t.tree().version_space();
        say(&format!(
            "keep the newest {} versions of each file, and every version younger than {} days\n\
             {n} version(s), {}\n",
            s.keep_versions,
            s.keep_days,
            size(bytes)
        ));
        return Ok(ExitCode::SUCCESS);
    }
    let path = req.path.ok_or("name a file: kerosene versions /path/to/file")?;
    let file = t.tree().resolve(path)?;
    if !t.tree().get(&file).is_some_and(|e| e.is_file()) {
        return Err("not a file".into());
    }
    let pick = |t: &Target, n: usize| -> Result<NodeId> {
        let vs = t.tree().versions(&file);
        n.checked_sub(1)
            .and_then(|i| vs.get(i))
            .map(|(id, _)| *id)
            .ok_or_else(|| format!("no version {n}: the file has {}", vs.len()).into())
    };
    if let Some(n) = req.restore {
        let v = pick(&t, n)?;
        t.change(&mut |e| e.restore_version(&v).map(drop))?;
        say(&format!(
            "restored version {n}; the content it replaced is now version 1\n"
        ));
    } else if let Some(n) = req.delete {
        let v = pick(&t, n)?;
        t.change(&mut |e| e.delete_version(&v).map(drop))?;
        say(&format!("deleted version {n}\n"));
    }
    // Daily retention runs on clients: prune what the rules no longer keep.
    t.change(&mut |e| e.prune_versions().map(drop))?;
    let vs = t.tree().versions(&file);
    if vs.is_empty() {
        say("no earlier versions\n");
        return Ok(ExitCode::SUCCESS);
    }
    for (i, (_, e)) in vs.iter().enumerate() {
        say(&format!(
            "{:>3}  replaced {}  {:>10}  modified {}\n",
            i + 1,
            stamp(e.record.created),
            size(e.record.size.unwrap_or(0)),
            stamp(e.record.modified)
        ));
    }
    Ok(ExitCode::SUCCESS)
}
