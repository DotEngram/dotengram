//! Transaction undo journal (`~/.dotengram/undo.json`) and `dotengram undo` command.
//!
//! Records recent memory saves and superseding updates (bounded to the last 20 entries,
//! Unix mode 0600, atomic locked writes) so users can cleanly undo an accidental auto-save
//! or rule replacement.
//!
//! GDPR invariant: `dotengram forget` is NEVER undoable, and shredding a key or slot also
//! forensically purges and zeroes any matching entries from `~/.dotengram/undo.json`.

use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::audit::audit_auto_log;
use crate::cartridge::{compile_jsonl_preserving_model, load_jsonl_blocks, save_jsonl_blocks};
use crate::os::{home_dir, now_epoch, secure_zero, write_atomic_durable, FileLock};

const MAX_UNDO_ENTRIES: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoRetired {
    pub key: String,
    pub version: i32,
    pub preview: String,
}

impl UndoRetired {
    fn to_json(&self) -> Value {
        json!({
            "key": self.key,
            "version": self.version,
            "preview": self.preview,
        })
    }

    fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            key: v.get("key")?.as_str()?.to_string(),
            version: v.get("version")?.as_i64()? as i32,
            preview: v.get("preview").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoEntry {
    pub epoch: i64,
    pub jsonl_path: String,
    pub cart_path: String,
    pub added_key: String,
    pub added_version: i32,
    pub added_preview: String,
    pub extra_added: Vec<UndoRetired>,
    pub retired: Vec<UndoRetired>,
}

impl UndoEntry {
    fn to_json(&self) -> Value {
        let ret: Vec<Value> = self.retired.iter().map(UndoRetired::to_json).collect();
        let mut obj = json!({
            "epoch": self.epoch,
            "jsonl_path": self.jsonl_path,
            "cart_path": self.cart_path,
            "added_key": self.added_key,
            "added_version": self.added_version,
            "added_preview": self.added_preview,
            "retired": ret,
        });
        if !self.extra_added.is_empty() {
            let ex: Vec<Value> = self.extra_added.iter().map(UndoRetired::to_json).collect();
            obj["extra_added"] = Value::Array(ex);
        }
        obj
    }

    fn from_json(v: &Value) -> Option<Self> {
        let retired = v
            .get("retired")
            .and_then(|r| r.as_array())
            .map(|arr| arr.iter().filter_map(UndoRetired::from_json).collect())
            .unwrap_or_default();
        let extra_added = v
            .get("extra_added")
            .and_then(|r| r.as_array())
            .map(|arr| arr.iter().filter_map(UndoRetired::from_json).collect())
            .unwrap_or_default();
        Some(Self {
            epoch: v.get("epoch").and_then(|x| x.as_i64()).unwrap_or(0),
            jsonl_path: v.get("jsonl_path").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            cart_path: v.get("cart_path").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            added_key: v.get("added_key")?.as_str()?.to_string(),
            added_version: v.get("added_version")?.as_i64()? as i32,
            added_preview: v.get("added_preview").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            extra_added,
            retired,
        })
    }
}

fn undo_paths() -> Option<(PathBuf, PathBuf)> {
    let base = home_dir()?.join(".dotengram");
    Some((base.join("undo.json"), base.join("undo.lock")))
}

fn canonical_string(p: &Path) -> String {
    if p.as_os_str().is_empty() {
        return String::new();
    }
    if let Ok(c) = p.canonicalize() {
        return c.to_string_lossy().into_owned();
    }
    if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
        if let Ok(cp) = parent.canonicalize() {
            return cp.join(name).to_string_lossy().into_owned();
        }
    }
    p.to_string_lossy().into_owned()
}

pub fn make_preview(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    const MAX_CHARS: usize = 120;
    if collapsed.chars().count() <= MAX_CHARS {
        collapsed
    } else {
        let mut s: String = collapsed.chars().take(MAX_CHARS - 1).collect();
        s = s.trim_end().to_string();
        s.push('\u{2026}');
        s
    }
}

fn zero_undo_entry(e: &mut UndoEntry) {
    unsafe {
        secure_zero(e.jsonl_path.as_bytes_mut());
        secure_zero(e.cart_path.as_bytes_mut());
        secure_zero(e.added_key.as_bytes_mut());
        secure_zero(e.added_preview.as_bytes_mut());
        for a in &mut e.extra_added {
            secure_zero(a.key.as_bytes_mut());
            secure_zero(a.preview.as_bytes_mut());
        }
        for r in &mut e.retired {
            secure_zero(r.key.as_bytes_mut());
            secure_zero(r.preview.as_bytes_mut());
        }
    }
}

fn set_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn write_undo_entries(path: &Path, entries: &[UndoEntry]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let arr: Vec<Value> = entries.iter().map(UndoEntry::to_json).collect();
    let mut payload = serde_json::to_vec_pretty(&arr)
        .map_err(|e| io::Error::other(format!("serialize undo: {e}")))?;
    payload.push(b'\n');
    write_atomic_durable(path, &payload)?;
    set_mode_0600(path);
    secure_zero(&mut payload);
    Ok(())
}

fn load_undo_entries(path: &Path) -> Vec<UndoEntry> {
    let Ok(mut raw) = fs::read(path) else {
        return Vec::new();
    };
    let parsed = serde_json::from_slice::<Value>(&raw)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .map(|arr| arr.iter().filter_map(UndoEntry::from_json).collect())
        .unwrap_or_default();
    secure_zero(&mut raw);
    parsed
}

/// Zero-overwrites an existing file in place and fsyncs it (for GDPR shred).
fn zero_overwrite_file_inplace(path: &Path) {
    if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(path) {
        if let Ok(meta) = f.metadata() {
            let len = meta.len() as usize;
            if len > 0 {
                let zeros = vec![0u8; len.min(65536)];
                let _ = f.seek(SeekFrom::Start(0));
                let mut rem = len;
                while rem > 0 {
                    let chunk = rem.min(zeros.len());
                    if f.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    rem -= chunk;
                }
                let _ = f.sync_all();
            }
        }
    }
}

/// Record a memory save or superseding update onto `~/.dotengram/undo.json`.
pub fn record_undo(
    jsonl_path: &Path,
    cart_path: Option<&Path>,
    added_key: &str,
    added_version: i32,
    added_text: &str,
    retired: Vec<UndoRetired>,
) {
    record_undo_batch(
        jsonl_path,
        cart_path,
        vec![UndoRetired {
            key: added_key.to_string(),
            version: added_version,
            preview: make_preview(added_text),
        }],
        retired,
    );
}

/// Record a multi-block atomic batch (e.g. `dotengram polish --apply`) as one undoable step.
pub fn record_undo_batch(
    jsonl_path: &Path,
    cart_path: Option<&Path>,
    mut added: Vec<UndoRetired>,
    retired: Vec<UndoRetired>,
) {
    if added.is_empty() {
        return;
    }
    let Some((undo_file, lock_file)) = undo_paths() else {
        return;
    };
    if let Some(parent) = undo_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _lock = FileLock::open(&lock_file, true, false).ok();
    let mut entries = load_undo_entries(&undo_file);
    let cart_str = cart_path.map(canonical_string).unwrap_or_default();
    let first = added.remove(0);
    entries.push(UndoEntry {
        epoch: now_epoch(),
        jsonl_path: canonical_string(jsonl_path),
        cart_path: cart_str,
        added_key: first.key,
        added_version: first.version,
        added_preview: first.preview,
        extra_added: added,
        retired,
    });
    if entries.len() > MAX_UNDO_ENTRIES {
        let excess = entries.len() - MAX_UNDO_ENTRIES;
        for mut dropped in entries.drain(..excess) {
            zero_undo_entry(&mut dropped);
        }
    }
    let _ = write_undo_entries(&undo_file, &entries);
}

/// Forensically purges any undo journal entries referencing `target_key` (either as `added_key`
/// or in `retired`) so 0 bytes of a GDPR-forgotten secret survive on disk in `~/.dotengram/undo.json`,
/// and `dotengram undo` can never restore a forgotten rule.
pub fn purge_key_from_undo(
    target_key: &str,
    jsonl_opt: Option<&Path>,
    cart_opt: Option<&Path>,
) -> usize {
    if target_key.is_empty() {
        return 0;
    }
    let Some((undo_file, lock_file)) = undo_paths() else {
        return 0;
    };
    if !undo_file.is_file() {
        return 0;
    }
    let _lock = FileLock::open(&lock_file, true, false).ok();
    let entries = load_undo_entries(&undo_file);
    if entries.is_empty() {
        return 0;
    }

    let j_canon = jsonl_opt.map(canonical_string).filter(|s| !s.is_empty());
    let c_canon = cart_opt.map(canonical_string).filter(|s| !s.is_empty());

    let mut kept = Vec::with_capacity(entries.len());
    let mut purged = 0usize;
    for mut e in entries {
        let key_matches = e.added_key == target_key
            || e.extra_added.iter().any(|a| a.key == target_key)
            || e.retired.iter().any(|r| r.key == target_key);
        let scope_matches = match (&j_canon, &c_canon) {
            (None, None) => true,
            (Some(jc), None) => e.jsonl_path.is_empty() || e.jsonl_path == *jc,
            (None, Some(cc)) => e.cart_path.is_empty() || e.cart_path == *cc,
            (Some(jc), Some(cc)) => {
                e.jsonl_path == *jc
                    || (!e.cart_path.is_empty() && e.cart_path == *cc)
                    || (e.jsonl_path.is_empty() && e.cart_path.is_empty())
            }
        };
        if key_matches && scope_matches {
            zero_undo_entry(&mut e);
            purged += 1;
        } else {
            kept.push(e);
        }
    }

    if purged > 0 {
        zero_overwrite_file_inplace(&undo_file);
        if kept.is_empty() {
            let _ = fs::remove_file(&undo_file);
        } else {
            let _ = write_undo_entries(&undo_file, &kept);
        }
    }
    purged
}

/// Also purge entries whose text preview or key matches a fleet-forget substring pattern.
pub fn purge_pattern_from_undo(pattern: &str) -> usize {
    if pattern.is_empty() {
        return 0;
    }
    let Some((undo_file, lock_file)) = undo_paths() else {
        return 0;
    };
    if !undo_file.is_file() {
        return 0;
    }
    let _lock = FileLock::open(&lock_file, true, false).ok();
    let entries = load_undo_entries(&undo_file);
    let pat_low = pattern.to_ascii_lowercase();
    let mut kept = Vec::with_capacity(entries.len());
    let mut purged = 0usize;
    for mut e in entries {
        let hit = e.added_key.to_ascii_lowercase().contains(&pat_low)
            || e.added_preview.to_ascii_lowercase().contains(&pat_low)
            || e.extra_added.iter().any(|a| {
                a.key.to_ascii_lowercase().contains(&pat_low)
                    || a.preview.to_ascii_lowercase().contains(&pat_low)
            })
            || e.retired.iter().any(|r| {
                r.key.to_ascii_lowercase().contains(&pat_low)
                    || r.preview.to_ascii_lowercase().contains(&pat_low)
            });
        if hit {
            zero_undo_entry(&mut e);
            purged += 1;
        } else {
            kept.push(e);
        }
    }
    if purged > 0 {
        zero_overwrite_file_inplace(&undo_file);
        if kept.is_empty() {
            let _ = fs::remove_file(&undo_file);
        } else {
            let _ = write_undo_entries(&undo_file, &kept);
        }
    }
    purged
}

fn format_undo_summary(entry: &UndoEntry, dry_run: bool) -> String {
    let prefix = if dry_run { "Would undo" } else { "Undid" };
    if !entry.extra_added.is_empty() {
        let n_added = 1 + entry.extra_added.len();
        let n_ret = entry.retired.len();
        return format!(
            "{} batch update: removed {} block(s), restored {} original block(s)",
            prefix, n_added, n_ret
        );
    }
    if entry.retired.is_empty() {
        format!(
            "{} save: \"{}\" ({} v{})",
            prefix, entry.added_preview, entry.added_key, entry.added_version
        )
    } else {
        let restored_list = entry
            .retired
            .iter()
            .map(|r| format!("\"{}\" ({} v{})", r.preview, r.key, r.version))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{} update: removed \"{}\" ({} v{}), restored {}",
            prefix, entry.added_preview, entry.added_key, entry.added_version, restored_list
        )
    }
}

pub fn cmd_undo(
    repo_dir: &Path,
    cart_opt: Option<&Path>,
    jsonl_opt: Option<&Path>,
    dry_run: bool,
    json_mode: bool,
) -> i32 {
    let Some((undo_file, lock_file)) = undo_paths() else {
        let msg = "undo: could not determine home directory";
        if json_mode {
            println!("{}", serde_json::json!({"cmd":"undo","ok":false,"error":msg}));
        } else {
            eprintln!("{msg}");
        }
        return 1;
    };

    // Build target match set (canonical JSONL and cartridge paths)
    let mut match_jsonls: Vec<String> = Vec::new();
    let mut match_carts: Vec<String> = Vec::new();
    let mut ro_mounted_cart: Option<String> = None;

    if cart_opt.is_some() || jsonl_opt.is_some() {
        if let Some(j) = jsonl_opt {
            match_jsonls.push(canonical_string(j));
        }
        if let Some(c) = cart_opt {
            match_carts.push(canonical_string(c));
        }
    } else {
        if let Ok(loc) = crate::discovery::resolve(repo_dir, None) {
            if loc.kind == "mounted" && loc.source.is_none() {
                ro_mounted_cart = Some(canonical_string(&loc.cart));
            } else {
                match loc.writable() {
                    Ok((src, cart)) => {
                        match_jsonls.push(canonical_string(&src));
                        match_carts.push(canonical_string(&cart));
                    }
                    Err(_) => {
                        if let Some(src) = loc.source {
                            match_jsonls.push(canonical_string(&src));
                        }
                        match_carts.push(canonical_string(&loc.cart));
                    }
                }
            }
        }
        // Always include personal `~/.dotengram/me.dotengram` (and legacy `me.engram`) so preferences saved from inside a repo can be undone cleanly.
        if let Some(home) = home_dir() {
            let me_j = canonical_string(&home.join(".dotengram/me.jsonl"));
            let me_c = canonical_string(&home.join(".dotengram/me.dotengram"));
            let me_c_legacy = canonical_string(&home.join(".dotengram/me.engram"));
            if !match_jsonls.contains(&me_j) {
                match_jsonls.push(me_j);
            }
            if !match_carts.contains(&me_c) {
                match_carts.push(me_c);
            }
            if !match_carts.contains(&me_c_legacy) {
                match_carts.push(me_c_legacy);
            }
        }
    }

    // Lock undo journal first; if dry_run, do NOT create lock file if ~/.dotengram doesn't exist yet.
    let _undo_lock = if !dry_run {
        if let Some(parent) = undo_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        FileLock::open(&lock_file, true, false).ok()
    } else {
        None
    };

    let mut entries = load_undo_entries(&undo_file);

    let matched_idx = entries.iter().rposition(|e| {
        (!e.jsonl_path.is_empty() && match_jsonls.iter().any(|m| m == &e.jsonl_path))
            || (!e.cart_path.is_empty() && match_carts.iter().any(|m| m == &e.cart_path))
    });

    let Some(idx) = matched_idx else {
        if let Some(ref ro_c) = ro_mounted_cart {
            let ro_has_entry = entries.iter().any(|e| e.cart_path == *ro_c);
            let msg = if ro_has_entry {
                "Cannot undo: mounted cartridge is read-only (re-mount with --jsonl to enable writes)."
            } else {
                "Cannot undo on read-only mounted cartridge (and no personal memory saves to undo)."
            };
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({
                        "cmd": "undo",
                        "ok": false,
                        "undone": false,
                        "error": "read_only_mount",
                        "message": msg
                    })
                );
            } else {
                eprintln!("{msg}");
            }
            return 1;
        }
        let msg = "Nothing to undo.";
        if json_mode {
            println!(
                "{}",
                serde_json::json!({
                    "cmd": "undo",
                    "ok": true,
                    "undone": false,
                    "dry_run": dry_run,
                    "message": msg
                })
            );
        } else {
            println!("{msg}");
        }
        return 0;
    };

    let entry = entries[idx].clone();
    let jsonl_p = if !entry.jsonl_path.is_empty() {
        PathBuf::from(&entry.jsonl_path)
    } else if let Some(j) = jsonl_opt {
        j.to_path_buf()
    } else {
        PathBuf::new()
    };
    let cart_p = if !entry.cart_path.is_empty() {
        PathBuf::from(&entry.cart_path)
    } else if let Some(c) = cart_opt {
        c.to_path_buf()
    } else {
        PathBuf::new()
    };

    if jsonl_p.as_os_str().is_empty() || !jsonl_p.is_file() {
        let msg = format!(
            "Cannot undo: source file missing ({}).",
            jsonl_p.display()
        );
        if json_mode {
            println!(
                "{}",
                serde_json::json!({"cmd":"undo","ok":false,"error":"missing_source","message":msg})
            );
        } else {
            eprintln!("{msg}");
        }
        return 1;
    }

    // Check read-only status before dry-run/write
    if let Ok(meta) = fs::metadata(&jsonl_p) {
        if meta.permissions().readonly() {
            let msg = format!("Cannot undo: {} is read-only.", jsonl_p.display());
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({"cmd":"undo","ok":false,"error":"read_only","message":msg})
                );
            } else {
                eprintln!("{msg}");
            }
            return 1;
        }
    }

    let summary = format_undo_summary(&entry, dry_run);
    let action_kind = if !entry.extra_added.is_empty() {
        "undo_batch"
    } else if entry.retired.is_empty() {
        "undo_save"
    } else {
        "undo_update"
    };

    let retired_json: Vec<Value> = entry.retired.iter().map(UndoRetired::to_json).collect();

    if dry_run {
        if json_mode {
            println!(
                "{}",
                serde_json::json!({
                    "cmd": "undo",
                    "ok": true,
                    "undone": false,
                    "dry_run": true,
                    "action": action_kind,
                    "jsonl_path": jsonl_p.display().to_string(),
                    "cart_path": cart_p.display().to_string(),
                    "removed_key": entry.added_key,
                    "removed_version": entry.added_version,
                    "removed_preview": entry.added_preview,
                    "restored": retired_json,
                    "message": summary
                })
            );
        } else {
            println!("[DRY-RUN] {summary}");
        }
        return 0;
    }

    // Ordered locks: jsonl.wlock -> jsonl.lock -> cart.wlock
    let j_wlock_p = PathBuf::from(format!("{}.wlock", jsonl_p.display()));
    let j_lock_p = PathBuf::from(format!("{}.lock", jsonl_p.display()));
    let _j_wlock = FileLock::open(&j_wlock_p, true, false).ok();
    let _j_lock = FileLock::open(&j_lock_p, true, false).ok();
    let _c_wlock = if !cart_p.as_os_str().is_empty() {
        let c_wlock_p = PathBuf::from(format!("{}.wlock", cart_p.display()));
        FileLock::open(&c_wlock_p, true, false).ok()
    } else {
        None
    };

    let mut arr = load_jsonl_blocks(&jsonl_p);
    let mut targets_to_remove: Vec<(String, i32)> = Vec::with_capacity(1 + entry.extra_added.len());
    targets_to_remove.push((entry.added_key.clone(), entry.added_version));
    for ex in &entry.extra_added {
        targets_to_remove.push((ex.key.clone(), ex.version));
    }
    let mut removed_count = 0usize;
    for (rk, rv) in &targets_to_remove {
        let mut removed_one = false;
        arr.retain(|b| {
            if !removed_one && b.key == *rk && b.version == *rv {
                removed_one = true;
                removed_count += 1;
                false
            } else {
                true
            }
        });
    }
    let removed_any = removed_count > 0;

    let mut restored_count = 0usize;
    for ret in &entry.retired {
        for b in &mut arr {
            if b.key == ret.key && b.version == ret.version {
                b.alive = true;
                restored_count += 1;
            }
        }
    }

    if !removed_any && restored_count == 0 {
        let msg = format!(
            "Nothing to undo: entry {} v{} is no longer present in {}.",
            entry.added_key,
            entry.added_version,
            jsonl_p.display()
        );
        // Pop stale entry so subsequent undos aren't permanently blocked
        entries.remove(idx);
        let _ = write_undo_entries(&undo_file, &entries);
        if json_mode {
            println!(
                "{}",
                serde_json::json!({"cmd":"undo","ok":true,"undone":false,"message":msg})
            );
        } else {
            println!("{msg}");
        }
        return 0;
    }

    if let Err(e) = save_jsonl_blocks(&jsonl_p, &arr) {
        let msg = format!("Undo failed writing {}: {}", jsonl_p.display(), e);
        if json_mode {
            println!(
                "{}",
                serde_json::json!({"cmd":"undo","ok":false,"error":"write_failed","message":msg})
            );
        } else {
            eprintln!("{msg}");
        }
        return 1;
    }

    let mut recompiled = false;
    if !cart_p.as_os_str().is_empty() {
        if let Err(e) = compile_jsonl_preserving_model(&jsonl_p, &cart_p, None) {
            let msg = format!("Undo failed recompiling {}: {}", cart_p.display(), e);
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({"cmd":"undo","ok":false,"error":"compile_failed","message":msg})
                );
            } else {
                eprintln!("{msg}");
            }
            return 1;
        }
        recompiled = true;
    }

    // Pop entry from undo stack and persist atomically (0600)
    entries.remove(idx);
    if entries.is_empty() {
        zero_overwrite_file_inplace(&undo_file);
        let _ = fs::remove_file(&undo_file);
    } else {
        let _ = write_undo_entries(&undo_file, &entries);
    }

    let det = format!(
        "removed={}@v{},restored={}",
        entry.added_key, entry.added_version, restored_count
    );
    audit_auto_log(&jsonl_p, action_kind, &entry.added_key, &det);
    crate::activity::log(&crate::activity::mutation("undone", &entry.added_key));

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "cmd": "undo",
                "ok": true,
                "undone": true,
                "dry_run": false,
                "action": action_kind,
                "jsonl_path": jsonl_p.display().to_string(),
                "cart_path": cart_p.display().to_string(),
                "recompiled_cart": recompiled,
                "removed_key": entry.added_key,
                "removed_version": entry.added_version,
                "removed_preview": entry.added_preview,
                "restored": retired_json,
                "restored_count": restored_count,
                "message": summary
            })
        );
    } else {
        println!("{summary}");
    }
    0
}
