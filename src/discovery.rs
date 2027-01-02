//! All automatic clients use this resolver. Only local user state grants trust.
use crate::cartridge::{compile_jsonl_internal, Cartridge};
use crate::os::{home_dir, write_atomic_durable, FileLock};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::{fs, io};

pub struct Location {
    pub cart: PathBuf,
    pub source: Option<PathBuf>,
    pub kind: &'static str,
    pub candidate: Option<PathBuf>,
    pub worktree_root: PathBuf,
    pub repo_root: PathBuf,
    project: PathBuf,
}

fn state() -> io::Result<PathBuf> {
    home_dir()
        .map(|p| p.join(".dotengram"))
        .ok_or_else(|| io::Error::other("no home directory"))
}

fn checkout_root(dir: &Path) -> io::Result<PathBuf> {
    let dir = dir.canonicalize()?;
    Ok(dir
        .ancestors()
        .find(|p| p.join(".git").exists())
        .unwrap_or(&dir)
        .to_owned())
}

/// Resolve the shared common git repository root when `checkout` is a genuine linked git worktree
/// (where `.git` is a regular gitfile pointing into `<main>/.git/worktrees/<name>`).
///
/// Security: requires bidirectional verification so an untrusted repo with a spoofed `.git` file
/// can NEVER hijack another repository's project memory or handoff state:
/// 1. `<checkout>/.git` must be a regular file (NOT a symlink).
/// 2. `gitdir` must exist as a real directory (`gitdir.is_dir()`).
/// 3. `<gitdir>/gitdir` must exist as a regular file whose canonical path resolves back to
///    `<checkout_canon>/.git`.
/// 4. `common_git` (from `<gitdir>/commondir` or `<gitdir>/../..`) must exist as a real directory,
///    AND `gitdir` must reside directly under `<common_git>/worktrees/` so an attacker cannot
///    craft a local fake admin dir whose `commondir` points to a victim repository.
///
/// Regular repositories (where `.git` is a directory), git submodules, and any unverified gitfile
/// stay strictly isolated as `checkout`.
fn resolve_git_common_root(checkout: &Path) -> PathBuf {
    let Ok(checkout_canon) = checkout.canonicalize() else {
        return checkout.to_path_buf();
    };
    let dot_git = checkout_canon.join(".git");
    let Ok(dot_git_meta) = fs::symlink_metadata(&dot_git) else {
        return checkout_canon;
    };
    if dot_git_meta.file_type().is_symlink() || !dot_git_meta.is_file() {
        return checkout_canon;
    }
    let Ok(raw) = fs::read(&dot_git) else {
        return checkout_canon;
    };
    if raw.len() > 8192 {
        return checkout_canon;
    }
    let text = String::from_utf8_lossy(&raw);
    let Some(gitdir_str) = text.lines().find_map(|line| {
        let trimmed = line.trim();
        let prefix = trimmed.get(..7)?;
        if prefix.eq_ignore_ascii_case("gitdir:") {
            Some(trimmed[7..].trim())
        } else {
            None
        }
    }) else {
        return checkout_canon;
    };
    if gitdir_str.is_empty() {
        return checkout_canon;
    }

    let gitdir_raw = {
        let p = Path::new(gitdir_str);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            checkout_canon.join(p)
        }
    };
    let Ok(gitdir) = gitdir_raw.canonicalize() else {
        return checkout_canon;
    };
    if !gitdir.is_dir() {
        return checkout_canon;
    }

    // Bidirectional worktree proof: `<gitdir>/gitdir` must exist as a regular file and resolve
    // back to `<checkout_canon>/.git`.
    let back_file = gitdir.join("gitdir");
    let Ok(back_meta) = fs::symlink_metadata(&back_file) else {
        return checkout_canon;
    };
    if back_meta.file_type().is_symlink() || !back_meta.is_file() || back_meta.len() > 8192 {
        return checkout_canon;
    }
    let Ok(back_raw_str) = fs::read_to_string(&back_file) else {
        return checkout_canon;
    };
    let back_trim = back_raw_str.trim();
    if back_trim.is_empty() {
        return checkout_canon;
    }
    let back_path = {
        let p = Path::new(back_trim);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            gitdir.join(p)
        }
    };
    let Ok(back_canon) = back_path.canonicalize() else {
        return checkout_canon;
    };
    if back_canon != dot_git {
        return checkout_canon;
    }

    // Resolve `common_git` from `<gitdir>/commondir` (standard Git linked worktree layout) or
    // `<gitdir>/../..` when `<gitdir>` lives directly under `<common_git>/worktrees/<name>`.
    let common_git = {
        let commondir_file = gitdir.join("commondir");
        if let Ok(cm) = fs::symlink_metadata(&commondir_file) {
            if cm.file_type().is_symlink() || !cm.is_file() || cm.len() > 8192 {
                return checkout_canon;
            }
            let Ok(cd_raw) = fs::read_to_string(&commondir_file) else {
                return checkout_canon;
            };
            let cd_trim = cd_raw.trim();
            if cd_trim.is_empty() {
                return checkout_canon;
            }
            let cd_path = {
                let p = Path::new(cd_trim);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    gitdir.join(p)
                }
            };
            let Ok(cg) = cd_path.canonicalize() else {
                return checkout_canon;
            };
            cg
        } else if let Some(worktrees_dir) = gitdir.parent() {
            if worktrees_dir.file_name() != Some(OsStr::new("worktrees")) {
                return checkout_canon;
            }
            let Some(cg) = worktrees_dir.parent() else {
                return checkout_canon;
            };
            let Ok(cg) = cg.canonicalize() else {
                return checkout_canon;
            };
            cg
        } else {
            return checkout_canon;
        }
    };

    if !common_git.is_dir() {
        return checkout_canon;
    }
    // Critical containment guard: `<gitdir>` MUST actually reside inside `<common_git>/worktrees/`
    // so an attacker cannot put fake `{gitdir, commondir}` files inside their own repo pointing
    // `commondir` to a victim repository's `.git`.
    let expected_worktrees = common_git.join("worktrees");
    if gitdir.parent() != Some(expected_worktrees.as_path()) {
        return checkout_canon;
    }

    if common_git.file_name() == Some(OsStr::new(".git")) {
        if let Some(parent) = common_git.parent() {
            return parent.to_path_buf();
        }
    }
    common_git
}

pub fn common_repo_root(dir: &Path) -> io::Result<PathBuf> {
    let co = checkout_root(dir)?;
    Ok(resolve_git_common_root(&co))
}

/// Returns `true` if `~/.dotengram/registry.json` already has an explicit mount for `dir`
/// pointing to `dir/.dotengram/project.dotengram`, legacy `dir/.dotengram/project.engram`, or `dir/.dotengram/blocks.jsonl`.
pub fn is_local_engram_mounted(dir: &Path) -> bool {
    let Ok(entries) = registry() else {
        return false;
    };
    let Ok(dir_canon) = dir.canonicalize() else {
        return false;
    };
    let key_candidates = [
        root(&dir_canon).ok(),
        Some(dir_canon.clone()),
    ];
    let local_cart = dir_canon.join(".dotengram/project.dotengram").canonicalize().ok();
    let local_legacy_cart = dir_canon.join(".dotengram/project.engram").canonicalize().ok();
    let local_jsonl = dir_canon.join(".dotengram/blocks.jsonl").canonicalize().ok();

    for cand in key_candidates.into_iter().flatten() {
        let Some(entry) = entries.get(cand.to_string_lossy().as_ref()) else {
            continue;
        };
        let entry_cart = entry
            .get("cart")
            .and_then(|v| v.as_str())
            .and_then(|s| Path::new(s).canonicalize().ok());
        let entry_src = entry
            .get("source")
            .and_then(|v| v.as_str())
            .and_then(|s| Path::new(s).canonicalize().ok());
        if (local_cart.is_some() && entry_cart == local_cart)
            || (local_legacy_cart.is_some() && entry_cart == local_legacy_cart)
        {
            return true;
        }
        if local_jsonl.is_some() && entry_src == local_jsonl {
            return true;
        }
    }
    false
}

fn project_cart_for_root(base: &Path, repo_root: &Path) -> PathBuf {
    let id = format!(
        "{:x}",
        Sha256::digest(repo_root.as_os_str().as_encoded_bytes())
    );
    let dir = base.join("projects").join(id);
    let primary = dir.join("project.dotengram");
    if primary.is_file() {
        return primary;
    }
    let legacy = dir.join("project.engram");
    if legacy.is_file() {
        return legacy;
    }
    primary
}

fn root(dir: &Path) -> io::Result<PathBuf> {
    checkout_root(dir)
}

fn registry() -> io::Result<Value> {
    match fs::read(state()?.join("registry.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(json!({})),
        bytes => {
            let v: Value = serde_json::from_slice(&bytes?)?;
            if !v.is_object() {
                return Err(io::Error::other("invalid registry"));
            }
            Ok(v)
        }
    }
}

pub fn mount(dir: &Path, cart: &Path, source: Option<&Path>) -> io::Result<()> {
    let key = root(dir)?;
    let cart = cart.canonicalize()?;
    Cartridge::load_file(&cart).map_err(|_| io::Error::other("invalid cartridge"))?;
    let source = source.map(Path::canonicalize).transpose()?;
    if source
        .as_ref()
        .is_some_and(|s| !s.is_file() || s == &cart || s.extension().is_none_or(|x| x != "jsonl"))
    {
        return Err(io::Error::other("expected a separate .jsonl source"));
    }
    let base = state()?;
    fs::create_dir_all(&base)?;
    let _lock = FileLock::open(&base.join("registry.lock"), true, false)?;
    let mut entries = registry()?;
    entries[key.to_string_lossy().as_ref()] = json!({"cart":cart,"source":source});
    write_atomic_durable(
        &base.join("registry.json"),
        &serde_json::to_vec_pretty(&entries)?,
    )
}

pub fn init_personal() -> io::Result<()> {
    let base = state()?;
    fs::create_dir_all(&base)?;
    let _lock = FileLock::open(&base.join("personal.lock"), true, false)?;
    let cart = base.join("me.dotengram");
    if cart.exists() {
        return Cartridge::load_file(&cart)
            .map(|_| ())
            .map_err(|_| io::Error::other("invalid personal cartridge"));
    }
    let src = base.join("me.jsonl");
    if !src.exists() {
        fs::File::create_new(&src)?;
    }
    compile_jsonl_internal(&src, &cart, None, None, 0, true)
        .map_err(|_| io::Error::other("cannot initialize personal memory"))?;
    Ok(())
}

pub fn resolve(dir: &Path, explicit: Option<&Path>) -> io::Result<Location> {
    let base_opt = state().ok();
    let (worktree_root, repo_root) = match checkout_root(dir) {
        Ok(co) => {
            let rr = resolve_git_common_root(&co);
            (co, rr)
        }
        Err(_) => (dir.to_path_buf(), dir.to_path_buf()),
    };
    let shared_project = base_opt
        .as_ref()
        .map(|b| project_cart_for_root(b, &repo_root))
        .unwrap_or_default();

    if let Some(cart) = explicit.map(Path::to_owned).or_else(|| {
        std::env::var_os("DOTENGRAM_CARTRIDGE")
            .filter(|x| !x.is_empty())
            .map(PathBuf::from)
    }) {
        let name = if cart
            .file_name()
            .is_some_and(|n| n == "me.dotengram" || n == "me.engram")
        {
            "me.jsonl"
        } else {
            "blocks.jsonl"
        };
        return Ok(Location {
            source: Some(cart.with_file_name(name)),
            cart,
            kind: "explicit",
            candidate: None,
            worktree_root,
            repo_root,
            project: shared_project,
        });
    }
    let base = state()?;
    let dir = dir.canonicalize()?;
    let co_root = checkout_root(&dir)?;
    let repo_root = resolve_git_common_root(&co_root);
    let project = project_cart_for_root(&base, &repo_root);
    let entries = registry()?;
    let mut candidate = None;
    for ancestor in dir.ancestors() {
        let key = ancestor.to_string_lossy();
        if let Some(entry) = entries.get(key.as_ref()) {
            let cart = PathBuf::from(
                entry["cart"]
                    .as_str()
                    .ok_or_else(|| io::Error::other("invalid mount"))?,
            );
            let source = entry["source"].as_str().map(PathBuf::from);
            return Ok(Location {
                cart,
                source,
                kind: "mounted",
                candidate: None,
                worktree_root: co_root,
                repo_root,
                project,
            });
        }
        let path = ancestor.join(".dotengram/project.dotengram");
        if candidate.is_none() && path.is_file() {
            candidate = Some(path);
        } else if candidate.is_none() {
            let legacy = ancestor.join(".dotengram/project.engram");
            if legacy.is_file() {
                candidate = Some(legacy);
            }
        }
        if ancestor == co_root && co_root.join(".git").exists() {
            break;
        }
    }
    // Linked git worktrees inherit a mount registered on the common repository root
    // unless the worktree itself has an explicit override above.
    if repo_root != co_root {
        let common_key = repo_root.to_string_lossy();
        if let Some(entry) = entries.get(common_key.as_ref()) {
            let cart = PathBuf::from(
                entry["cart"]
                    .as_str()
                    .ok_or_else(|| io::Error::other("invalid mount"))?,
            );
            let source = entry["source"].as_str().map(PathBuf::from);
            return Ok(Location {
                cart,
                source,
                kind: "mounted",
                candidate: None,
                worktree_root: co_root,
                repo_root,
                project,
            });
        }
    }
    if project.is_file() {
        return Ok(Location {
            cart: project.clone(),
            source: Some(project.with_file_name("blocks.jsonl")),
            kind: "project",
            candidate,
            worktree_root: co_root,
            repo_root,
            project,
        });
    }
    let me_cart = {
        let primary = base.join("me.dotengram");
        if primary.is_file() {
            primary
        } else {
            let legacy = base.join("me.engram");
            if legacy.is_file() {
                legacy
            } else {
                primary
            }
        }
    };
    Ok(Location {
        cart: me_cart,
        source: Some(base.join("me.jsonl")),
        kind: "personal",
        candidate,
        worktree_root: co_root,
        repo_root,
        project,
    })
}

impl Location {
    pub fn project_state_dir(&self) -> Option<PathBuf> {
        if self.project.as_os_str().is_empty() {
            return None;
        }
        self.project.parent().map(Path::to_path_buf)
    }

    pub fn writable(&self) -> io::Result<(PathBuf, PathBuf)> {
        if self.kind == "personal" {
            fs::create_dir_all(self.project.parent().unwrap())?;
            return Ok((
                self.project.with_file_name("blocks.jsonl"),
                self.project.clone(),
            ));
        }
        let source = self.source.clone().ok_or_else(|| {
            io::Error::other("read-only mount. Specify --jsonl with dotengram mount to enable writes")
        })?;
        if self.kind == "mounted" && (!source.is_file() || !self.cart.is_file()) {
            return Err(io::Error::other("missing mounted cartridge or source"));
        }
        Ok((source, self.cart.clone()))
    }
}
