//! All automatic clients use this resolver. Only local user state grants trust.
use crate::cartridge::{compile_jsonl_internal, Cartridge};
use crate::os::{home_dir, write_atomic_durable, FileLock};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::{fs, io};

pub struct Location {
    pub cart: PathBuf,
    pub source: Option<PathBuf>,
    pub kind: &'static str,
    pub candidate: Option<PathBuf>,
    project: PathBuf,
}

fn state() -> io::Result<PathBuf> {
    home_dir()
        .map(|p| p.join(".engram"))
        .ok_or_else(|| io::Error::other("no home directory"))
}

fn root(dir: &Path) -> io::Result<PathBuf> {
    let dir = dir.canonicalize()?;
    Ok(dir
        .ancestors()
        .find(|p| p.join(".git").exists())
        .unwrap_or(&dir)
        .to_owned())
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
    let cart = base.join("me.engram");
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
    if let Some(cart) = explicit.map(Path::to_owned).or_else(|| {
        std::env::var_os("ENGRAM_CARTRIDGE")
            .filter(|x| !x.is_empty())
            .map(PathBuf::from)
    }) {
        let name = if cart.file_name().is_some_and(|n| n == "me.engram") {
            "me.jsonl"
        } else {
            "blocks.jsonl"
        };
        return Ok(Location {
            source: Some(cart.with_file_name(name)),
            cart,
            kind: "explicit",
            candidate: None,
            project: PathBuf::new(),
        });
    }
    let base = state()?;
    let dir = dir.canonicalize()?;
    let root = root(&dir)?;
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
                project: PathBuf::new(),
            });
        }
        let path = ancestor.join(".engram/project.engram");
        if candidate.is_none() && path.is_file() {
            candidate = Some(path);
        }
        if ancestor == root && root.join(".git").exists() {
            break;
        }
    }
    let id = format!("{:x}", Sha256::digest(root.as_os_str().as_encoded_bytes()));
    let project = base.join("projects").join(id).join("project.engram");
    if project.is_file() {
        return Ok(Location {
            cart: project.clone(),
            source: Some(project.with_file_name("blocks.jsonl")),
            kind: "project",
            candidate,
            project,
        });
    }
    Ok(Location {
        cart: base.join("me.engram"),
        source: Some(base.join("me.jsonl")),
        kind: "personal",
        candidate,
        project,
    })
}

impl Location {
    pub fn writable(&self) -> io::Result<(PathBuf, PathBuf)> {
        if self.kind == "personal" {
            fs::create_dir_all(self.project.parent().unwrap())?;
            return Ok((
                self.project.with_file_name("blocks.jsonl"),
                self.project.clone(),
            ));
        }
        let source = self.source.clone().ok_or_else(|| {
            io::Error::other("read-only mount. Specify --jsonl with engram mount to enable writes")
        })?;
        if self.kind == "mounted" && (!source.is_file() || !self.cart.is_file()) {
            return Err(io::Error::other("missing mounted cartridge or source"));
        }
        Ok((source, self.cart.clone()))
    }
}
