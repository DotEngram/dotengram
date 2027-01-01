use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::audit::audit_auto_log;
use crate::egb::BertModel;
use crate::hash::sha256_file_hex;
use crate::os::{home_dir, now_ms};

pub const ENGRAM_VERSION_STR: &str = "2.5.0-rust";

#[derive(Debug, Clone, Copy)]
pub struct ModelSpec {
    pub name: &'static str,
    pub filename: &'static str,
    pub default_url: &'static str,
    pub default_sha256: &'static str,
    pub wi_filename: &'static str,
    pub wi_url: &'static str,
    pub wi_sha256: &'static str,
    pub desc: &'static str,
}

pub const MODEL_CATALOG: &[ModelSpec] = &[
    ModelSpec {
        name: "engram-1",
        filename: "engram-1.engram.model",
        default_url: "https://huggingface.co/DotEngram/engram-1/resolve/main/engram-1.engram.model",
        default_sha256: "b112a10914f6e87ba59ca6a78c5a23619fd7aeb8fe27d324a6cb2b1502452cc0",
        wi_filename: "engram-1.wi.bin",
        wi_url: "https://huggingface.co/DotEngram/engram-1/resolve/main/engram-1.wi.bin",
        wi_sha256: "33ab044f4dc3cba676d3a136a7feba903de02ce83f5ae98c793a20a7e14df422",
        desc: "Default English local model (19.7 MiB, CPU-only, optional; lexical fast-path works offline)",
    },
    ModelSpec {
        name: "engram-1-multilingual",
        filename: "engram-1-multilingual.engram.model",
        default_url: "https://huggingface.co/DotEngram/engram-1-multilingual/resolve/main/engram-1-multilingual.engram.model",
        default_sha256: "bff7d6679c57d02257e760c82dff3e8113b966f0b11c746d763e552ae67d8eeb",
        wi_filename: "engram-1-multilingual.wi.bin",
        wi_url: "https://huggingface.co/DotEngram/engram-1-multilingual/resolve/main/engram-1-multilingual.wi.bin",
        wi_sha256: "d1c4f1ef032ced8909726e216da855f149f2c67d1d274fdc2a1e941f3486336a",
        desc: "14-Language local model incl. EN/ZH/HI/Hinglish/ES/DE/FR/RO/JA/PT/AR (67.8 MiB, CPU-only)",
    },
];

/// Display mode: ENGRAM_VISIBILITY or ENGRAM_DISPLAY = none|compact|expanded (default: compact = 1)
pub fn get_display_mode() -> i32 {
    let v = std::env::var("ENGRAM_VISIBILITY")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("ENGRAM_DISPLAY").ok().filter(|s| !s.is_empty()));
    let Some(s) = v else {
        return 1;
    };
    match s.to_ascii_lowercase().as_str() {
        "none" | "off" | "silent" | "0" => 0,
        "expanded" | "verbose" | "full" => 2,
        _ => 1,
    }
}

pub fn format_preview_line(src: &str, max_chars: usize) -> String {
    if src.is_empty() || max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(max_chars + 4);
    let mut prev_sp = true;
    let mut truncated = false;
    for ch in src.chars() {
        if out.len() >= max_chars {
            truncated = true;
            break;
        }
        if matches!(ch, '\n' | '\r' | '\t' | ' ') {
            if !prev_sp && out.len() < max_chars {
                out.push(' ');
            }
            prev_sp = true;
        } else if (ch as u32) >= 0x20 && ch != '`' {
            if out.len() + ch.len_utf8() > max_chars {
                truncated = true;
                break;
            }
            out.push(ch);
            prev_sp = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    if truncated {
        out.push('\u{2026}');
    }
    out
}

pub fn find_default_model_path() -> Option<PathBuf> {
    if let Ok(no_m) = std::env::var("ENGRAM_NO_MODEL") {
        if no_m == "1" || no_m.eq_ignore_ascii_case("true") {
            return None;
        }
    }
    if let Ok(env_m) = std::env::var("ENGRAM_MODEL") {
        if !env_m.is_empty() {
            let p = PathBuf::from(&env_m);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let home = home_dir()?;
    for cand in [
        "engram-1-multilingual.engram.model",
        "engram-1.engram.model",
    ] {
        let p = home.join(".engram").join("models").join(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn find_sibling_wi_head(model_path: &Path) -> Option<PathBuf> {
    let s = model_path.to_str()?;
    let mut stem = s;
    for suff in [".engram.model", ".egb1", ".egb2", ".bin"] {
        if let Some(st) = s.strip_suffix(suff) {
            stem = st;
            break;
        }
    }
    if stem.is_empty() {
        return None;
    }
    for ext in [".wi.bin", "_wi_head.bin"] {
        let cand = PathBuf::from(format!("{}{}", stem, ext));
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn resolve_personal_me() -> Option<(PathBuf, PathBuf)> {
    let home = home_dir()?;
    let me_c = home.join(".engram").join("me.engram");
    if !me_c.is_file() {
        return None;
    }
    let me_j = home.join(".engram").join("me.jsonl");
    Some((me_j, me_c))
}

fn sha256_eq_ci(a: &str, b: &str) -> bool {
    a.len() == 64 && b.len() == 64 && a.eq_ignore_ascii_case(b)
}

fn download_http(url: &str, dst_tmp: &Path) -> bool {
    let mut hdr_path: Option<PathBuf> = None;
    if url.starts_with("https://huggingface.co/") {
        if let Ok(tok) = std::env::var("HF_TOKEN") {
            let tok_ok = !tok.is_empty()
                && tok
                    .bytes()
                    .all(|b| (0x21..=0x7E).contains(&b) && b != b'"' && b != b'\\');
            if tok_ok {
                let hp = PathBuf::from(format!("{}.hdr", dst_tmp.display()));
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                if let Ok(mut hf) = opts.open(&hp) {
                    let _ = writeln!(hf, "header = \"Authorization: Bearer {}\"", tok);
                    hdr_path = Some(hp);
                }
            }
        }
    }

    let mut cmd = Command::new("curl");
    cmd.args(["-fsSL", "--connect-timeout", "10", "--max-time", "300"]);
    if let Some(ref hp) = hdr_path {
        cmd.arg("-K").arg(hp);
    }
    cmd.arg("-o").arg(dst_tmp).arg(url);

    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    if let Some(ref hp) = hdr_path {
        let _ = std::fs::remove_file(hp);
    }
    ok
}

pub fn cmd_model(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("Usage: engram model <list|info|verify|pull> ...");
        return 1;
    }
    match args[0].as_str() {
        "list" => {
            let models: Vec<serde_json::Value> = MODEL_CATALOG
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "name": m.name,
                        "filename": m.filename,
                        "default_url": m.default_url,
                        "sha256": m.default_sha256,
                        "description": m.desc,
                    })
                })
                .collect();
            let out = serde_json::json!({
                "cmd": "model-list",
                "offline_fallback": "lexical_norm_fastpath_ready",
                "models": models,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            0
        }
        "info" => {
            let path = if args.len() >= 2 {
                PathBuf::from(&args[1])
            } else if let Some(def) = find_default_model_path() {
                def
            } else {
                let out = serde_json::json!({
                    "cmd": "model-info",
                    "ok": false,
                    "error": "no_model_found",
                });
                println!("{}", out);
                return 1;
            };
            match BertModel::load_file(&path) {
                Ok(bm) => {
                    let fsz = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    let sha = sha256_file_hex(&path).unwrap_or_default();
                    let fmt = if bm.is_egb2() { "EGB2" } else { "EGB1" };
                    let wi = find_sibling_wi_head(&path).map(|p| p.display().to_string());
                    let out = serde_json::json!({
                        "cmd": "model-info",
                        "ok": true,
                        "path": path.display().to_string(),
                        "format": fmt,
                        "bytes": fsz,
                        "sha256": sha,
                        "vocab_size": bm.hdr.vocab_size,
                        "hidden_size": bm.hdr.hidden_size,
                        "intermediate_size": bm.hdr.intermediate_size,
                        "n_layers": bm.hdr.n_layers,
                        "n_heads": bm.hdr.n_heads,
                        "out_dim": bm.out_dim(),
                        "embed_bits": bm.hdr.embed_bits,
                        "linear_bits": bm.hdr.linear_bits,
                        "wi_head": wi,
                    });
                    println!("{}", out);
                    0
                }
                Err(e) => {
                    let out = serde_json::json!({
                        "cmd": "model-info",
                        "ok": false,
                        "path": path.display().to_string(),
                        "error": e,
                    });
                    println!("{}", out);
                    1
                }
            }
        }
        "verify" => {
            let t0 = now_ms();
            let mut fpath: Option<&str> = None;
            let mut exp_hex: Option<&str> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--sha256" && i + 1 < args.len() {
                    exp_hex = Some(&args[i + 1]);
                    i += 2;
                } else if fpath.is_none() {
                    fpath = Some(&args[i]);
                    i += 1;
                } else if exp_hex.is_none() {
                    exp_hex = Some(&args[i]);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            let Some(fp) = fpath else {
                eprintln!("Usage: engram model verify <file> [--sha256 <64-hex>]");
                return 1;
            };
            let p = Path::new(fp);
            let Some(actual) = sha256_file_hex(p) else {
                let out = serde_json::json!({
                    "cmd": "model-verify",
                    "file": fp,
                    "valid": false,
                    "error": "io_open_failed",
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 1;
            };
            let exp = exp_hex.or_else(|| {
                let fname = p.file_name().and_then(|s| s.to_str())?;
                MODEL_CATALOG
                    .iter()
                    .find(|m| m.filename == fname)
                    .map(|m| m.default_sha256)
            });
            let Some(exp_s) = exp else {
                eprintln!("Usage: engram model verify <file> --sha256 <64-hex>");
                return 1;
            };
            let ok = sha256_eq_ci(&actual, exp_s);
            let out = serde_json::json!({
                "cmd": "model-verify",
                "file": fp,
                "expected_sha256": exp_s,
                "actual_sha256": actual,
                "valid": ok,
                "wall_ms": (now_ms() - t0),
            });
            println!("{}", out);
            if ok { 0 } else { 1 }
        }
        "pull" => {
            let t0 = now_ms();
            if args.len() < 2 {
                eprintln!("Usage: engram model pull <engram-1|engram-1-multilingual> [--url <base_url>] [--dest <dir>] [--sha256 <64-hex>]");
                return 1;
            }
            let mname = &args[1];
            let mut base_url: Option<&str> = None;
            let mut dest_dir: Option<PathBuf> = None;
            let mut exp_sha: Option<&str> = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--url" && i + 1 < args.len() {
                    base_url = Some(&args[i + 1]);
                    i += 2;
                } else if args[i] == "--dest" && i + 1 < args.len() {
                    dest_dir = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else if args[i] == "--sha256" && i + 1 < args.len() {
                    exp_sha = Some(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let dest = dest_dir.unwrap_or_else(|| {
                home_dir()
                    .map(|h| h.join(".engram").join("models"))
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            let Some(spec) = MODEL_CATALOG.iter().find(|m| m.name == mname.as_str()) else {
                eprintln!(
                    "model pull: unknown model '{}' (expected 'engram-1' or 'engram-1-multilingual')",
                    mname
                );
                return 1;
            };
            let exp_s = exp_sha.unwrap_or(spec.default_sha256);
            let full_url = if let Some(bu) = base_url {
                format!("{}/{}", bu.trim_end_matches('/'), spec.filename)
            } else {
                spec.default_url.to_string()
            };
            let _ = std::fs::create_dir_all(&dest);
            let pid = std::process::id();
            let tmp_path = dest.join(format!(".engram_pull_{}.tmp", pid));
            let final_path = dest.join(spec.filename);
            if !download_http(&full_url, &tmp_path) {
                let _ = std::fs::remove_file(&tmp_path);
                let out = serde_json::json!({
                    "cmd": "model-pull",
                    "model": mname,
                    "ok": false,
                    "error": "download_failed_offline",
                    "offline_fallback": "lexical_norm_fastpath_ready",
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 2;
            }
            let actual = sha256_file_hex(&tmp_path).unwrap_or_default();
            if !sha256_eq_ci(&actual, exp_s) {
                let _ = std::fs::remove_file(&tmp_path);
                audit_auto_log(
                    &final_path,
                    "model_pull_hash_mismatch",
                    &final_path.display().to_string(),
                    &actual,
                );
                let out = serde_json::json!({
                    "cmd": "model-pull",
                    "model": mname,
                    "ok": false,
                    "error": "sha256_mismatch",
                    "expected_sha256": exp_s,
                    "actual_sha256": actual,
                    "temp_deleted": true,
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 3;
            }
            let fsz = std::fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
            if std::fs::rename(&tmp_path, &final_path).is_err() {
                let _ = std::fs::remove_file(&tmp_path);
                return 1;
            }
            audit_auto_log(
                &final_path,
                "model_pull",
                &final_path.display().to_string(),
                &actual,
            );

            let mut wi_pulled = false;
            let wi_url = if let Some(bu) = base_url {
                format!("{}/{}", bu.trim_end_matches('/'), spec.wi_filename)
            } else {
                spec.wi_url.to_string()
            };
            let wi_tmp = dest.join(format!(".engram_wi_{}.tmp", pid));
            let wi_final = dest.join(spec.wi_filename);
            if download_http(&wi_url, &wi_tmp) {
                let wi_act = sha256_file_hex(&wi_tmp).unwrap_or_default();
                if sha256_eq_ci(&wi_act, spec.wi_sha256)
                    && std::fs::rename(&wi_tmp, &wi_final).is_ok()
                {
                    wi_pulled = true;
                } else {
                    let _ = std::fs::remove_file(&wi_tmp);
                }
            } else {
                let _ = std::fs::remove_file(&wi_tmp);
            }
            let out = serde_json::json!({
                "cmd": "model-pull",
                "model": mname,
                "ok": true,
                "path": final_path.display().to_string(),
                "bytes": fsz,
                "verified_sha256": actual,
                "wi_head_pulled": wi_pulled,
                "wall_ms": (now_ms() - t0),
            });
            println!("{}", out);
            0
        }
        other => {
            eprintln!("model: unknown subcommand '{}' (expected list|info|verify|pull)", other);
            1
        }
    }
}

pub fn check_model_header(path: &Path) -> Option<(&'static str, u32, u32, u32, u32)> {
    let mut f = File::open(path).ok()?;
    use std::io::Read;
    let mut buf = [0u8; 80];
    let n = f.read(&mut buf).ok()?;
    if n < 64 {
        return None;
    }
    let magic = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    if magic == 0x3142_4745 || magic == 0x3242_4745 {
        let bm = BertModel::load_file(path).ok()?;
        let fmt = if bm.is_egb2() { "EGB2" } else { "EGB1" };
        Some((
            fmt,
            bm.out_dim() as u32,
            bm.hdr.n_layers,
            bm.hdr.embed_bits,
            bm.hdr.linear_bits,
        ))
    } else if magic == 0x454E_4732 {
        let proj = u32::from_le_bytes(buf[28..32].try_into().ok()?);
        let n_layers = u32::from_le_bytes(buf[16..20].try_into().ok()?);
        let eb = u32::from_le_bytes(buf[32..36].try_into().ok()?);
        let lb = u32::from_le_bytes(buf[36..40].try_into().ok()?);
        Some(("ENG2", proj, n_layers, eb, lb))
    } else {
        None
    }
}
