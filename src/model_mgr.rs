use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::audit::audit_auto_log;
use crate::egb::{model_file_fingerprint, BertModel};
use crate::hash::sha256_file_hex;
use crate::os::{home_dir, now_ms, write_atomic_durable, FileLock};

pub const ENGRAM_VERSION_STR: &str = "1.0.1";

#[derive(Debug, Clone, Copy)]
pub struct ModelSpec {
    pub name: &'static str,
    pub filename: &'static str,
    pub default_url: &'static str,
    pub default_sha256: &'static str,
    pub wi_filename: &'static str,
    pub wi_url: &'static str,
    pub wi_sha256: &'static str,
    pub config_filename: &'static str,
    pub config_url: &'static str,
    pub config_sha256: &'static str,
    pub desc: &'static str,
}

pub const MODEL_CATALOG: &[ModelSpec] = &[
    ModelSpec {
        name: "engram-1-multilingual",
        filename: "engram-1-multilingual.engram.model",
        default_url: "https://huggingface.co/DotEngram/engram-1-multilingual/resolve/main/engram-1-multilingual.engram.model",
        default_sha256: "bff7d6679c57d02257e760c82dff3e8113b966f0b11c746d763e552ae67d8eeb",
        wi_filename: "engram-1-multilingual.wi.bin",
        wi_url: "https://huggingface.co/DotEngram/engram-1-multilingual/resolve/main/engram-1-multilingual.wi.bin",
        wi_sha256: "d1c4f1ef032ced8909726e216da855f149f2c67d1d274fdc2a1e941f3486336a",
        config_filename: "engram-1-multilingual.config.json",
        config_url: "https://huggingface.co/DotEngram/engram-1-multilingual/resolve/main/config.json",
        config_sha256: "2260b85c7ae6caded56c3a6a176d0c6f569f8b6df3e2c147e796dc3599f0970a",
        desc: "Default 14-language local model (EN, ZH-CN/ZH-TW, HI/Hinglish, TA, BN, TE, ES, DE, FR, RO, JA, PT, AR; 67.8 MiB, CPU-only)",
    },
    ModelSpec {
        name: "engram-1",
        filename: "engram-1.engram.model",
        default_url: "https://huggingface.co/DotEngram/engram-1/resolve/main/engram-1.engram.model",
        default_sha256: "b112a10914f6e87ba59ca6a78c5a23619fd7aeb8fe27d324a6cb2b1502452cc0",
        wi_filename: "engram-1.wi.bin",
        wi_url: "https://huggingface.co/DotEngram/engram-1/resolve/main/engram-1.wi.bin",
        wi_sha256: "33ab044f4dc3cba676d3a136a7feba903de02ce83f5ae98c793a20a7e14df422",
        config_filename: "engram-1.config.json",
        config_url: "https://huggingface.co/DotEngram/engram-1/resolve/main/config.json",
        config_sha256: "87049624f22bc1bf3f7e4c4bad8642989d8f90dbb8193158756a4d12a062faba",
        desc: "Legacy English-only lite model (19.7 MiB, CPU-only; kept for backward compatibility)",
    },
];

/// Display mode: DOTENGRAM_VISIBILITY or DOTENGRAM_DISPLAY = none|compact|expanded (default: compact = 1)
pub fn get_display_mode() -> i32 {
    let v = std::env::var("DOTENGRAM_VISIBILITY")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("DOTENGRAM_DISPLAY").ok().filter(|s| !s.is_empty()));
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

pub fn active_model_pref_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".dotengram").join("active_model"))
}

pub fn read_active_model_pref() -> Option<String> {
    let p = active_model_pref_path()?;
    let raw = std::fs::read_to_string(p).ok()?;
    let name = raw.trim();
    if MODEL_CATALOG.iter().any(|m| m.name == name) {
        Some(name.to_string())
    } else {
        None
    }
}

pub fn write_active_model_pref(name: &str) -> io::Result<()> {
    let p = active_model_pref_path()
        .ok_or_else(|| io::Error::other("no home directory"))?;
    if name == "auto" {
        match std::fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_atomic_durable(&p, format!("{}\n", name).as_bytes())
    }
}

fn recompile_personal_me_if_exists(model_path: Option<&Path>) -> bool {
    let Some(home) = home_dir() else {
        return false;
    };
    let base = home.join(".dotengram");
    let me_j = base.join("me.jsonl");
    if !me_j.is_file() {
        return false;
    }
    let me_c = base.join("me.dotengram");
    let _lock = FileLock::open(&base.join("personal.lock"), true, false).ok();
    crate::cartridge::compile_jsonl_preserving_model(&me_j, &me_c, model_path).is_ok()
}

pub fn find_default_model_path() -> Option<PathBuf> {
    if let Ok(no_m) = std::env::var("DOTENGRAM_NO_MODEL") {
        if no_m == "1" || no_m.eq_ignore_ascii_case("true") {
            return None;
        }
    }
    if let Ok(env_m) = std::env::var("DOTENGRAM_MODEL") {
        if !env_m.is_empty() {
            let p = PathBuf::from(&env_m);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let home = home_dir()?;
    let models_dir = home.join(".dotengram").join("models");
    if let Some(pref) = read_active_model_pref() {
        if let Some(spec) = MODEL_CATALOG.iter().find(|m| m.name == pref) {
            let p = models_dir.join(spec.filename);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for cand in [
        "engram-1-multilingual.engram.model",
        "engram-1.engram.model",
    ] {
        let p = models_dir.join(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Scan `~/.dotengram/models/` in < 0.2 ms for an installed model matching a cartridge's MDL1
/// `(model_magic, model_sha256)` fingerprint (used for read-only mounted cartridges).
pub fn find_matching_installed_model(magic: u32, fp: &[u8; 32]) -> Option<PathBuf> {
    let models_dir = home_dir()?.join(".dotengram").join("models");
    let mut cands: Vec<PathBuf> = MODEL_CATALOG
        .iter()
        .map(|m| models_dir.join(m.filename))
        .filter(|p| p.is_file())
        .collect();
    if let Ok(rd) = std::fs::read_dir(&models_dir) {
        let mut extras: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && !cands.contains(p)
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| {
                            n.ends_with(".engram.model")
                                || n.ends_with(".egb1")
                                || n.ends_with(".egb2")
                        })
            })
            .collect();
        extras.sort();
        cands.extend(extras);
    }
    for p in cands {
        if let Some((m, f)) = model_file_fingerprint(&p) {
            if m == magic && (fp == &[0u8; 32] || &f == fp) {
                return Some(p);
            }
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
    let base = home.join(".dotengram");
    let primary = base.join("me.dotengram");
    let me_c = if primary.is_file() {
        primary
    } else {
        let legacy = base.join("me.engram");
        if legacy.is_file() {
            legacy
        } else {
            return None;
        }
    };
    let me_j = base.join("me.jsonl");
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
    cmd.args([
        "-fsSL",
        "-A",
        &format!("dotengram/{}", ENGRAM_VERSION_STR),
        "--connect-timeout",
        "10",
        "--max-time",
        "300",
    ]);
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
        eprintln!("Usage: dotengram model <list|info|verify|pull|use> ...");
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
                eprintln!("Usage: dotengram model verify <file> [--sha256 <64-hex>]");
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
                MODEL_CATALOG.iter().find_map(|m| {
                    if m.filename == fname {
                        Some(m.default_sha256)
                    } else if m.wi_filename == fname {
                        Some(m.wi_sha256)
                    } else {
                        None
                    }
                })
            });
            let Some(exp_s) = exp else {
                eprintln!("Usage: dotengram model verify <file> --sha256 <64-hex>");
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
                eprintln!("Usage: dotengram model pull <engram-1|engram-1-multilingual> [--url <base_url>] [--dest <dir>] [--sha256 <64-hex>]");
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
            let default_dest = home_dir()
                .map(|h| h.join(".dotengram").join("models"))
                .unwrap_or_else(|| PathBuf::from("."));
            let is_default_dest = dest_dir.as_ref().is_none_or(|d| d == &default_dest);
            let dest = dest_dir.unwrap_or(default_dest);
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
            let tmp_path = dest.join(format!(".dotengram_pull_{}.tmp", pid));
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

            let wi_url = if let Some(bu) = base_url {
                format!("{}/{}", bu.trim_end_matches('/'), spec.wi_filename)
            } else {
                spec.wi_url.to_string()
            };
            let wi_tmp = dest.join(format!(".dotengram_wi_{}.tmp", pid));
            let wi_final = dest.join(spec.wi_filename);
            if !download_http(&wi_url, &wi_tmp) {
                let _ = std::fs::remove_file(&wi_tmp);
                let _ = std::fs::remove_file(&wi_final);
                let out = serde_json::json!({
                    "cmd": "model-pull",
                    "model": mname,
                    "ok": false,
                    "error": "wi_head_download_failed",
                    "path": final_path.display().to_string(),
                    "wi_head_pulled": false,
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 2;
            }
            let wi_act = sha256_file_hex(&wi_tmp).unwrap_or_default();
            if !sha256_eq_ci(&wi_act, spec.wi_sha256) {
                let _ = std::fs::remove_file(&wi_tmp);
                let _ = std::fs::remove_file(&wi_final);
                audit_auto_log(
                    &wi_final,
                    "model_pull_wi_hash_mismatch",
                    &wi_final.display().to_string(),
                    &wi_act,
                );
                let out = serde_json::json!({
                    "cmd": "model-pull",
                    "model": mname,
                    "ok": false,
                    "error": "wi_head_sha256_mismatch",
                    "expected_sha256": spec.wi_sha256,
                    "actual_sha256": wi_act,
                    "temp_deleted": true,
                    "wi_head_pulled": false,
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 3;
            }
            if std::fs::rename(&wi_tmp, &wi_final).is_err() {
                let _ = std::fs::remove_file(&wi_tmp);
                let _ = std::fs::remove_file(&wi_final);
                return 1;
            }

            // Fetch standard HuggingFace model `config.json` metadata alongside weights
            // (verifies exact SHA-256 against catalog; non-fatal if an offline custom `--url`
            // mirror omits `config.json`). Zero telemetry, zero install IDs.
            let cfg_url = if let Some(bu) = base_url {
                format!("{}/config.json", bu.trim_end_matches('/'))
            } else {
                spec.config_url.to_string()
            };
            let cfg_tmp = dest.join(format!(".dotengram_cfg_{}.tmp", pid));
            let cfg_final = dest.join(spec.config_filename);
            let mut config_pulled = false;
            if download_http(&cfg_url, &cfg_tmp) {
                let cfg_act = sha256_file_hex(&cfg_tmp).unwrap_or_default();
                let cfg_ok = if base_url.is_none() {
                    sha256_eq_ci(&cfg_act, spec.config_sha256)
                } else {
                    std::fs::read(&cfg_tmp)
                        .ok()
                        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                        .is_some_and(|v| v.is_object())
                };
                if cfg_ok {
                    if std::fs::rename(&cfg_tmp, &cfg_final).is_ok() {
                        config_pulled = true;
                    } else {
                        let _ = std::fs::remove_file(&cfg_tmp);
                    }
                } else {
                    let _ = std::fs::remove_file(&cfg_tmp);
                    audit_auto_log(
                        &cfg_final,
                        "model_pull_config_hash_mismatch",
                        &cfg_final.display().to_string(),
                        &cfg_act,
                    );
                }
            } else {
                let _ = std::fs::remove_file(&cfg_tmp);
            }

            let mut active_set = false;
            let mut recompiled_personal = false;
            if is_default_dest {
                active_set = write_active_model_pref(spec.name).is_ok();
                recompiled_personal = recompile_personal_me_if_exists(Some(&final_path));
            }
            let out = serde_json::json!({
                "cmd": "model-pull",
                "model": mname,
                "ok": true,
                "path": final_path.display().to_string(),
                "bytes": fsz,
                "verified_sha256": actual,
                "wi_head_pulled": true,
                "config_pulled": config_pulled,
                "active_model_set": active_set,
                "recompiled_personal": recompiled_personal,
                "wall_ms": (now_ms() - t0),
            });
            println!("{}", out);
            0
        }
        "use" => {
            let t0 = now_ms();
            if args.len() < 2 {
                eprintln!("Usage: dotengram model use <engram-1|engram-1-multilingual|auto>");
                return 1;
            }
            let choice = args[1].as_str();
            if choice == "auto" {
                if let Err(e) = write_active_model_pref("auto") {
                    let out = serde_json::json!({
                        "cmd": "model-use",
                        "ok": false,
                        "error": e.to_string(),
                        "wall_ms": (now_ms() - t0),
                    });
                    println!("{}", out);
                    return 1;
                }
                let eff = find_default_model_path();
                let recompiled = recompile_personal_me_if_exists(eff.as_deref());
                let out = serde_json::json!({
                    "cmd": "model-use",
                    "ok": true,
                    "active_model": "auto",
                    "path": eff.map(|p| p.display().to_string()),
                    "recompiled_personal": recompiled,
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 0;
            }
            let Some(spec) = MODEL_CATALOG.iter().find(|m| m.name == choice) else {
                eprintln!(
                    "model use: unknown model '{}' (expected 'engram-1', 'engram-1-multilingual', or 'auto')",
                    choice
                );
                return 1;
            };
            let Some(home) = home_dir() else {
                let out = serde_json::json!({
                    "cmd": "model-use",
                    "ok": false,
                    "error": "no_home_directory",
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 1;
            };
            let mpath = home.join(".dotengram").join("models").join(spec.filename);
            if !mpath.is_file() {
                let out = serde_json::json!({
                    "cmd": "model-use",
                    "ok": false,
                    "model": choice,
                    "error": "model_not_installed",
                    "path": mpath.display().to_string(),
                    "hint": format!("Run: dotengram model pull {}", choice),
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 1;
            }
            if let Err(e) = write_active_model_pref(spec.name) {
                let out = serde_json::json!({
                    "cmd": "model-use",
                    "ok": false,
                    "error": e.to_string(),
                    "wall_ms": (now_ms() - t0),
                });
                println!("{}", out);
                return 1;
            }
            let recompiled = recompile_personal_me_if_exists(Some(&mpath));
            let out = serde_json::json!({
                "cmd": "model-use",
                "ok": true,
                "active_model": spec.name,
                "path": mpath.display().to_string(),
                "recompiled_personal": recompiled,
                "wall_ms": (now_ms() - t0),
            });
            println!("{}", out);
            0
        }
        other => {
            eprintln!("model: unknown subcommand '{}' (expected list|info|verify|pull|use)", other);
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
