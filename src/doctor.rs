use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::audit::{audit_verify_file, ed25519_read_hex_file, ed25519_verify};
use crate::cartridge::{load_jsonl_blocks, Cartridge};
use crate::contradict::contradict_score_pair;
use crate::hygiene::{
    build_dup_sig, dup_similarity, has_dead_code_ref, USAGE_HDR_BYTES, USAGE_MAGIC,
};
use crate::model_mgr::{check_model_header, find_default_model_path};
use crate::os::{is_regular_nosymlink, now_ms, write_atomic_durable};

fn shell_quote(p: &Path) -> String {
    let s = p.display().to_string();
    if s.is_empty()
        || s.bytes().any(|b| {
            !matches!(
                b,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'.' | b'-' | b'_' | b':' | b'~'
            )
        })
    {
        format!("'{}'", s.replace('\'', "'\\''"))
    } else {
        s
    }
}

fn is_path_writable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(cs) = CString::new(p.as_os_str().as_bytes()) else {
            return false;
        };
        unsafe { libc::access(cs.as_ptr(), libc::W_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        if p.is_dir() {
            fs::metadata(p)
                .map(|m| !m.permissions().readonly())
                .unwrap_or(false)
        } else {
            fs::OpenOptions::new().write(true).open(p).is_ok()
        }
    }
}

pub fn clean_orphans(dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if name.ends_with(".tmp") && is_regular_nosymlink(&p) && fs::remove_file(&p).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

pub fn count_orphans(dir: &Path) -> (usize, String) {
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, String::new());
    };
    let mut cnt = 0usize;
    let mut first = String::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if name.ends_with(".tmp") && is_regular_nosymlink(&p) {
                cnt += 1;
                if first.is_empty() {
                    first = name.to_string();
                }
            }
        }
    }
    (cnt, first)
}

pub fn check_usage(edir: &Path) -> (i32, u32) {
    let up = edir.join("usage.bin");
    let Ok(mut f) = File::open(&up) else {
        return (0, 0);
    };
    let mut hdr = [0u8; USAGE_HDR_BYTES];
    if f.read_exact(&mut hdr).is_err() {
        return (-1, 0);
    }
    let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let ver = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let cap = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    if magic == USAGE_MAGIC && ver == 1 && (64..=65536).contains(&cap) && (cap & (cap - 1)) == 0 {
        (1, cap)
    } else {
        (-1, 0)
    }
}

pub fn check_gitignore(edir: &Path) -> (bool, bool, bool) {
    let gp = edir.join(".gitignore");
    let Ok(s) = fs::read_to_string(&gp) else {
        return (false, false, false);
    };
    let has_usage = s.contains("usage.bin");
    let has_arch = s.contains("archive.jsonl");
    (has_usage && has_arch, has_usage, has_arch)
}

pub fn repair_gitignore(edir: &Path) -> bool {
    let (ok, has_u, has_a) = check_gitignore(edir);
    if ok {
        return false;
    }
    let _ = fs::create_dir_all(edir);
    let gp = edir.join(".gitignore");
    let mut body = fs::read_to_string(&gp).unwrap_or_else(|_| {
        "# Compiled local caches & telemetry (git-commit blocks.jsonl only!)\n*.engram\n*.kvc\n*.bin\n*.head\n*.lease\n*.lock\n".to_string()
    });
    if !body.ends_with('\n') && !body.is_empty() {
        body.push('\n');
    }
    if !has_u {
        body.push_str("usage.bin\n");
    }
    if !has_a {
        body.push_str("archive.jsonl\n");
    }
    write_atomic_durable(&gp, body.as_bytes()).is_ok()
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_doctor(
    repo_dir: &Path,
    cart_opt: Option<&Path>,
    jsonl_opt: Option<&Path>,
    org_opt: Option<&Path>,
    org_pk_opt: Option<&Path>,
    model_opt: Option<&Path>,
    as_json: bool,
    do_fix: bool,
) -> i32 {
    let t0 = now_ms();
    let loc = match crate::discovery::resolve(repo_dir, cart_opt) {
        Ok(v) => v,
        Err(e) => {
            if as_json { println!("{}",serde_json::json!({"healthy":false,"error":e.to_string()})); }
            else { eprintln!("doctor: {e}"); }
            return 2;
        }
    };
    let cpath = &loc.cart;
    let jpath = jsonl_opt.or(loc.source.as_deref()).unwrap_or(Path::new(""));
    let edir = cpath.parent().unwrap_or(repo_dir).to_owned();
    let apath = edir.join("audit.jsonl");
    let home=crate::os::home_dir().unwrap_or_default();
    let configured = |file:&Path| fs::read_to_string(file).is_ok_and(|s|s.contains("dotengram") && s.contains("hook"));
    let configured_mcp = |file:&Path| fs::read_to_string(file).is_ok_and(|s|s.contains("dotengram") && s.contains("mcp"));
    let integrations = [
        ("Claude Code",configured(&home.join(".claude/settings.json")) || configured_mcp(&home.join(".claude.json"))),
        ("Codex",configured(&home.join(".codex/hooks.json")) || configured(&repo_dir.join(".codex/hooks.json")) || configured_mcp(&home.join(".codex/config.toml"))),
        ("Gemini CLI",configured(&home.join(".gemini/settings.json"))),
        (
            "OpenCode",
            (home.join(".config/opencode/plugins/dotengram/dotengram.js").is_file()
                && home.join(".config/opencode/plugins/dotengram/package.json").is_file())
                || home.join(".config/opencode/plugins/dotengram.js").is_file(),
        ),
        ("Cursor",configured_mcp(&home.join(".cursor/mcp.json"))),
    ];
    let personal=home.join(".dotengram/me.engram").is_file();
    let (auto_save_source, auto_save_enabled) = crate::hook::auto_save_state();
    let auto_save_status = crate::hook::auto_save_status_label();
    let (handoff_source, handoff_enabled) = crate::handoff::handoff_state();
    let handoff_status = crate::handoff::handoff_status_label();
    let handoff_ready = handoff_enabled
        && loc
            .project_state_dir()
            .and_then(|sd| crate::handoff::load_handoff(&sd))
            .is_some_and(|h| {
                let ttl = if h.ttl_secs > 0 {
                    h.ttl_secs
                } else {
                    crate::handoff::DEFAULT_HANDOFF_TTL_SECS
                };
                crate::os::now_epoch() - h.updated_epoch <= ttl
            });

    let repo_engram = repo_dir.join(".dotengram");
    let is_repo_edir = edir == repo_engram
        || edir
            .canonicalize()
            .ok()
            .zip(repo_engram.canonicalize().ok())
            .is_some_and(|(a, b)| a == b);

    let mut fixed_orphans = 0usize;
    let mut fixed_gitignore = false;
    if do_fix && is_repo_edir {
        fixed_orphans = clean_orphans(&edir);
        fixed_gitignore = repair_gitignore(&edir);
    }

    let mut issues = 0i32;
    let mut warnings = 0i32;
    let mut rems: Vec<String> = Vec::new();

    let eff_jpath: PathBuf = if !jpath.as_os_str().is_empty() {
        jpath.to_path_buf()
    } else if cpath.file_name().is_some_and(|n| n == "me.engram") {
        cpath.with_file_name("me.jsonl")
    } else {
        cpath.with_file_name("blocks.jsonl")
    };

    // 1. CRT3 & NFL1
    let mut crt_ok = false;
    let mut crt_v3 = false;
    let mut crt_k_i8 = false;
    let mut crt_slots = 0u32;
    let mut crt_kdim = 0usize;
    let mut crt_nfl = 0.0f32;
    let mut crt_model_fmt = "none";
    let loaded_cart = Cartridge::load_file(cpath).ok();
    if let Some(ref c) = loaded_cart {
        crt_ok = true;
        crt_v3 = c.is_v3;
        crt_slots = c.hdr.n_slots;
        crt_kdim = c.k_dim;
        crt_k_i8 = c.k_is_int8;
        crt_nfl = c.noise.noise_floor;
        crt_model_fmt = c.model_format_str();
        if !c.is_v3 || !crt_nfl.is_finite() || crt_nfl < 0.0 {
            crt_ok = false;
            issues += 1;
            rems.push(format!(
                "Recompile cartridge to CRT3+NFL1: dotengram compile {} {}",
                shell_quote(&eff_jpath),
                shell_quote(cpath)
            ));
        }
    } else {
        issues += 1;
        if eff_jpath.is_file() {
            rems.push(format!(
                "Missing or corrupt cartridge: run dotengram compile {} {}",
                shell_quote(&eff_jpath),
                shell_quote(cpath)
            ));
        } else {
            rems.push(format!(
                "Missing or corrupt cartridge at {} (source {} not found): run dotengram setup or dotengram init",
                shell_quote(cpath),
                shell_quote(&eff_jpath)
            ));
        }
    }

    // 2. SOC2 Audit
    let mut audit_present = false;
    let mut audit_valid = true;
    let mut audit_entries = 0u64;
    let mut audit_bad_line = 0u64;
    let mut audit_err = "ok";
    if apath.is_file() {
        audit_present = true;
        let avr = audit_verify_file(&apath);
        audit_valid = avr.valid;
        audit_entries = avr.entries_verified;
        audit_bad_line = avr.error_line;
        audit_err = avr.error_reason;
        if !audit_valid {
            issues += 1;
            rems.push(format!(
                "Audit log chain broken: inspect tampered line via dotengram audit-verify {}",
                shell_quote(&apath)
            ));
        }
    }

    // 3. Optional Org Ed25519
    let mut org_checked = false;
    let mut org_valid = true;
    if let Some(op) = org_opt {
        org_checked = true;
        if let Some(pkp) = org_pk_opt {
            let sp = PathBuf::from(format!("{}.sig", op.display()));
            org_valid = match (
                ed25519_read_hex_file(pkp, 32),
                ed25519_read_hex_file(&sp, 64),
                fs::read(op).ok(),
            ) {
                (Some(pkv), Some(sv), Some(data)) => {
                    let pk: [u8; 32] = pkv.try_into().unwrap();
                    let sig: [u8; 64] = sv.try_into().unwrap();
                    ed25519_verify(&pk, &data, &sig)
                }
                _ => false,
            };
            if !org_valid {
                issues += 1;
                rems.push("Org Ed25519 signature invalid: re-sign with trusted org key".to_string());
            }
        } else {
            org_valid = false;
            issues += 1;
            rems.push("Org cartridge specified without --org-pubkey: supply Ed25519 public key".to_string());
        }
    }

    // 4. Telemetry & .gitignore
    let (usage_st, usage_cap) = check_usage(&edir);
    let (gi_ok, gi_usage, gi_arch) = check_gitignore(&edir);
    if usage_st < 0 {
        issues += 1;
        rems.push(format!(
            "Corrupt {}: delete it and allow dotengram enrich to recreate cleanly",
            shell_quote(&edir.join("usage.bin"))
        ));
    }
    if !gi_ok && is_repo_edir {
        warnings += 1;
        rems.push("Update .dotengram/.gitignore to ignore usage.bin and archive.jsonl (run dotengram doctor --fix)".to_string());
    }

    // 5. Orphans
    let (orphan_cnt, first_orphan) = count_orphans(&edir);
    if orphan_cnt > 0 {
        warnings += 1;
        rems.push(format!(
            "Orphan .tmp files found in {}: remove stale *.tmp files safely (or run dotengram doctor --fix)",
            shell_quote(&edir)
        ));
    }

    // 6. Hygiene scan
    let blks = load_jsonl_blocks(jpath);
    let lim = blks.len().min(512);
    let mut hyg_active = 0usize;
    let mut hyg_dups = 0usize;
    let mut hyg_dead = 0usize;
    let mut hyg_conf = 0usize;
    if lim > 0 {
        let mut dsigs = Vec::with_capacity(lim);
        for b in &blks[..lim] {
            if b.alive {
                hyg_active += 1;
                dsigs.push(build_dup_sig(&b.text));
            } else {
                dsigs.push(Default::default());
            }
        }
        let mut ddrop = vec![false; lim];
        for i in 0..lim {
            if !blks[i].alive || ddrop[i] {
                continue;
            }
            for j in i + 1..lim {
                if !blks[j].alive || ddrop[j] {
                    continue;
                }
                let s = dup_similarity(
                    &dsigs[i],
                    &dsigs[j],
                    &blks[i].key,
                    &blks[i].text,
                    &blks[j].key,
                    &blks[j].text,
                    &blks[i].scope_tags,
                    &blks[j].scope_tags,
                );
                if s >= 0.85 {
                    ddrop[j] = true;
                    hyg_dups += 1;
                }
            }
            if has_dead_code_ref(repo_dir, &blks[i].text).is_some() {
                hyg_dead += 1;
            }
            if blks[i].scope_tags.contains("conflict_check")
                || blks[i].text.contains("conflict]")
                || blks[i].text.contains("[CONFLICT_CHECK]")
            {
                hyg_conf += 1;
            } else if lim <= 256 {
                for j in i + 1..lim {
                    if !blks[j].alive || ddrop[j] {
                        continue;
                    }
                    let (cs, _) = contradict_score_pair(
                        &blks[i].key,
                        &blks[i].text,
                        &blks[j].key,
                        &blks[j].text,
                        0.0,
                    );
                    if cs >= 0.55 {
                        hyg_conf += 1;
                        break;
                    }
                }
            }
        }
    }
    if hyg_dups > 0 || hyg_dead > 0 || hyg_conf > 0 {
        warnings += 1;
        rems.push(format!(
            "Run dotengram hygiene {} {} --auto to clean duplicates/conflicts",
            shell_quote(&eff_jpath),
            shell_quote(cpath)
        ));
    }

    // 7. Model header check
    let mut model_checked = false;
    let mut model_valid = true;
    let mut model_missing_for_cart = false;
    let mut model_fmt = "none";
    let (mut m_dim, mut m_layers, mut m_eb, mut m_lb) = (0u32, 0u32, 0u32, 0u32);
    let eff_model = model_opt
        .map(|p| p.to_path_buf())
        .or_else(find_default_model_path);
    if let Some(ref mp) = eff_model {
        model_checked = true;
        if let Some((fmt, dim, ly, eb, lb)) = check_model_header(mp) {
            model_fmt = fmt;
            m_dim = dim;
            m_layers = ly;
            m_eb = eb;
            m_lb = lb;
        } else {
            model_valid = false;
            model_fmt = "invalid";
            issues += 1;
            rems.push("Model header corrupt or unreadable: re-download via dotengram model pull engram-1".to_string());
        }
    }

    // Probe the same search engine with a live slot. Never capture or print its text.
    let model = eff_model.as_deref().and_then(|p| crate::egb::BertModel::load_file(p).ok());
    if model_checked && model_valid && model.is_none() {
        model_valid = false;
        issues += 1;
        rems.push("Could not load the local AI model: re-download via dotengram model pull engram-1".to_string());
    }
    let mut model_match = true;
    if let Some(ref cart) = loaded_cart {
        if cart.has_model_meta && cart.k_dim > 0 {
            if let Some(ref bm) = model {
                if !cart.matches_model(bm) {
                    model_match = false;
                    issues += 1;
                    rems.push("Cartridge embeddings were compiled with a different model; recompile or run dotengram model use <model>".to_string());
                }
            } else if eff_model.is_none() && crt_model_fmt != "none" {
                let suggested_model = if crt_model_fmt == "EGB2" {
                    "engram-1-multilingual"
                } else {
                    "engram-1"
                };
                model_match = false;
                model_missing_for_cart = true;
                warnings += 1;
                rems.push(format!(
                    "Local AI model missing (cartridge uses {}; running in lexical fallback): run dotengram model pull {}",
                    crt_model_fmt, suggested_model
                ));
            }
        }
    }

    // 8. Write access check (for writable project/personal/source-backed mounts)
    let expect_writable = loc.kind != "mounted" || loc.source.is_some();
    let mut writable_ok = true;
    if expect_writable {
        let mut unwritable: Vec<PathBuf> = Vec::new();
        if edir.exists() && !is_path_writable(&edir) {
            unwritable.push(edir.clone());
        }
        if cpath.exists() && !is_path_writable(cpath) {
            unwritable.push(cpath.to_path_buf());
        }
        if eff_jpath.exists() && !is_path_writable(&eff_jpath) {
            unwritable.push(eff_jpath.clone());
        }
        if !unwritable.is_empty() {
            writable_ok = false;
            warnings += 1;
            let targets = unwritable
                .iter()
                .map(|p| shell_quote(p))
                .collect::<Vec<_>>()
                .join(" ");
            rems.push(format!(
                "Memory storage is not writable (saves will fail): run chmod u+w {}",
                targets
            ));
        }
    }

    let mut probe = "empty";
    if let Some(ref cart) = loaded_cart {
        let qf = crate::temporal::QueryFilter::init(None, None, true).unwrap();
        for i in (0..cart.n_slots()).filter(|&i| cart.slot_meta(i).alive != 0).take(3) {
            probe = "miss";
            if let Ok((hits, _)) = crate::retrieval::cart_search_long_prompt(cart, model.as_ref(), None, cart.slot_text(i), 0, 0, Some(&qf), 8, true) {
                if hits.ids[..hits.n].contains(&(i as i32)) { probe = "ok"; break; }
            }
        }
    } else {
        probe = "unavailable";
    }
    if probe == "miss" {
        issues += 1;
        rems.push("No matching slot in retrieval probe. Check model and validity dates.".to_string());
    }
    if loc.candidate.is_some() {
        warnings += 1;
        rems.push("Inspect the project cartridge before approving it with dotengram mount".to_string());
    }
    let healthy = issues == 0 && warnings == 0;
    let ms = now_ms() - t0;

    if as_json {
        let out = serde_json::json!({
            "cmd": "doctor",
            "selection": loc.kind,
            "cartridge": cpath,
            "candidate": loc.candidate,
            "personal": personal,
            "auto_save": auto_save_status,
            "auto_save_enabled": auto_save_enabled,
            "auto_save_source": auto_save_source,
            "handoff": handoff_status,
            "handoff_enabled": handoff_enabled,
            "handoff_source": handoff_source,
            "handoff_ready": handoff_ready,
            "retrieval": probe,
            "model_match": model_match,
            "writable": writable_ok,
            "configured": integrations.into_iter().collect::<std::collections::BTreeMap<_,_>>(),
            "healthy": healthy,
            "issues": issues,
            "warnings": warnings,
            "fix_applied": do_fix,
            "fixed_orphans": fixed_orphans,
            "fixed_gitignore": fixed_gitignore,
            "wall_ms": ms,
            "crt3": {
                "ok": crt_ok, "is_v3": crt_v3, "n_slots": crt_slots,
                "k_dim": crt_kdim, "k_int8": crt_k_i8, "noise_floor": crt_nfl,
                "model_format": crt_model_fmt
            },
            "audit": {
                "present": audit_present, "valid": audit_valid, "entries": audit_entries,
                "first_bad_line": audit_bad_line, "reason": audit_err
            },
            "org_sig": { "checked": org_checked, "valid": org_valid },
            "telemetry": {
                "usage_status": usage_st, "usage_capacity": usage_cap,
                "gitignore_ok": gi_ok, "gitignore_usage": gi_usage, "gitignore_archive": gi_arch
            },
            "orphans": { "count": orphan_cnt, "first": first_orphan },
            "hygiene": {
                "active": hyg_active, "duplicates": hyg_dups,
                "dead_refs": hyg_dead, "conflicts": hyg_conf
            },
            "model": {
                "checked": model_checked, "valid": model_valid, "format": model_fmt,
                "cartridge_format": crt_model_fmt, "model_match": model_match,
                "dim": m_dim, "layers": m_layers, "embed_bits": m_eb, "linear_bits": m_lb
            },
            "remediations": rems,
        });
        println!("{}", out);
    } else {
        println!(
            "dotengram doctor ({}, {:.2} ms) \u{2014} {} (issues={}, warnings={})",
            repo_dir.display(),
            ms,
            if healthy { "HEALTHY" } else { "NEEDS ATTENTION" },
            issues,
            warnings
        );
        println!(
            "  Memory ({}) {} · retrieval {} · personal {} · auto-save {} · auto-handoff {}",
            loc.kind,
            cpath.display(),
            probe,
            if personal { "ready" } else { "missing" },
            auto_save_status,
            handoff_status
        );
        if let Some(path)=loc.candidate {println!("  Pending approval {}",path.display());}
        for (name,found) in integrations { println!("  {name}  {}",if found {"configured"} else {"not detected"}); }
        println!(
            "  [1] CRT3/NFL1:  {} (slots={}, k_dim={}, int8={}, noise_floor={:.4})",
            if crt_ok { "OK" } else { "FAIL" },
            crt_slots,
            crt_kdim,
            if crt_k_i8 { 1 } else { 0 },
            crt_nfl
        );
        println!(
            "  [2] SOC2 Audit: {} (entries={}, bad_line={})",
            if audit_valid { "OK" } else { "FAIL" },
            audit_entries,
            audit_bad_line
        );
        println!(
            "  [3] Org Ed25519:{}",
            if !org_checked {
                " skipped"
            } else if org_valid {
                " OK"
            } else {
                " FAIL"
            }
        );
        println!(
            "  [4] Telemetry:  usage={}, gitignore={}",
            if usage_st >= 0 { "OK" } else { "CORRUPT" },
            if gi_ok {
                "OK"
            } else if is_repo_edir {
                "WARN"
            } else {
                "skipped"
            }
        );
        println!("  [5] Orphans:    {} (*.tmp)", orphan_cnt);
        println!(
            "  [6] Hygiene:    dups={}, dead_refs={}, conflicts={}",
            hyg_dups, hyg_dead, hyg_conf
        );
        println!(
            "  [7] Model:      {} ({}, dim={}, cart={}, match={})",
            if model_missing_for_cart {
                "MISSING"
            } else if !model_checked {
                "skipped"
            } else if model_valid && model_match {
                "OK"
            } else {
                "FAIL"
            },
            model_fmt,
            m_dim,
            crt_model_fmt,
            if model_match {
                "yes"
            } else if model_missing_for_cart {
                "NO"
            } else {
                "MISMATCH"
            }
        );
        if !expect_writable {
            println!("  [8] Access:     read-only mount");
        } else if writable_ok {
            println!("  [8] Access:     OK (writable)");
        } else {
            println!("  [8] Access:     READ-ONLY (cannot save)");
        }
        for r in &rems {
            println!("  -> Fix: {}", r);
        }
    }
    if healthy { 0 } else { 2 }
}
