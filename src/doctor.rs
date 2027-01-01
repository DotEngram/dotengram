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
    let edir = repo_dir.join(".engram");
    let jpath = jsonl_opt
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| edir.join("blocks.jsonl"));
    let cpath = cart_opt
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| edir.join("project.engram"));
    let apath = edir.join("audit.jsonl");

    let mut fixed_orphans = 0usize;
    let mut fixed_gitignore = false;
    if do_fix {
        fixed_orphans = clean_orphans(&edir);
        fixed_gitignore = repair_gitignore(&edir);
    }

    let mut issues = 0i32;
    let mut warnings = 0i32;
    let mut rems: Vec<&'static str> = Vec::new();

    // 1. CRT3 & NFL1
    let mut crt_ok = false;
    let mut crt_v3 = false;
    let mut crt_k_i8 = false;
    let mut crt_slots = 0u32;
    let mut crt_kdim = 0usize;
    let mut crt_nfl = 0.0f32;
    if let Ok(c) = Cartridge::load_file(&cpath) {
        crt_ok = true;
        crt_v3 = c.is_v3;
        crt_slots = c.hdr.n_slots;
        crt_kdim = c.k_dim;
        crt_k_i8 = c.k_is_int8;
        crt_nfl = c.noise.noise_floor;
        if !c.is_v3 || !crt_nfl.is_finite() || crt_nfl < 0.0 {
            crt_ok = false;
            issues += 1;
            rems.push("Recompile cartridge to CRT3+NFL1: engram compile .engram/blocks.jsonl .engram/project.engram");
        }
    } else {
        issues += 1;
        rems.push("Missing or corrupt cartridge: run engram compile .engram/blocks.jsonl .engram/project.engram");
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
            rems.push("Audit log chain broken: inspect tampered line via engram audit-verify .engram/audit.jsonl");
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
                rems.push("Org Ed25519 signature invalid: re-sign with trusted org key");
            }
        } else {
            org_valid = false;
            issues += 1;
            rems.push("Org cartridge specified without --org-pubkey: supply Ed25519 public key");
        }
    }

    // 4. Telemetry & .gitignore
    let (usage_st, usage_cap) = check_usage(&edir);
    let (gi_ok, gi_usage, gi_arch) = check_gitignore(&edir);
    if usage_st < 0 {
        issues += 1;
        rems.push("Corrupt .engram/usage.bin: delete and allow engram enrich to recreate cleanly");
    }
    if !gi_ok {
        warnings += 1;
        rems.push("Update .engram/.gitignore to ignore usage.bin and archive.jsonl (run engram init)");
    }

    // 5. Orphans
    let (orphan_cnt, first_orphan) = count_orphans(&edir);
    if orphan_cnt > 0 {
        warnings += 1;
        rems.push("Orphan .tmp files found in .engram/: remove stale *.tmp files safely");
    }

    // 6. Hygiene scan
    let blks = load_jsonl_blocks(&jpath);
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
        rems.push("Run engram hygiene .engram/blocks.jsonl .engram/project.engram --auto to clean duplicates/conflicts");
    }

    // 7. Model header check
    let mut model_checked = false;
    let mut model_valid = true;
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
            rems.push("Model header corrupt or unreadable: re-download via engram model pull");
        }
    }

    let healthy = issues == 0 && warnings == 0;
    let ms = now_ms() - t0;

    if as_json {
        let out = serde_json::json!({
            "cmd": "doctor",
            "healthy": healthy,
            "issues": issues,
            "warnings": warnings,
            "fix_applied": do_fix,
            "fixed_orphans": fixed_orphans,
            "fixed_gitignore": fixed_gitignore,
            "wall_ms": ms,
            "crt3": {
                "ok": crt_ok, "is_v3": crt_v3, "n_slots": crt_slots,
                "k_dim": crt_kdim, "k_int8": crt_k_i8, "noise_floor": crt_nfl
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
                "dim": m_dim, "layers": m_layers, "embed_bits": m_eb, "linear_bits": m_lb
            },
            "remediations": rems,
        });
        println!("{}", out);
    } else {
        println!(
            "engram doctor ({}, {:.2} ms) \u{2014} {} (issues={}, warnings={})",
            repo_dir.display(),
            ms,
            if healthy { "HEALTHY" } else { "NEEDS ATTENTION" },
            issues,
            warnings
        );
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
            if gi_ok { "OK" } else { "WARN" }
        );
        println!("  [5] Orphans:    {} (*.tmp)", orphan_cnt);
        println!(
            "  [6] Hygiene:    dups={}, dead_refs={}, conflicts={}",
            hyg_dups, hyg_dead, hyg_conf
        );
        println!(
            "  [7] Model:      {} ({}, dim={})",
            if !model_checked {
                "skipped"
            } else if model_valid {
                "OK"
            } else {
                "FAIL"
            },
            model_fmt,
            m_dim
        );
        for r in &rems {
            println!("  -> Fix: {}", r);
        }
    }
    if healthy { 0 } else { 2 }
}
