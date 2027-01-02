use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::audit::audit_auto_log;
use crate::capture::{
    detect_prose_cues, evaluate_ex, is_personal_preference, strip_capture_preamble,
};
use crate::cartridge::{
    compile_jsonl_preserving_model, load_jsonl_blocks, save_jsonl_blocks, Cartridge, JsonlBlock,
};
use crate::egb::BertModel;
use crate::egb1::format_egb1_query;
use crate::handoff::{
    consume_handoff_for_session, detect_agent, record_stop_handoff,
};
use crate::model_mgr::{
    find_default_model_path, find_matching_installed_model, find_sibling_wi_head,
    format_preview_line, get_display_mode, resolve_personal_me,
};
use crate::norm::MAX_PROMPT_BYTES;
use crate::os::{home_dir, now_epoch, now_ms, write_atomic_durable};
use crate::retrieval::{
    cart_search_long_prompt, merge_dual_hits, search_personal_layer, select_elbow_k,
    select_neural_elbow_k, DualHit, EgbSearchRes, ADAPTIVE_MAX_K, DEFAULT_ELBOW_RAT,
    MAX_TOKENS_HARD, MULTIHOP_MAX_OUT,
};
use crate::security::{sanitize_bundle, sanitize_text};
use crate::supersede::{
    scan_conflict_badges_fast, should_auto_supersede_captured_rule,
};
use crate::temporal::QueryFilter;
use crate::wi::{
    compound_context_veto, ends_with_qmark, evaluate_compound_wi, is_log_or_code_prompt,
    strip_oneoff_prefix_lexical, write_intent_eval, WriteIntentHead, WriteIntentResult,
    WI_BAND_CLEAR, WI_DIM, WI_NUDGE_TEXT,
};

const MAX_HOOK_STDIN_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB unbounded-safe ceiling

pub fn auto_save_pref_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".dotengram").join("auto_save"))
}

pub fn read_auto_save_pref() -> Option<bool> {
    let p = auto_save_pref_path()?;
    let raw = fs::read_to_string(p).ok()?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "false" | "off" | "no" | "disabled" => Some(false),
        "1" | "true" | "on" | "yes" | "enabled" => Some(true),
        _ => None,
    }
}

pub fn write_auto_save_pref(enable: bool) -> std::io::Result<()> {
    let p = auto_save_pref_path().ok_or_else(|| std::io::Error::other("no home directory"))?;
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    write_atomic_durable(&p, if enable { b"1\n" } else { b"0\n" })
}

/// Returns `(source, enabled)` where `source` is `"env"`, `"config"`, or `"default"`.
/// Direct auto-save of clear user directives defaults to ON and can be disabled persistently
/// via `dotengram auto-save disable` (`~/.dotengram/auto_save`) or overridden via `DOTENGRAM_AUTO_SAVE`.
pub fn auto_save_state() -> (&'static str, bool) {
    if let Ok(v) = std::env::var("DOTENGRAM_AUTO_SAVE") {
        let low = v.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "0" | "false" | "off" | "no" | "none") {
            return ("env", false);
        }
        if matches!(low.as_str(), "1" | "true" | "on" | "yes" | "enabled") {
            return ("env", true);
        }
    }
    match read_auto_save_pref() {
        Some(v) => ("config", v),
        None => ("default", true),
    }
}

pub fn auto_save_enabled() -> bool {
    auto_save_state().1
}

pub fn auto_save_status_label() -> &'static str {
    if auto_save_enabled() {
        "on"
    } else {
        "off"
    }
}

pub fn cmd_auto_save_toggle(action: &str) -> i32 {
    match action {
        "enable" | "on" => match write_auto_save_pref(true) {
            Ok(()) => {
                let (src, eff) = auto_save_state();
                println!(
                    "{}",
                    json!({
                        "cmd": "auto-save",
                        "action": "enable",
                        "enabled": eff,
                        "status": auto_save_status_label(),
                        "source": src,
                        "config_path": auto_save_pref_path().map(|p| p.display().to_string()),
                        "ok": true
                    })
                );
                0
            }
            Err(e) => {
                println!(
                    "{}",
                    json!({"cmd":"auto-save","action":"enable","ok":false,"error":e.to_string()})
                );
                1
            }
        },
        "disable" | "off" => match write_auto_save_pref(false) {
            Ok(()) => {
                let (src, eff) = auto_save_state();
                println!(
                    "{}",
                    json!({
                        "cmd": "auto-save",
                        "action": "disable",
                        "enabled": eff,
                        "status": auto_save_status_label(),
                        "source": src,
                        "config_path": auto_save_pref_path().map(|p| p.display().to_string()),
                        "ok": true
                    })
                );
                0
            }
            Err(e) => {
                println!(
                    "{}",
                    json!({"cmd":"auto-save","action":"disable","ok":false,"error":e.to_string()})
                );
                1
            }
        },
        "status" => {
            let (src, eff) = auto_save_state();
            println!(
                "{}",
                json!({
                    "cmd": "auto-save",
                    "action": "status",
                    "enabled": eff,
                    "status": auto_save_status_label(),
                    "source": src,
                    "config_path": auto_save_pref_path().map(|p| p.display().to_string()),
                    "ok": true
                })
            );
            0
        }
        _ => {
            eprintln!("Usage: dotengram auto-save <enable|disable|status>");
            1
        }
    }
}

fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    for i in 0..=hb.len() - nb.len() {
        if hb[i..i + nb.len()]
            .iter()
            .zip(nb.iter())
            .all(|(&a, &b)| a.eq_ignore_ascii_case(&b))
        {
            return Some(i);
        }
    }
    None
}

pub fn extract_clean_prompt(raw: &str) -> String {
    let mut s = raw;
    if let Some(u1) = find_ci(raw, "<user_request>") {
        let rest = &raw[u1 + 14..];
        if let Some(u2) = find_ci(rest, "</user_request>") {
            s = &rest[..u2];
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 15 <= bytes.len() && &bytes[i..i + 15] == b"[Attached image" {
            while i < bytes.len() && bytes[i] != b']' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b']' {
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    let mut cleaned = String::from_utf8_lossy(&out).trim().to_string();
    // Unwrap a single matching pair of outer straight double quotes (e.g. OpenCode 1.x `opencode run "..."`
    // or copy-pasted quoted prompts) while leaving attributed/multi-quote text untouched.
    if cleaned.len() >= 4
        && cleaned.starts_with('"')
        && cleaned.ends_with('"')
        && !cleaned[1..cleaned.len() - 1].contains('"')
    {
        cleaned = cleaned[1..cleaned.len() - 1].trim().to_string();
    }
    cleaned
}

pub fn find_cartridge(cwd: &str, cart_opt: Option<&Path>) -> Option<PathBuf> {
    let dir = Path::new(if cwd.is_empty() { "." } else { cwd });
    let loc = crate::discovery::resolve(dir, cart_opt).ok()?;
    loc.cart.is_file().then_some(loc.cart)
}

fn encode_wi_qvec(bm: &BertModel, text: &str) -> Option<[f32; WI_DIM]> {
    let enc_s = if bm.is_egb1() {
        format_egb1_query(text)
    } else {
        text.to_string()
    };
    let (full_v, _) = bm.encode(&enc_s);
    if full_v.len() < WI_DIM {
        return None;
    }
    let mut qbuf = [0.0f32; WI_DIM];
    let mut n2 = 0.0f32;
    for d in 0..WI_DIM {
        qbuf[d] = full_v[d];
        n2 += full_v[d] * full_v[d];
    }
    if full_v.len() > WI_DIM && n2 > 1e-12 {
        let inv = 1.0f32 / n2.sqrt();
        for v in &mut qbuf {
            *v *= inv;
        }
    }
    Some(qbuf)
}

#[derive(Default)]
struct CaptureSaveOutcome {
    saved: bool,
    key: String,
    preview_text: String,
    version: i32,
    superseded: i32,
    routed_personal: bool,
    retired_keys: Vec<String>,
}

fn build_oversized_retrieval_excerpt(s: &str) -> String {
    const HEAD_B: usize = 4096;
    const MID_B: usize = 2048;
    const TAIL_B: usize = 4096;
    let n = s.len();
    if n <= HEAD_B + MID_B + TAIL_B + 64 {
        return s.to_string();
    }
    let h_end = s.floor_char_boundary(HEAD_B);
    let mid_start = s.ceil_char_boundary((n / 2).saturating_sub(MID_B / 2));
    let mid_end = s.floor_char_boundary((mid_start + MID_B).min(n));
    let t_start = s.ceil_char_boundary(n.saturating_sub(TAIL_B));
    let mut out = String::with_capacity(HEAD_B + MID_B + TAIL_B + 8);
    out.push_str(&s[..h_end]);
    out.push_str("\n\n");
    if mid_end > mid_start && mid_start >= h_end && mid_end <= t_start {
        out.push_str(&s[mid_start..mid_end]);
        out.push_str("\n\n");
    }
    out.push_str(&s[t_start..]);
    out
}

fn hook_capture_save_inproc(
    jsonl_path: &Path,
    cart_path: &Path,
    model_path_opt: Option<&Path>,
    clean_prompt: &str,
    neural_confirmed: bool,
) -> CaptureSaveOutcome {
    let mut out = CaptureSaveOutcome::default();
    if clean_prompt.is_empty() {
        return out;
    }
    let dec = evaluate_ex(clean_prompt, neural_confirmed);
    if dec.blocked_sec {
        audit_auto_log(
            jsonl_path,
            "capture_blocked_sec",
            &jsonl_path.display().to_string(),
            dec.reason,
        );
        return out;
    }
    if !dec.should_capture {
        return out;
    }

    let cues = detect_prose_cues(&dec.clean_text);
    let routed_personal = is_personal_preference(&dec.derived_key, &dec.clean_text);
    let (target_jsonl, target_cart) = if routed_personal {
        if let Some((mj, mc)) = resolve_personal_me() {
            (mj, mc)
        } else {
            (jsonl_path.to_path_buf(), cart_path.to_path_buf())
        }
    } else {
        (jsonl_path.to_path_buf(), cart_path.to_path_buf())
    };

    let clean_rule_text = strip_capture_preamble(&dec.clean_text);
    let mut existing = load_jsonl_blocks(&target_jsonl);
    for b in &existing {
        if !b.alive {
            continue;
        }
        let br = sanitize_bundle(&[b.text.as_str(), clean_rule_text.as_str()]);
        if br.blocked {
            audit_auto_log(
                &target_jsonl,
                "capture_blocked_sec",
                &dec.derived_key,
                "split_rule_collusion",
            );
            return out;
        }
    }

    let mut next_ver = 1i32;
    let mut superseded_cnt = 0i32;
    let mut retired_undo: Vec<crate::undo::UndoRetired> = Vec::new();
    let mut retired_keys: Vec<String> = Vec::new();
    for b in &mut existing {
        if !b.alive {
            continue;
        }
        if should_auto_supersede_captured_rule(
            &b.key,
            &b.text,
            &b.scope_tags,
            b.valid_from_epoch,
            b.valid_until_epoch,
            &dec.derived_key,
            &clean_rule_text,
            &cues.scope_tags,
            cues.valid_from_epoch,
            cues.valid_until_epoch,
        ) {
            retired_undo.push(crate::undo::UndoRetired {
                key: b.key.clone(),
                version: b.version,
                preview: crate::undo::make_preview(&b.text),
            });
            retired_keys.push(b.key.clone());
            b.alive = false;
            if b.version + 1 > next_ver {
                next_ver = b.version + 1;
            }
            superseded_cnt += 1;
        }
    }

    let mut key = dec.derived_key.clone();
    if key.len() > 90 {
        let mut e = 90;
        while e > 0 && !key.is_char_boundary(e) {
            e -= 1;
        }
        key.truncate(e);
    }
    let mut text = clean_rule_text;
    if text.len() > 2040 {
        let mut e = 2040;
        while e > 0 && !text.is_char_boundary(e) {
            e -= 1;
        }
        text.truncate(e);
    }

    existing.push(JsonlBlock {
        key: key.clone(),
        source_file: "capture-hook".to_string(),
        text: text.clone(),
        scope_tags: cues.scope_tags,
        valid_from_epoch: cues.valid_from_epoch,
        valid_until_epoch: cues.valid_until_epoch,
        created_epoch: now_epoch(),
        alive: true,
        version: next_ver,
        ..Default::default()
    });

    if save_jsonl_blocks(&target_jsonl, &existing).is_err() {
        return out;
    }

    let det = format!("key={},ver={},sup={}", key, next_ver, superseded_cnt);
    audit_auto_log(&target_jsonl, "capture_hook", &key, &det);

    if !target_cart.as_os_str().is_empty() && compile_jsonl_preserving_model(&target_jsonl, &target_cart, model_path_opt).is_err() {
        return out;
    }

    crate::undo::record_undo(
        &target_jsonl,
        (!target_cart.as_os_str().is_empty()).then_some(target_cart.as_path()),
        &key,
        next_ver,
        &text,
        retired_undo,
    );

    out.saved = true;
    out.key = key;
    out.preview_text = format_preview_line(&text, 512);
    out.version = next_ver;
    out.superseded = superseded_cnt;
    out.routed_personal = routed_personal;
    out.retired_keys = retired_keys;
    out
}

pub fn cmd_hook(
    cart_opt: Option<&Path>,
    jsonl_opt: Option<&Path>,
    model_opt: Option<&Path>,
) -> i32 {
    cmd_hook_ex(cart_opt, jsonl_opt, model_opt, None)
}

pub fn cmd_hook_ex(
    cart_opt: Option<&Path>,
    jsonl_opt: Option<&Path>,
    model_opt: Option<&Path>,
    agent_opt: Option<&str>,
) -> i32 {
    let t0 = now_ms();
    let mut raw_bytes = Vec::with_capacity(8192);
    if io::stdin()
        .take(MAX_HOOK_STDIN_BYTES)
        .read_to_end(&mut raw_bytes)
        .is_err()
        || raw_bytes.is_empty()
    {
        println!("{{}}");
        return 0;
    }

    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw_bytes) else {
        println!("{{}}");
        return 0;
    };
    let Some(obj) = val.as_object() else {
        println!("{{}}");
        return 0;
    };

    let event = obj
        .get("hookEventName")
        .and_then(|v| v.as_str())
        .or_else(|| obj.get("hook_event_name").and_then(|v| v.as_str()))
        .unwrap_or("");
    let cwd = obj.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
    let session_id = obj
        .get("session_id")
        .or_else(|| obj.get("sessionId"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let transcript_path = obj
        .get("transcript_path")
        .or_else(|| obj.get("transcriptPath"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let agent = detect_agent(agent_opt, obj, event);

    let dir = Path::new(if cwd.is_empty() { "." } else { cwd });
    let Ok(location) = crate::discovery::resolve(dir, cart_opt) else {
        println!("{{}}");
        return 0;
    };

    // Event 1: `Stop` — continuously update the ephemeral per-repo rolling handoff checkpoint.
    if event == "Stop" {
        let last_msg = obj
            .get("last_assistant_message")
            .or_else(|| obj.get("lastAssistantMessage"))
            .and_then(|v| v.as_str());
        if let Some(h) =
            record_stop_handoff(&location, dir, &agent, session_id, last_msg, transcript_path)
        {
            crate::activity::log(&crate::activity::handoff("captured", &h.last_agent, 0));
            if let Ok(log_p) = std::env::var("DOTENGRAM_HOOK_LOG") {
                if !log_p.is_empty() {
                    if let Ok(mut lf) = OpenOptions::new().create(true).append(true).open(&log_p) {
                        let _ = writeln!(
                            lf,
                            "HANDOFF_STOP agent='{}' branch='{}' dirty={} ms={:.3}",
                            h.last_agent,
                            h.branch,
                            h.dirty_files.len(),
                            now_ms() - t0
                        );
                    }
                }
            }
        }
        println!("{{}}");
        return 0;
    }

    // Event 2: `SessionStart` — inject the rolling handoff boot card once on session start / switch.
    if event == "SessionStart" {
        let Some(rh) = consume_handoff_for_session(
            &location,
            dir,
            &agent,
            session_id,
            transcript_path,
            true,
        ) else {
            println!("{{}}");
            return 0;
        };
        crate::activity::log(&crate::activity::handoff(
            "resumed",
            &rh.agent_label,
            rh.est_tokens,
        ));
        let dmode = get_display_mode();
        let mut notice = format!("\u{25CF} DotEngram \u{00B7} {}", rh.badge_summary);
        if dmode == 2 {
            for pl in &rh.preview_lines {
                notice.push_str(&format!("\n  \u{00B7} {}", format_preview_line(pl, 512)));
            }
        }
        let mut root = serde_json::Map::new();
        root.insert(
            "hookSpecificOutput".into(),
            serde_json::json!({
                "hookEventName": "SessionStart",
                "additionalContext": rh.context_block,
            }),
        );
        if dmode > 0 {
            root.insert("systemMessage".into(), notice.into());
        }
        println!("{}", serde_json::Value::Object(root));
        return 0;
    }

    let is_preinv = event == "PreInvocation";
    if is_preinv {
        let inv = obj
            .get("invocationNum")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if inv != 0 {
            println!("{{}}");
            return 0;
        }
    }

    let raw_prompt = if is_preinv {
        obj.get("lastUserInput")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| obj.get("prompt").and_then(|v| v.as_str()))
            .unwrap_or("")
    } else {
        obj.get("prompt")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                obj.get("userPrompt")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| obj.get("lastUserInput").and_then(|v| v.as_str()))
            .unwrap_or("")
    };

    let clean_prompt = extract_clean_prompt(raw_prompt);
    let original_plen = clean_prompt.len();
    if !(2..=2 * 1024 * 1024).contains(&original_plen) {
        println!("{{}}");
        return 0;
    }
    // For oversized prompts (>= MAX_PROMPT_BYTES, e.g. 50 KB–500 KB pasted logs), slice a bounded
    // head + middle + tail retrieval view so the user's question is still recalled in ~10 ms
    // while write-intent / auto-save stays strictly disabled.
    let retrieval_prompt_owned;
    let retrieval_prompt: &str = if original_plen >= MAX_PROMPT_BYTES {
        retrieval_prompt_owned = build_oversized_retrieval_excerpt(&clean_prompt);
        &retrieval_prompt_owned
    } else {
        &clean_prompt
    };
    let plen = retrieval_prompt.len();

    let (sr, san) = sanitize_text(retrieval_prompt);
    if sr.blocked {
        println!("{{}}");
        return 0;
    }

    // Check rolling handoff on first turn after an agent switch / new session within TTL.
    let handoff_opt = consume_handoff_for_session(
        &location,
        dir,
        &agent,
        session_id,
        transcript_path,
        false,
    );

    if plen < 3 && handoff_opt.is_none() {
        println!("{{}}");
        return 0;
    }

    let cart_path = &location.cart;
    let model_path = model_opt
        .filter(|p| p.is_file())
        .map(|p| p.to_path_buf())
        .or_else(find_default_model_path);

    let qf = QueryFilter::init(None, None, true).unwrap();

    // Load model ONCE and share across primary retrieval, personal retrieval, and Write-Intent
    let hook_bm = model_path
        .as_deref()
        .and_then(|mp| BertModel::load_file(mp).ok());

    let mut primary_hits: Vec<DualHit> = Vec::new();
    let mut hres = EgbSearchRes::default();
    let mut best_win = String::new();
    let mut alt_bm: Option<BertModel> = None;
    let mut alt_model_path: Option<PathBuf> = None;

    if plen >= 3 {
        if let Ok(mut cart) = Cartridge::load_file(cart_path) {
            // Resolve MDL1 embedding-space mismatch seamlessly before searching:
            // 1) Writable cartridge with existing JSONL -> auto-recompile once with the active model.
            // 2) Read-only mount / missing JSONL -> load matching installed model from ~/.dotengram/models/ if available.
            // 3) Otherwise -> fall through cleanly to lexical fast-path fallback.
            if cart.has_model_meta && cart.k_dim > 0 {
                if let Some(ref bm) = hook_bm {
                    if !cart.matches_model(bm) {
                        let recompile_src: Option<PathBuf> = if location.kind == "personal" {
                            location.source.clone().filter(|p| p.is_file())
                        } else if let Ok((source, target)) = location.writable() {
                            let eff_src = jsonl_opt.map(|p| p.to_path_buf()).unwrap_or(source);
                            if target == *cart_path && eff_src.is_file() {
                                Some(eff_src)
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        if let Some(src_jsonl) = recompile_src {
                            if compile_jsonl_preserving_model(
                                &src_jsonl,
                                cart_path,
                                model_path.as_deref(),
                            )
                            .is_ok()
                            {
                                if let Ok(reloaded) = Cartridge::load_file(cart_path) {
                                    cart = reloaded;
                                }
                            }
                        } else if let Some(mp) =
                            find_matching_installed_model(cart.model_magic, &cart.model_sha256)
                        {
                            if let Ok(matched_bm) = BertModel::load_file(&mp) {
                                alt_bm = Some(matched_bm);
                                alt_model_path = Some(mp);
                            }
                        }
                    }
                }
            }

            let search_bm = alt_bm.as_ref().or(hook_bm.as_ref());
            if let Ok((res, bw)) = cart_search_long_prompt(
                &cart,
                search_bm,
                None,
                &san,
                0,
                0,
                Some(&qf),
                8,
                true,
            ) {
                hres = res;
                best_win = bw;
                let nfloor = cart.noise.noise_floor;
                let keep1 = if hres.n == 0 {
                    0
                } else if hres.used_neural {
                    let bg_base = if cart.n_slots() < 8 {
                        (0.78 * hres.cos_bg_mean).min(0.28)
                    } else {
                        0.78 * hres.cos_bg_mean
                    };
                    let exc: Vec<f32> = hres.scores[..hres.n]
                        .iter()
                        .map(|&s| (s - bg_base).max(0.0))
                        .collect();
                    select_neural_elbow_k(&exc, DEFAULT_ELBOW_RAT, ADAPTIVE_MAX_K)
                } else {
                    select_elbow_k(
                        &hres.scores[..hres.n],
                        nfloor,
                        DEFAULT_ELBOW_RAT,
                        ADAPTIVE_MAX_K,
                    )
                };

                for idx_i in 0..keep1 {
                    let id = hres.ids[idx_i];
                    if primary_hits.len() >= MULTIHOP_MAX_OUT
                        || id < 0
                        || (id as usize) >= cart.n_slots()
                    {
                        break;
                    }
                    let tp = cart.slot_text(id as usize);
                    let (hsr, _) = sanitize_text(tp);
                    if hsr.blocked || tp.is_empty() {
                        continue;
                    }
                    primary_hits.push(DualHit {
                        sym: cart.slot_sym(id as usize).to_string(),
                        text: tp.to_string(),
                        score: hres.scores[idx_i],
                        is_personal: false,
                    });
                }
            }
        }
    }

    // Dual-layer retrieval: ALWAYS stack `~/.dotengram/me.dotengram` when present and distinct from primary.
    let personal_hits = if plen >= 3 {
        search_personal_layer(
            cart_path,
            hook_bm.as_ref(),
            model_path.as_deref(),
            &san,
            Some(&qf),
            4,
            DEFAULT_ELBOW_RAT,
            true,
            true,
        )
        .1
    } else {
        Vec::new()
    };

    let (mut merged_hits, mut tot_toks) =
        merge_dual_hits(primary_hits, personal_hits, MULTIHOP_MAX_OUT, MAX_TOKENS_HARD);

    let csyms: Vec<&str> = merged_hits.iter().map(|h| h.sym.as_str()).collect();
    let out_ptrs: Vec<&str> = merged_hits.iter().map(|h| h.text.as_str()).collect();
    let (out_conf, _) = scan_conflict_badges_fast(&csyms, &out_ptrs);

    let br = if !out_ptrs.is_empty() {
        sanitize_bundle(&out_ptrs)
    } else {
        Default::default()
    };
    if br.blocked {
        merged_hits.clear();
        tot_toks = 0;
    }

    let focus_q = if !best_win.is_empty() {
        best_win.as_str()
    } else {
        san.as_str()
    };

    let search_bm = alt_bm.as_ref().or(hook_bm.as_ref());
    let search_model_path = alt_model_path.as_deref().or(model_path.as_deref());

    // 3-Band Neural Write-Intent using already-loaded model + sibling `.wi.bin`
    // + Guarded compound-prompt span extraction (0 extra encodes on normal turns, <= 4 max).
    // Strictly skip Write-Intent on oversized prompts (>1,200 B) or raw multi-line logs/code pastes
    // so short retrieval windows inside a pasted log never trigger false nudges.
    let mut wir = WriteIntentResult::default();
    let mut save_candidate_text: Option<String> = None;
    let mut save_from_compound = false;
    let wi_eligible = original_plen <= 1200 && !is_log_or_code_prompt(&san);
    if plen >= 3 && !br.blocked && wi_eligible {
        let wi_bm = if hres.has_qvec {
            search_bm
        } else {
            hook_bm.as_ref()
        };
        let wi_mp = if hres.has_qvec {
            search_model_path
        } else {
            model_path.as_deref()
        };
        let wi_head = if wi_bm.is_some() {
            wi_mp
                .and_then(find_sibling_wi_head)
                .and_then(|wp| WriteIntentHead::load_file(&wp))
        } else {
            None
        };
        let mut wi_qbuf = [0.0f32; WI_DIM];
        let mut has_wi_qv = false;
        if let Some(ref wh) = wi_head {
            if wh.enabled
                && focus_q.len() >= 10
                && focus_q.len() <= 1200
                && !ends_with_qmark(focus_q)
            {
                if hres.has_qvec {
                    wi_qbuf = hres.qvec;
                    has_wi_qv = true;
                } else if let Some(bm) = wi_bm {
                    if let Some(qb) = encode_wi_qvec(bm, focus_q) {
                        wi_qbuf = qb;
                        has_wi_qv = true;
                    }
                }
            }
        }
        wir = write_intent_eval(
            focus_q,
            true,
            if has_wi_qv { Some(&wi_qbuf) } else { None },
            wi_head.as_ref(),
        );

        // Guarded compound-prompt span extraction (Mode A dilution rescue + Mode B prefix cleanup)
        if let (Some(wh), Some(bm)) = (wi_head.as_ref(), wi_bm) {
            if has_wi_qv && wh.enabled && wh.is_3class && plen <= 600 {
                let full_probs = wh.probs_3class(&wi_qbuf);
                if let Some(comp) =
                    evaluate_compound_wi(&clean_prompt, full_probs, wh, |span_txt| {
                        encode_wi_qvec(bm, span_txt)
                    })
                {
                    if comp.rescued {
                        wir.score = comp.span_score;
                        wir.band = WI_BAND_CLEAR;
                        wir.band_name = "clear_auto";
                        wir.nudge = 1;
                        wir.used_head = true;
                        wir.reason = "neural_3class_compound_span";
                        wir.nudge_text = Some(WI_NUDGE_TEXT);
                    }
                    save_candidate_text = Some(comp.span_text);
                    save_from_compound = true;
                }
            }
        }
        if save_candidate_text.is_none() && wir.score >= 0.80 && original_plen <= 600 {
            if let Some(stripped) = strip_oneoff_prefix_lexical(&clean_prompt) {
                save_candidate_text = Some(stripped);
                save_from_compound = true;
            }
        }
    }
    drop(alt_bm);
    drop(hook_bm);

    // 3-Band Auto-Save (>= 0.80 direct in-process save; 0.45..0.79 agent nudge)
    let auto_save_on = auto_save_enabled();
    let mut cap_out = CaptureSaveOutcome::default();
    let mut cap_vetoed = false;
    if wir.score >= 0.80 && auto_save_on && wi_eligible && original_plen <= 600 {
        let whole_prompt_safe = !save_from_compound || !compound_context_veto(&clean_prompt);
        if whole_prompt_safe {
            let text_to_save = save_candidate_text
                .as_deref()
                .unwrap_or(clean_prompt.as_str());
            if !save_from_compound
                || !sanitize_bundle(&[clean_prompt.as_str(), text_to_save]).blocked
            {
                if let Ok((source, target)) = location.writable() {
                    cap_out = hook_capture_save_inproc(
                        jsonl_opt.unwrap_or(&source),
                        &target,
                        model_path.as_deref(),
                        text_to_save,
                        wir.used_head,
                    );
                }
            }
        }
        if !cap_out.saved {
            cap_vetoed = true;
        } else if !cap_out.retired_keys.is_empty() {
            // Do not inject rules that were just superseded on this exact turn.
            merged_hits.retain(|h| !cap_out.retired_keys.iter().any(|rk| rk == &h.sym));
        }
    }
    let has_nudge = !cap_out.saved && !cap_vetoed && (wir.nudge > 0 || wir.score >= 0.45);
    let ms = now_ms() - t0;

    if let Ok(log_p) = std::env::var("DOTENGRAM_HOOK_LOG") {
        if !log_p.is_empty() {
            if let Ok(mut lf) = OpenOptions::new().create(true).append(true).open(&log_p) {
                let _ = writeln!(
                    lf,
                    "INJECT event='{}' agent='{}' handoff={} blocks={} wi={:.2} head={} saved='{}' ver={} sup={} ms={:.3}",
                    event,
                    agent,
                    if handoff_opt.is_some() { 1 } else { 0 },
                    merged_hits.len(),
                    wir.score,
                    if wir.used_head { 1 } else { 0 },
                    cap_out.key,
                    cap_out.version,
                    cap_out.superseded,
                    ms
                );
            }
        }
    }

    if merged_hits.is_empty() && !cap_out.saved && !has_nudge && handoff_opt.is_none() {
        println!("{{}}");
        return 0;
    }

    let dmode = get_display_mode();
    let save_action = if cap_out.saved {
        if cap_out.superseded > 0 && cap_out.version > 1 {
            "updated 1 memory"
        } else {
            "saved 1 memory"
        }
    } else {
        ""
    };

    let n_out = merged_hits.len();
    let status_parts = if n_out > 0 && !save_action.is_empty() {
        format!(
            "recalled {} {}, {}",
            n_out,
            if n_out == 1 { "memory" } else { "memories" },
            save_action
        )
    } else if n_out > 0 {
        format!(
            "recalled {} {}",
            n_out,
            if n_out == 1 { "memory" } else { "memories" }
        )
    } else {
        save_action.to_string()
    };

    let undo_hint = if cap_out.saved {
        " \u{00B7} undo: dotengram undo"
    } else {
        ""
    };

    let badge_line = match (&handoff_opt, !status_parts.is_empty()) {
        (Some(rh), true) => format!(
            "\u{25CF} DotEngram \u{00B7} {} \u{00B7} {} ({:.2} ms){}",
            rh.badge_summary, status_parts, ms, undo_hint
        ),
        (Some(rh), false) => format!("\u{25CF} DotEngram \u{00B7} {}", rh.badge_summary),
        (None, true) => format!(
            "\u{25CF} DotEngram \u{00B7} {} ({:.2} ms){}",
            status_parts, ms, undo_hint
        ),
        (None, false) => String::new(),
    };

    let mut ctx = String::new();
    if let Some(ref rh) = handoff_opt {
        ctx.push_str(&rh.context_block);
        crate::activity::log(&crate::activity::handoff(
            "resumed",
            &rh.agent_label,
            rh.est_tokens,
        ));
    }
    if n_out > 0 {
        if !ctx.is_empty() {
            ctx.push_str("\n\n");
        }
        ctx.push_str("[DotEngram Memory \u{2014} auto-retrieved locally]");
        for (i, hit) in merged_hits.iter().enumerate() {
            ctx.push_str("\n- ");
            if out_conf[i] {
                ctx.push_str("[\u{26A0}\u{FE0F} conflict] ");
            }
            ctx.push_str(&hit.text);
        }
    }
    if cap_out.saved {
        if !ctx.is_empty() {
            ctx.push('\n');
        }
        let target_lbl = if cap_out.routed_personal {
            "personal"
        } else {
            "project"
        };
        let verb = if cap_out.superseded > 0 {
            "updated"
        } else {
            "saved"
        };
        ctx.push_str(&format!(
            "[DotEngram: already {} this {} memory as '{}' (v{}) — do not call dotengram_remember again unless intentionally editing it.]",
            verb, target_lbl, cap_out.key, cap_out.version
        ));
    }
    if has_nudge {
        if !ctx.is_empty() {
            ctx.push('\n');
        }
        ctx.push_str(&format!(
            "[DotEngram Memory Nudge] The user may have stated a persistent decision or preference (score {:.2}). Ask the user for confirmation before saving it via dotengram_remember.",
            wir.score
        ));
    }

    if n_out > 0 {
        let keys: Vec<&str> = merged_hits.iter().map(|h| h.sym.as_str()).collect();
        crate::activity::log(&crate::activity::recalled(&keys, tot_toks, ms));
    }
    if cap_out.saved {
        let action = if cap_out.superseded > 0 {
            "updated"
        } else {
            "saved"
        };
        crate::activity::log(&crate::activity::mutation(action, &cap_out.key));
    }

    // Display modes affect only host output, never the injected context.
    let mut notice = badge_line;
    if dmode == 2 {
        if let Some(ref rh) = handoff_opt {
            for pl in &rh.preview_lines {
                notice.push_str(&format!("\n  \u{00B7} {}", format_preview_line(pl, 512)));
            }
        }
        for hit in &merged_hits {
            let prev = format_preview_line(&hit.text, 512);
            notice.push_str(&format!("\n  \u{00B7} {}", prev));
        }
        if cap_out.saved {
            notice.push_str(&format!(
                "\n  \u{00B7} {}",
                format_preview_line(&cap_out.preview_text, 512)
            ));
        }
    }

    let json_out = if is_preinv {
        let mut sm = serde_json::Map::new();
        sm.insert("systemMessage".into(), ctx.into());
        if dmode > 0 && !notice.is_empty() {
            let md = format!("> {}", notice.replace('\n', "\n> "));
            sm.insert("metadata".into(), serde_json::json!({ "user_markdown": md }));
        }
        serde_json::json!({
            "injectSteps": [{ "systemMessage": serde_json::Value::Object(sm) }]
        })
    } else {
        let mut root = serde_json::Map::new();
        if !ctx.is_empty() {
            let name = if event == "BeforeAgent" {
                "BeforeAgent"
            } else {
                "UserPromptSubmit"
            };
            root.insert(
                "hookSpecificOutput".into(),
                serde_json::json!({
                    "hookEventName": name,
                    "additionalContext": ctx,
                }),
            );
        }
        if dmode > 0 && !notice.is_empty() {
            root.insert("systemMessage".into(), notice.into());
        }
        serde_json::Value::Object(root)
    };
    println!("{}", json_out);
    0
}
