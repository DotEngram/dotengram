use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::audit::audit_auto_log;
use crate::capture::{detect_prose_cues, evaluate_ex, is_personal_preference};
use crate::cartridge::{
    compile_jsonl_preserving_model, load_jsonl_blocks, save_jsonl_blocks, Cartridge, JsonlBlock,
};
use crate::egb::BertModel;
use crate::egb1::format_egb1_query;
use crate::model_mgr::{
    find_default_model_path, find_sibling_wi_head, format_preview_line, get_display_mode,
    resolve_personal_me,
};
use crate::norm::MAX_PROMPT_BYTES;
use crate::os::{home_dir, now_epoch, now_ms};
use crate::retrieval::{
    cart_search_long_prompt, est_tokens, select_elbow_k, select_neural_elbow_k, ADAPTIVE_MAX_K,
    DEFAULT_ELBOW_RAT, MAX_TOKENS_HARD, MULTIHOP_MAX_OUT,
};
use crate::security::{sanitize_bundle, sanitize_text};
use crate::supersede::{keys_should_autosupersede, scan_conflict_badges_fast};
use crate::temporal::QueryFilter;
use crate::wi::{ends_with_qmark, write_intent_eval, WriteIntentHead, WriteIntentResult, WI_DIM};

const MAX_HOOK_STDIN_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB unbounded-safe ceiling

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
    String::from_utf8_lossy(&out).trim().to_string()
}

pub fn find_cartridge(cwd: &str, cart_opt: Option<&Path>) -> Option<PathBuf> {
    if let Some(cp) = cart_opt {
        if cp.is_file() {
            return Some(cp.to_path_buf());
        }
    }
    if let Ok(env_c) = std::env::var("ENGRAM_CARTRIDGE") {
        if !env_c.is_empty() {
            let p = PathBuf::from(&env_c);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let mut cur = if !cwd.is_empty() {
        PathBuf::from(cwd)
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    };
    for _ in 0..32 {
        let cand = cur.join(".engram").join("project.engram");
        if cand.is_file() {
            return Some(cand);
        }
        let git = cur.join(".git");
        if git.exists() {
            break;
        }
        if !cur.pop() {
            break;
        }
    }
    if let Some(h) = home_dir() {
        let me_c = h.join(".engram").join("me.engram");
        if me_c.is_file() {
            return Some(me_c);
        }
    }
    None
}

fn derive_jsonl_path(cart_path: &Path, jsonl_opt: Option<&Path>) -> PathBuf {
    if let Some(jp) = jsonl_opt {
        return jp.to_path_buf();
    }
    let is_me = cart_path.file_name().and_then(|s| s.to_str()) == Some("me.engram");
    let fname = if is_me { "me.jsonl" } else { "blocks.jsonl" };
    if let Some(p) = cart_path.parent() {
        if !p.as_os_str().is_empty() {
            return p.join(fname);
        }
    }
    PathBuf::from(fname)
}

#[derive(Default)]
struct CaptureSaveOutcome {
    saved: bool,
    key: String,
    preview_text: String,
    version: i32,
    superseded: i32,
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
    let (target_jsonl, target_cart) =
        if is_personal_preference(&dec.derived_key, &dec.clean_text) {
            if let Some((mj, mc)) = resolve_personal_me() {
                (mj, mc)
            } else {
                (jsonl_path.to_path_buf(), cart_path.to_path_buf())
            }
        } else {
            (jsonl_path.to_path_buf(), cart_path.to_path_buf())
        };

    let mut existing = load_jsonl_blocks(&target_jsonl);
    for b in &existing {
        if !b.alive {
            continue;
        }
        let br = sanitize_bundle(&[b.text.as_str(), dec.clean_text.as_str()]);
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
    for b in &mut existing {
        if !b.alive {
            continue;
        }
        if b.key == dec.derived_key || keys_should_autosupersede(&b.key, &dec.derived_key) {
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
    let mut text = dec.clean_text.clone();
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

    if !target_cart.as_os_str().is_empty() {
        let _ = compile_jsonl_preserving_model(&target_jsonl, &target_cart, model_path_opt);
    }

    out.saved = true;
    out.key = key;
    out.preview_text = format_preview_line(&text, 120);
    out.version = next_ver;
    out.superseded = superseded_cnt;
    out
}

pub fn cmd_hook(
    cart_opt: Option<&Path>,
    jsonl_opt: Option<&Path>,
    model_opt: Option<&Path>,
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
    let cwd = obj.get("cwd").and_then(|v| v.as_str()).unwrap_or("");

    let clean_prompt = extract_clean_prompt(raw_prompt);
    let plen = clean_prompt.len();
    if !(3..MAX_PROMPT_BYTES).contains(&plen) {
        println!("{{}}");
        return 0;
    }

    let Some(cart_path) = find_cartridge(cwd, cart_opt) else {
        println!("{{}}");
        return 0;
    };
    let jsonl_path = derive_jsonl_path(&cart_path, jsonl_opt);

    let model_path = model_opt
        .filter(|p| p.is_file())
        .map(|p| p.to_path_buf())
        .or_else(find_default_model_path);

    let (sr, san) = sanitize_text(&clean_prompt);
    if sr.blocked {
        println!("{{}}");
        return 0;
    }

    let Ok(cart) = Cartridge::load_file(&cart_path) else {
        println!("{{}}");
        return 0;
    };
    let qf = QueryFilter::init(None, None, true).unwrap();

    // Load model ONCE and share across retrieval + Write-Intent
    let hook_bm = model_path
        .as_deref()
        .and_then(|mp| BertModel::load_file(mp).ok());

    let (hres, best_win) = match cart_search_long_prompt(
        &cart,
        hook_bm.as_ref(),
        None,
        &san,
        0,
        0,
        Some(&qf),
        8,
        true,
    ) {
        Ok(v) => v,
        Err(_) => {
            println!("{{}}");
            return 0;
        }
    };

    let focus_q = if !best_win.is_empty() {
        best_win.as_str()
    } else {
        san.as_str()
    };
    let nfloor = cart.noise.noise_floor;

    let keep1 = if hres.n == 0 {
        0
    } else if hres.used_neural {
        let bg_base = 0.78 * hres.cos_bg_mean;
        let exc: Vec<f32> = hres.scores[..hres.n]
            .iter()
            .map(|&s| (s - bg_base).max(0.0))
            .collect();
        select_neural_elbow_k(&exc, DEFAULT_ELBOW_RAT, ADAPTIVE_MAX_K)
    } else {
        select_elbow_k(&hres.scores[..hres.n], nfloor, DEFAULT_ELBOW_RAT, ADAPTIVE_MAX_K)
    };

    let mut out_slots: Vec<usize> = Vec::new();
    let mut tot_toks = 0usize;
    for &id in &hres.ids[..keep1] {
        if out_slots.len() >= MULTIHOP_MAX_OUT || id < 0 || (id as usize) >= cart.n_slots() {
            break;
        }
        let tp = cart.slot_text(id as usize);
        let (hsr, _) = sanitize_text(tp);
        if hsr.blocked {
            continue;
        }
        let bt = est_tokens(tp);
        if !out_slots.is_empty() && tot_toks + bt > MAX_TOKENS_HARD {
            break;
        }
        out_slots.push(id as usize);
        tot_toks += bt;
    }

    let csyms: Vec<&str> = out_slots.iter().map(|&s| cart.slot_sym(s)).collect();
    let out_ptrs: Vec<&str> = out_slots.iter().map(|&s| cart.slot_text(s)).collect();
    let (out_conf, _) = scan_conflict_badges_fast(&csyms, &out_ptrs);

    let br = if !out_ptrs.is_empty() {
        sanitize_bundle(&out_ptrs)
    } else {
        Default::default()
    };
    if br.blocked {
        out_slots.clear();
        tot_toks = 0;
    }

    // 3-Band Neural Write-Intent using already-loaded model + sibling `.wi.bin`
    let mut wir = WriteIntentResult::default();
    if !br.blocked {
        let wi_head = if hook_bm.is_some() {
            model_path
                .as_deref()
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
                } else if let Some(ref bm) = hook_bm {
                    let enc_s = if bm.is_egb1() {
                        format_egb1_query(focus_q)
                    } else {
                        focus_q.to_string()
                    };
                    let (full_v, _) = bm.encode(&enc_s);
                    if full_v.len() >= WI_DIM {
                        let mut n2 = 0.0f32;
                        for d in 0..WI_DIM {
                            wi_qbuf[d] = full_v[d];
                            n2 += full_v[d] * full_v[d];
                        }
                        if full_v.len() > WI_DIM && n2 > 1e-12 {
                            let inv = 1.0f32 / n2.sqrt();
                            for v in &mut wi_qbuf {
                                *v *= inv;
                            }
                        }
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
    }
    drop(hook_bm);

    // 3-Band Auto-Save (>= 0.80 direct in-process save; 0.45..0.79 agent nudge)
    let auto_save_on = std::env::var("ENGRAM_AUTO_SAVE")
        .map(|v| v != "0")
        .unwrap_or(true);
    let mut cap_out = CaptureSaveOutcome::default();
    let mut cap_vetoed = false;
    if wir.score >= 0.80 && auto_save_on && plen <= 600 {
        cap_out = hook_capture_save_inproc(
            &jsonl_path,
            &cart_path,
            model_path.as_deref(),
            &clean_prompt,
            wir.used_head,
        );
        if !cap_out.saved {
            cap_vetoed = true;
        }
    }
    let has_nudge = !cap_out.saved && !cap_vetoed && (wir.nudge > 0 || wir.score >= 0.45);
    let ms = now_ms() - t0;

    if let Ok(log_p) = std::env::var("ENGRAM_HOOK_LOG") {
        if !log_p.is_empty() {
            if let Ok(mut lf) = OpenOptions::new().create(true).append(true).open(&log_p) {
                let _ = writeln!(
                    lf,
                    "INJECT event='{}' blocks={} wi={:.2} head={} saved='{}' ver={} sup={} ms={:.3}",
                    event,
                    out_slots.len(),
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

    if out_slots.is_empty() && !cap_out.saved && !has_nudge {
        println!("{{}}");
        return 0;
    }

    let dmode = get_display_mode();
    let save_action = if cap_out.saved {
        if cap_out.superseded > 0 && cap_out.version > 1 {
            format!(
                "updated 1 memory ({} v{} \u{2192} v{})",
                cap_out.key,
                cap_out.version - 1,
                cap_out.version
            )
        } else {
            format!("saved 1 memory ({})", cap_out.key)
        }
    } else {
        String::new()
    };

    let n_out = out_slots.len();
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
        save_action.clone()
    };

    let badge_line = if !status_parts.is_empty() {
        if n_out > 0 {
            format!(
                "\u{25CF} DotEngram \u{00B7} {} ({:.2} ms, {} tok)",
                status_parts, ms, tot_toks
            )
        } else {
            format!("\u{25CF} DotEngram \u{00B7} {} ({:.2} ms)", status_parts, ms)
        }
    } else {
        String::new()
    };

    let mut ctx = String::new();
    if n_out > 0 {
        ctx.push_str("[DotEngram Memory \u{2014} auto-retrieved locally]");
        for (i, &si) in out_slots.iter().enumerate() {
            ctx.push_str("\n- ");
            if out_conf[i] {
                ctx.push_str("[\u{26A0}\u{FE0F} conflict] ");
            }
            ctx.push_str(cart.slot_text(si));
        }
    }
    if cap_out.saved {
        if !ctx.is_empty() {
            ctx.push('\n');
        }
        if cap_out.superseded > 0 && cap_out.version > 1 {
            ctx.push_str(&format!(
                "[DotEngram Auto-Updated] Superseded memory under key `{}` (v{} \u{2192} v{}).",
                cap_out.key,
                cap_out.version - 1,
                cap_out.version
            ));
        } else {
            ctx.push_str(&format!(
                "[DotEngram Auto-Saved] Stored clear directive under key `{}`.",
                cap_out.key
            ));
        }
    }
    if has_nudge {
        if !ctx.is_empty() {
            ctx.push('\n');
        }
        ctx.push_str(&format!(
            "[DotEngram Memory Nudge] The user may have stated a persistent decision or preference (score {:.2}). Ask the user for confirmation before saving it via engram_remember.",
            wir.score
        ));
    }

    let mut exp_md = String::new();
    let mut exp_sys = String::new();
    if dmode > 0 && !badge_line.is_empty() {
        if dmode == 1 {
            if !ctx.is_empty() {
                ctx.push('\n');
            }
            ctx.push_str(&format!(
                "[Visibility: If you used, saved, or updated any memory above, end your final reply with a blank line followed by this exact muted status line: `*{}*`]",
                badge_line
            ));
        } else {
            if !ctx.is_empty() {
                ctx.push('\n');
            }
            ctx.push_str(&format!(
                "[Visibility: If you used, saved, or updated any memory above, end your final reply with a blank line followed by this exact muted status block:\n*{}*",
                badge_line
            ));
            exp_md.push_str(&format!("> **{}**", badge_line));
            exp_sys.push_str(&badge_line);
            for &si in &out_slots {
                let prev = format_preview_line(cart.slot_text(si), 76);
                let sym = cart.slot_sym(si);
                ctx.push_str("\n*  \u{00B7} ");
                exp_md.push_str("\n> - ");
                exp_sys.push_str("\n  \u{00B7} ");
                if !sym.is_empty() {
                    ctx.push_str(&format!("`{}`: ", sym));
                    exp_md.push_str(&format!("`{}`: ", sym));
                    exp_sys.push_str(&format!("{}: ", sym));
                }
                ctx.push_str(&prev);
                ctx.push('*');
                exp_md.push_str(&format!("_{}_", prev));
                exp_sys.push_str(&prev);
            }
            if cap_out.saved {
                let prev = format_preview_line(&cap_out.preview_text, 76);
                let verb = if cap_out.superseded > 0 && cap_out.version > 1 {
                    "updated"
                } else {
                    "saved"
                };
                ctx.push_str(&format!(
                    "\n*  \u{00B7} {} `{}`: {}*",
                    verb, cap_out.key, prev
                ));
                exp_md.push_str(&format!("\n> - {} `{}`: _{}_", verb, cap_out.key, prev));
                exp_sys.push_str(&format!("\n  \u{00B7} {} {}: {}", verb, cap_out.key, prev));
            }
            ctx.push(']');
        }
    }

    let json_out = if is_preinv {
        let mut sm = serde_json::Map::new();
        sm.insert("systemMessage".into(), ctx.into());
        if dmode > 0 && !badge_line.is_empty() {
            let md = if dmode == 2 && !exp_md.is_empty() {
                exp_md
            } else {
                format!("> **{}**", badge_line)
            };
            sm.insert("metadata".into(), serde_json::json!({ "user_markdown": md }));
        }
        serde_json::json!({
            "injectSteps": [{ "systemMessage": serde_json::Value::Object(sm) }]
        })
    } else {
        let mut root = serde_json::Map::new();
        root.insert(
            "hookSpecificOutput".into(),
            serde_json::json!({
                "hookEventName": "UserPromptSubmit",
                "additionalContext": ctx,
            }),
        );
        if dmode > 0 && !badge_line.is_empty() {
            let sys = if dmode == 2 && !exp_sys.is_empty() {
                exp_sys
            } else {
                badge_line
            };
            root.insert("systemMessage".into(), sys.into());
        }
        serde_json::Value::Object(root)
    };
    println!("{}", json_out);
    0
}
