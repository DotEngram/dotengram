//! Opt-in memory polishing (`dotengram polish --prompt` / `--apply` & MCP `dotengram_polish_plan`).
//!
//! Design principles:
//! - Strictly opt-in: never runs automatically and never contacts any model provider itself.
//! - Zero external CLI wrappers: builds a compact, sanitized Audit Packet (`--prompt` or MCP)
//!   and validates/applies a strict JSON patch (`--apply <patch.json|->`) locally in pure Rust.
//! - Deterministic safety guardrails before human approval:
//!     * Target existence & security sanitization (`security::sanitize_text` + `sanitize_bundle`)
//!     * Deterministic polarity-flip detection (NOT cosine alone!)
//!     * Concrete-token preservation check (commands, paths, flags, ports, numbers, emails, env vars)
//!     * Scoped coexistence merge guard (blocks/warns on merging UK+US, prod+staging, web+scripts)
//!     * Supplemental neural cosine drift hint when `engram-1` is installed
//! - Interactive approval cancels cleanly on EOF/Ctrl-D (0 disk writes), `--dry-run` writes 0 bytes,
//!   and applying records ONE atomic batch entry in `~/.dotengram/undo.json` (`dotengram undo`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::audit::audit_auto_log;
use crate::capture::lowercase_unicode_norm;
use crate::cartridge::{
    compile_jsonl_preserving_model, load_jsonl_blocks, save_jsonl_blocks, Cartridge, JsonlBlock,
    MAX_BLOCK_BYTES,
};
use crate::contradict::contradict_score_pair;
use crate::egb::BertModel;
use crate::hygiene::{build_dup_sig, dup_similarity};
use crate::model_mgr::find_default_model_path;
use crate::os::{home_dir, now_epoch, FileLock};
use crate::retrieval::cart_search_long_prompt;
use crate::security::{is_safe_key_or_slot, sanitize_bundle, sanitize_text};
use crate::supersede::{
    blocks_have_disjoint_scopes, detect_active_conflicts, text_has_neg_polarity,
};
use crate::undo::{make_preview, record_undo_batch, UndoRetired};

const MAX_POLISH_CANDIDATES: usize = 40;
const MAX_NEIGHBORS_PER_CANDIDATE: usize = 3;
const MAX_REPO_CARD_MODULES: usize = 8;

const POLISH_INSTRUCTIONS: &str = "\
Polish the candidate memory blocks into crisp, scannable standing rules for coding agents and return STRICT JSON matching the schema below.\n\
Rules:\n\
1. Rename messy `cap_*` keys to clean ASCII snake_case semantic keys (e.g. `cv_pdf_build_command`).\n\
2. Tighten verbose/conversational phrasing and strip one-off task prefixes, while keeping every rule clear and self-contained.\n\
3. PRESERVE THE ORIGINAL LANGUAGE of every memory (Romanian stays Romanian, French stays French, German stays German, Spanish stays Spanish, English stays English — do NOT translate).\n\
4. PRESERVE EXACT POLARITY (`always`/`never`/`must`/`do not`) and EVERY concrete technical detail (CLI commands, flags, file paths, ports, numbers, email addresses, env vars, scopes, and key domain nouns like `Rust`, `CV`, `pnpm`, `bun`, `uv`).\n\
5. Merge ONLY genuine duplicates stating the same rule in the same scope (`op: \"merge\"`). NEVER merge scoped coexistence pairs (e.g. UK vs US, `pnpm` for web vs `bun` for scripts, `prod` vs `staging`).\n\
6. NEVER delete memories and NEVER invent rules not present in the candidates. Use `op: \"keep\"` if a candidate is already clean.\n\
Output schema (JSON only):\n\
{\n\
  \"ops\": [\n\
    {\n\
      \"op\": \"rewrite\" | \"merge\" | \"keep\",\n\
      \"old_keys\": [\"cap_...\"],\n\
      \"new_key\": \"clean_snake_case_key\",\n\
      \"new_text\": \"Clean canonical rule in the original language.\",\n\
      \"reason\": \"Brief reason for change\"\n\
    }\n\
  ]\n\
}";

#[derive(Debug, Clone)]
pub struct PolishOp {
    pub op: String,
    pub old_keys: Vec<String>,
    pub new_key: String,
    pub new_text: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ValidatedOp {
    pub op: PolishOp,
    pub old_blocks: Vec<JsonlBlock>,
    pub warnings: Vec<String>,
    pub has_polarity_flip: bool,
    pub has_scoped_merge_risk: bool,
    pub cosine: Option<f32>,
}

fn is_candidate_block(b: &JsonlBlock, include_all: bool) -> bool {
    if !b.alive || b.text.trim().is_empty() {
        return false;
    }
    if b.key.starts_with("map_mod_") || b.key.starts_with("imp_") {
        return false;
    }
    if include_all {
        return true;
    }
    if b.source_file == "polished" || b.source_file == "mcp" {
        return false;
    }
    b.source_file == "capture-hook" || b.key.starts_with("cap_")
}

fn build_repo_card(jsonl_path: &Path, alive: &[&JsonlBlock]) -> Value {
    let repo_name = jsonl_path
        .parent()
        .and_then(|p| {
            if p.file_name().and_then(|n| n.to_str()) == Some(".dotengram") {
                p.parent()
            } else {
                Some(p)
            }
        })
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("workspace")
        .to_string();

    let mut modules: Vec<String> = Vec::new();
    for b in alive {
        if b.key.starts_with("map_mod_") && modules.len() < MAX_REPO_CARD_MODULES {
            let (sr, clean) = sanitize_text(&b.text);
            if !sr.blocked && !clean.is_empty() {
                let mut line = clean.split_whitespace().collect::<Vec<_>>().join(" ");
                if line.chars().count() > 140 {
                    line = line.chars().take(139).collect::<String>();
                    line.push('\u{2026}');
                }
                modules.push(line);
            }
        }
    }
    json!({
        "name": repo_name,
        "modules": modules,
    })
}

/// Build the compact, sanitized Audit Packet shared by CLI `--prompt` and MCP `dotengram_polish_plan`.
pub fn build_polish_plan(
    jsonl_path: &Path,
    cart_path: Option<&Path>,
    bm: Option<&BertModel>,
    model_path: Option<&Path>,
    include_all: bool,
) -> Result<Value, String> {
    if !jsonl_path.is_file() {
        return Err(format!(
            "source blocks file not found: {}",
            jsonl_path.display()
        ));
    }
    let all_blocks = load_jsonl_blocks(jsonl_path);
    let alive: Vec<&JsonlBlock> = all_blocks.iter().filter(|b| b.alive).collect();
    let repo_card = build_repo_card(jsonl_path, &alive);

    let mut candidates: Vec<&JsonlBlock> = alive
        .iter()
        .copied()
        .filter(|b| is_candidate_block(b, include_all))
        .collect();
    if candidates.len() > MAX_POLISH_CANDIDATES {
        let drop_n = candidates.len() - MAX_POLISH_CANDIDATES;
        candidates.drain(..drop_n);
    }

    let cart_loaded = cart_path
        .filter(|p| p.is_file())
        .and_then(|p| Cartridge::load_file(p).ok());

    let alive_by_key: HashMap<&str, &JsonlBlock> =
        alive.iter().map(|b| (b.key.as_str(), *b)).collect();
    let cand_keys: HashSet<&str> = candidates.iter().map(|b| b.key.as_str()).collect();

    // Pre-compute signatures for lexical neighbor fallback and near-duplicate hints
    let alive_sigs: Vec<(&JsonlBlock, crate::hygiene::DupSig)> = alive
        .iter()
        .filter(|b| !b.key.starts_with("map_mod_"))
        .map(|b| (*b, build_dup_sig(&b.text)))
        .collect();

    let mut cand_entries: Vec<Value> = Vec::with_capacity(candidates.len());
    let mut ugly_keys: Vec<String> = Vec::new();
    let mut near_dups: Vec<Value> = Vec::new();
    let mut seen_dup_pairs: HashSet<(String, String)> = HashSet::new();

    for c in &candidates {
        let (sr, clean_text) = sanitize_text(&c.text);
        if sr.blocked {
            continue;
        }
        if c.key.starts_with("cap_") {
            ugly_keys.push(c.key.clone());
        }
        let c_sig = build_dup_sig(&clean_text);

        // Top-3 read-only nearest neighbors (neural cartridge search if available, else lexical fallback)
        let mut neighbors: Vec<Value> = Vec::new();
        let mut seen_nb: HashSet<String> = HashSet::new();
        seen_nb.insert(c.key.clone());

        if let Some(ref cart) = cart_loaded {
            if let Ok((res, _)) = cart_search_long_prompt(
                cart,
                bm,
                model_path,
                &clean_text,
                0,
                0,
                None,
                MAX_NEIGHBORS_PER_CANDIDATE + 2,
                bm.is_some(),
            ) {
                for &sid in &res.ids[..res.n] {
                    if sid < 0 || (sid as usize) >= cart.n_slots() {
                        continue;
                    }
                    let skey = cart.slot_sym(sid as usize);
                    let stext = cart.slot_text(sid as usize);
                    if skey.is_empty()
                        || skey.starts_with("map_mod_")
                        || seen_nb.contains(skey)
                    {
                        continue;
                    }
                    let (nsr, nclean) = sanitize_text(stext);
                    if nsr.blocked || nclean.is_empty() {
                        continue;
                    }
                    seen_nb.insert(skey.to_string());
                    let src_f = alive_by_key
                        .get(skey)
                        .map(|b| b.source_file.as_str())
                        .unwrap_or("");
                    neighbors.push(json!({
                        "key": skey,
                        "text": nclean,
                        "source_file": src_f,
                        "read_only": !cand_keys.contains(skey),
                    }));
                    if neighbors.len() >= MAX_NEIGHBORS_PER_CANDIDATE {
                        break;
                    }
                }
            }
        }

        // Fill remaining neighbor slots via lexical similarity (handles uncompiled or high-abstain carts)
        if neighbors.len() < MAX_NEIGHBORS_PER_CANDIDATE {
            let mut scored: Vec<(f32, &JsonlBlock)> = alive_sigs
                .iter()
                .filter(|(b, _)| !seen_nb.contains(&b.key))
                .map(|(b, bsig)| {
                    let sim = dup_similarity(
                        &c_sig,
                        bsig,
                        &c.key,
                        &clean_text,
                        &b.key,
                        &b.text,
                        &c.scope_tags,
                        &b.scope_tags,
                    );
                    (sim, *b)
                })
                .filter(|(s, _)| *s >= 0.25)
                .collect();
            scored.sort_by(|a, b| b.0.total_cmp(&a.0));
            for (_, nb) in scored {
                if neighbors.len() >= MAX_NEIGHBORS_PER_CANDIDATE {
                    break;
                }
                let (nsr, nclean) = sanitize_text(&nb.text);
                if nsr.blocked || nclean.is_empty() {
                    continue;
                }
                seen_nb.insert(nb.key.clone());
                neighbors.push(json!({
                    "key": nb.key,
                    "text": nclean,
                    "source_file": nb.source_file,
                    "read_only": !cand_keys.contains(nb.key.as_str()),
                }));
            }
        }

        // Pre-computed near-duplicate hint pairs (skipping scoped coexistence pairs!)
        for (other, osig) in &alive_sigs {
            if other.key == c.key || blocks_have_disjoint_scopes(c, other) {
                continue;
            }
            let sim = dup_similarity(
                &c_sig,
                osig,
                &c.key,
                &clean_text,
                &other.key,
                &other.text,
                &c.scope_tags,
                &other.scope_tags,
            );
            if sim >= 0.45 {
                let pair = if c.key < other.key {
                    (c.key.clone(), other.key.clone())
                } else {
                    (other.key.clone(), c.key.clone())
                };
                if seen_dup_pairs.insert(pair.clone()) {
                    near_dups.push(json!({
                        "keys": [pair.0, pair.1],
                        "similarity": (sim * 100.0).round() / 100.0,
                    }));
                }
            }
        }

        cand_entries.push(json!({
            "key": c.key,
            "version": c.version,
            "text": clean_text,
            "source_file": c.source_file,
            "scope_tags": c.scope_tags,
            "neighbors": neighbors,
        }));
    }

    let active_conflicts: Vec<Value> = detect_active_conflicts(&all_blocks)
        .into_iter()
        .filter(|(a, b)| cand_keys.contains(a.as_str()) || cand_keys.contains(b.as_str()))
        .map(|(a, b)| json!([a, b]))
        .collect();

    Ok(json!({
        "cmd": "polish-plan",
        "ok": true,
        "schema_version": 1,
        "jsonl_path": jsonl_path.display().to_string(),
        "cart_path": cart_path.map(|p| p.display().to_string()).unwrap_or_default(),
        "total_active": alive.len(),
        "candidate_count": cand_entries.len(),
        "include_all": include_all,
        "repo_card": repo_card,
        "hygiene_hints": {
            "ugly_keys": ugly_keys,
            "near_duplicate_pairs": near_dups,
            "active_conflicts": active_conflicts,
        },
        "instructions": POLISH_INSTRUCTIONS,
        "candidates": cand_entries,
    }))
}

pub fn format_polish_prompt(plan: &Value) -> String {
    let packet = json!({
        "repo_card": plan["repo_card"],
        "hygiene_hints": plan["hygiene_hints"],
        "candidates": plan["candidates"],
    });
    let pretty = serde_json::to_string_pretty(&packet).unwrap_or_default();
    format!(
        "{}\n\nAudit Packet (sanitized — {} candidate memory block(s) out of {} active):\n```json\n{}\n```\n\n\
         Save the returned JSON to `patch.json`, then preview and apply safely with:\n\
         \x20 dotengram polish --apply patch.json --dry-run\n\
         \x20 dotengram polish --apply patch.json",
        POLISH_INSTRUCTIONS,
        plan["candidate_count"].as_u64().unwrap_or(0),
        plan["total_active"].as_u64().unwrap_or(0),
        pretty,
    )
}

fn strip_markdown_fences(raw: &str) -> &str {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("```") {
        let after_lang = rest.find('\n').map(|i| &rest[i + 1..]).unwrap_or(rest);
        if let Some(end) = after_lang.rfind("```") {
            return after_lang[..end].trim();
        }
        return after_lang.trim();
    }
    t
}

pub fn parse_polish_patch(raw: &str) -> Result<Vec<PolishOp>, String> {
    let body = strip_markdown_fences(raw);
    let val: Value =
        serde_json::from_str(body).map_err(|e| format!("invalid JSON patch: {e}"))?;
    let ops_arr = val
        .get("ops")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "JSON patch must contain an \"ops\" array".to_string())?;
    let mut ops = Vec::with_capacity(ops_arr.len());
    for (idx, item) in ops_arr.iter().enumerate() {
        let op = item
            .get("op")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("ops[{idx}] missing string \"op\""))?
            .to_ascii_lowercase();
        let old_keys: Vec<String> = item
            .get("old_keys")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let new_key = item
            .get("new_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let new_text = item
            .get("new_text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let reason = item
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        ops.push(PolishOp {
            op,
            old_keys,
            new_key,
            new_text,
            reason,
        });
    }
    Ok(ops)
}

/// Deterministic multilingual negation check (strictly independent of cosine similarity!).
fn has_multilingual_neg_polarity(s: &str) -> bool {
    if text_has_neg_polarity(s) {
        return true;
    }
    let low = lowercase_unicode_norm(s);
    const ML_NEG: &[&str] = &[
        "avoid ",
        "free of ",
        "without ",
        "niciodată",
        "niciodata",
        "nu modifica",
        "nu folosi",
        "nu comite",
        "nu rula",
        "nu șterge",
        "nu sterge",
        "nu atinge",
        "ne modifie jamais",
        "ne jamais ",
        "jamais ",
        "niemals ",
        "nie ",
        "keine ",
        "nicht ",
        "nunca ",
        "jamás ",
        "no uses ",
        "no modifiques ",
    ];
    ML_NEG.iter().any(|p| low.contains(p))
}

fn check_polarity_flip(old_blocks: &[JsonlBlock], new_text: &str) -> bool {
    let old_joined = old_blocks
        .iter()
        .map(|b| b.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let old_neg = has_multilingual_neg_polarity(&old_joined);
    let new_neg = has_multilingual_neg_polarity(new_text);
    if old_neg != new_neg {
        return true;
    }
    // Also catch antonym / polarity contradictions via contradict_score_pair
    for ob in old_blocks {
        let (sc, rsn) = contradict_score_pair(&ob.key, &ob.text, &ob.key, new_text, 0.0);
        if sc >= 0.72
            && matches!(
                rsn,
                "polarity_flip"
                    | "semantic_polarity_conflict"
                    | "antonym_conflict"
                    | "numeric_value_conflict"
            )
        {
            return true;
        }
    }
    false
}

/// Extract concrete technical tokens (backticked spans, paths, flags, numbers+units, emails, $VARS)
/// from original rule text so dropped commands/paths/numbers are flagged before approval.
fn extract_concrete_tokens(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_uniq = |tok: String| {
        let t = tok
            .trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | ')' | '(' | '\'' | '"'))
            .to_string();
        if t.len() >= 2 && !out.iter().any(|x| x.eq_ignore_ascii_case(&t)) {
            out.push(t);
        }
    };

    // 1. Backticked code spans (`./cv build`, `pnpm`, `eval/blind/`, `$TMPDIR`)
    let mut rest = text;
    while let Some(s) = rest.find('`') {
        let after = &rest[s + 1..];
        let Some(e) = after.find('`') else { break };
        let inner = after[..e].trim();
        if !inner.is_empty() && inner.len() <= 64 {
            push_uniq(inner.to_string());
        }
        rest = &after[e + 1..];
    }

    // 2. Whitespace-separated concrete tokens: paths, --flags, emails, $ENV, numbers/ports/units,
    //    and space-separated "<number> <unit>" pairs (e.g. "8 GB", "15 minutes", "4 spaces").
    let words: Vec<&str> = text
        .split_whitespace()
        .map(|raw_w| {
            raw_w.trim_matches(|c: char| {
                matches!(c, '`' | ',' | '.' | ';' | ':' | ')' | '(' | '\'' | '"')
            })
        })
        .collect();
    for (idx, &w) in words.iter().enumerate() {
        if w.is_empty() {
            continue;
        }
        if w.chars().all(|c| c.is_ascii_digit() || c == '.')
            && w.chars().any(|c| c.is_ascii_digit())
            && idx + 1 < words.len()
        {
            let unit = words[idx + 1].to_ascii_lowercase();
            if matches!(
                unit.as_str(),
                "gb" | "gib"
                    | "mb"
                    | "mib"
                    | "kb"
                    | "kib"
                    | "tb"
                    | "ms"
                    | "s"
                    | "sec"
                    | "secs"
                    | "second"
                    | "seconds"
                    | "min"
                    | "mins"
                    | "minute"
                    | "minutes"
                    | "hr"
                    | "hrs"
                    | "hour"
                    | "hours"
                    | "day"
                    | "days"
                    | "pt"
                    | "px"
                    | "mm"
                    | "cm"
                    | "space"
                    | "spaces"
                    | "page"
                    | "pages"
                    | "line"
                    | "lines"
                    | "token"
                    | "tokens"
                    | "tok"
            ) {
                push_uniq(format!("{} {}", w, words[idx + 1]));
                continue;
            }
        }
        if w.len() < 2 {
            continue;
        }
        let is_flag = w.starts_with("--") && w.len() >= 4;
        let is_env = w.starts_with('$') && w.len() >= 3;
        let is_email = w.contains('@') && w.contains('.');
        let is_path = w.contains('/')
            && !w.starts_with("http")
            && w.chars().any(|c| c.is_ascii_alphanumeric());
        let has_digit = w.chars().any(|c| c.is_ascii_digit());
        let is_num_or_unit = has_digit
            && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%'))
            && (w.len() >= 3 || w.chars().any(|c| c.is_ascii_alphabetic()));
        if is_flag || is_env || is_email || is_path || is_num_or_unit {
            push_uniq(w.to_string());
        }
    }
    out
}

fn find_dropped_tokens(old_blocks: &[JsonlBlock], new_text: &str) -> Vec<String> {
    let new_low = lowercase_unicode_norm(new_text);
    let mut dropped = Vec::new();
    for ob in old_blocks {
        for tok in extract_concrete_tokens(&ob.text) {
            let t_low = lowercase_unicode_norm(&tok);
            if !new_low.contains(&t_low) && !dropped.iter().any(|x: &String| x.eq_ignore_ascii_case(&tok))
            {
                dropped.push(tok);
            }
        }
    }
    dropped
}

fn dot_cos(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = (na * nb).sqrt();
    if denom > 1e-8 {
        dot / denom
    } else {
        0.0
    }
}

pub fn validate_polish_ops(
    ops: Vec<PolishOp>,
    all_blocks: &[JsonlBlock],
    bm: Option<&BertModel>,
) -> Result<(Vec<ValidatedOp>, usize), Vec<String>> {
    let alive_map: HashMap<&str, &JsonlBlock> = all_blocks
        .iter()
        .filter(|b| b.alive)
        .map(|b| (b.key.as_str(), b))
        .collect();

    let mut errors: Vec<String> = Vec::new();
    let mut validated: Vec<ValidatedOp> = Vec::new();
    let mut consumed_keys: HashSet<String> = HashSet::new();
    let mut kept_count = 0usize;

    for (idx, op) in ops.into_iter().enumerate() {
        if op.op == "keep" {
            kept_count += 1;
            continue;
        }
        if op.op != "rewrite" && op.op != "merge" {
            errors.push(format!(
                "ops[{idx}]: unsupported op '{}' (only 'rewrite', 'merge', 'keep' are allowed; deletes are forbidden)",
                op.op
            ));
            continue;
        }
        if op.op == "rewrite" && op.old_keys.len() != 1 {
            errors.push(format!(
                "ops[{idx}]: 'rewrite' requires exactly 1 entry in old_keys (got {})",
                op.old_keys.len()
            ));
            continue;
        }
        if op.op == "merge" && op.old_keys.len() < 2 {
            errors.push(format!(
                "ops[{idx}]: 'merge' requires at least 2 entries in old_keys (got {})",
                op.old_keys.len()
            ));
            continue;
        }
        if !is_safe_key_or_slot(&op.new_key) || op.new_key.starts_with("map_mod_") {
            errors.push(format!(
                "ops[{idx}]: invalid or unsafe new_key '{}'",
                op.new_key
            ));
            continue;
        }
        if op.new_text.len() < 8 || op.new_text.len() >= MAX_BLOCK_BYTES {
            errors.push(format!(
                "ops[{idx}]: new_text length {} out of bounds (8..{})",
                op.new_text.len(),
                MAX_BLOCK_BYTES
            ));
            continue;
        }

        let (sr, clean_text) = sanitize_text(&op.new_text);
        if sr.blocked {
            errors.push(format!(
                "ops[{idx}]: blocked by security sanitizer ({})",
                sr.reason
            ));
            continue;
        }

        let mut old_blocks: Vec<JsonlBlock> = Vec::with_capacity(op.old_keys.len());
        let mut op_err = false;
        for ok in &op.old_keys {
            if ok.starts_with("map_mod_") {
                errors.push(format!(
                    "ops[{idx}]: cannot rewrite auto-mapped repo block '{ok}'"
                ));
                op_err = true;
                continue;
            }
            if !consumed_keys.insert(ok.clone()) {
                errors.push(format!(
                    "ops[{idx}]: old_key '{ok}' referenced more than once in the same patch"
                ));
                op_err = true;
                continue;
            }
            match alive_map.get(ok.as_str()) {
                Some(b) => old_blocks.push((*b).clone()),
                None => {
                    errors.push(format!(
                        "ops[{idx}]: old_key '{ok}' does not match any active block"
                    ));
                    op_err = true;
                }
            }
        }
        if op_err {
            continue;
        }

        // Cross-rule security check against surviving neighbors
        let mut bundle_blocked = false;
        for other in all_blocks.iter().rev().take(32) {
            if !other.alive || op.old_keys.iter().any(|k| k == &other.key) {
                continue;
            }
            let br = sanitize_bundle(&[other.text.as_str(), clean_text.as_str()]);
            if br.blocked {
                errors.push(format!(
                    "ops[{idx}]: blocked by split-rule security guard ({})",
                    br.reason
                ));
                bundle_blocked = true;
                break;
            }
        }
        if bundle_blocked {
            continue;
        }

        // Deterministic safety warnings
        let mut warnings: Vec<String> = Vec::new();
        let has_polarity_flip = check_polarity_flip(&old_blocks, &clean_text);
        if has_polarity_flip {
            warnings.push(
                "POLARITY_FLIP: negation or rule polarity changed between old and new text — inspect carefully!"
                    .to_string(),
            );
        }

        let dropped = find_dropped_tokens(&old_blocks, &clean_text);
        if !dropped.is_empty() {
            warnings.push(format!(
                "DROPPED_TOKEN: concrete token(s) missing from rewrite: {}",
                dropped.join(", ")
            ));
        }

        let mut has_scoped_merge_risk = false;
        if op.op == "merge" {
            for i in 0..old_blocks.len() {
                for j in (i + 1)..old_blocks.len() {
                    if blocks_have_disjoint_scopes(&old_blocks[i], &old_blocks[j]) {
                        has_scoped_merge_risk = true;
                        warnings.push(format!(
                            "SCOPED_MERGE_RISK: '{}' and '{}' appear to cover different scopes/qualifiers — do not merge coexisting rules!",
                            old_blocks[i].key, old_blocks[j].key
                        ));
                    }
                }
            }
        }

        // Supplemental neural cosine drift hint (informational only)
        let cosine = bm.map(|m| {
            let old_joined = old_blocks
                .iter()
                .map(|b| b.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            let (vo, _) = m.encode(&old_joined);
            let (vn, _) = m.encode(&clean_text);
            dot_cos(&vo, &vn)
        });
        if let Some(c) = cosine {
            if c < 0.70 {
                warnings.push(format!(
                    "LOW_SIMILARITY: embedding cosine shifted to {c:.2} (< 0.70) — verify meaning is intact"
                ));
            }
        }

        let mut clean_op = op;
        clean_op.new_text = clean_text;
        validated.push(ValidatedOp {
            op: clean_op,
            old_blocks,
            warnings,
            has_polarity_flip,
            has_scoped_merge_risk,
            cosine,
        });
    }

    if !errors.is_empty() {
        Err(errors)
    } else {
        Ok((validated, kept_count))
    }
}

fn print_diff_op(idx: usize, total: usize, v: &ValidatedOp) {
    let icon = if v.op.op == "merge" { "\u{21C4}" } else { "~" };
    let cos_tag = v
        .cosine
        .map(|c| format!("  (cos={c:.2})"))
        .unwrap_or_default();
    println!(
        "[{}/{}] {} {}  {} -> {}{}",
        idx + 1,
        total,
        icon,
        v.op.op,
        v.op.old_keys.join(" + "),
        v.op.new_key,
        cos_tag
    );
    for ob in &v.old_blocks {
        println!("  - [{}] {}", ob.key, ob.text);
    }
    println!("  + [{}] {}", v.op.new_key, v.op.new_text);
    if !v.op.reason.is_empty() {
        println!("    reason: {}", v.op.reason);
    }
    for w in &v.warnings {
        println!("    [!] {w}");
    }
    println!();
}

fn resolve_polish_target(
    repo_dir: &Path,
    personal: bool,
    cart_opt: Option<&Path>,
    jsonl_opt: Option<&Path>,
) -> Result<(PathBuf, Option<PathBuf>), String> {
    if personal {
        let Some(home) = home_dir() else {
            return Err("could not determine home directory".to_string());
        };
        let base = home.join(".dotengram");
        let me_c = {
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
        return Ok((base.join("me.jsonl"), Some(me_c)));
    }
    if let Some(j) = jsonl_opt {
        return Ok((j.to_path_buf(), cart_opt.map(Path::to_path_buf)));
    }
    let loc = crate::discovery::resolve(repo_dir, cart_opt).map_err(|e| e.to_string())?;
    let (src, cart) = loc.writable().map_err(|e| e.to_string())?;
    Ok((src, Some(cart)))
}

fn read_stdin_line_strict() -> Option<String> {
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None, // EOF / Ctrl-D MUST cancel (never approve!)
        Ok(_) => Some(line.trim().to_ascii_lowercase()),
    }
}

pub fn cmd_polish(args: &[String]) -> i32 {
    let mut dir = ".";
    let mut apply_path: Option<&str> = None;
    let mut include_all = false;
    let mut personal = false;
    let mut cart_p: Option<&str> = None;
    let mut jsonl_p: Option<&str> = None;
    let mut dry_run = false;
    let mut yes = false;
    let mut allow_polarity_flip = false;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "Usage:\n\
                     \x20 dotengram polish [repo_dir] --prompt [--all] [--personal] [--json]\n\
                     \x20 dotengram polish [repo_dir] --apply <patch.json|-> [--dry-run] [--yes] [--allow-polarity-flip] [--json]\n\n\
                     Opt-in memory cleanup: builds a compact sanitized Audit Packet (--prompt)\n\
                     or validates and applies a JSON polish patch (--apply) with diff, polarity/token\n\
                     checks, human approval, and 1-step rollback via 'dotengram undo'."
                );
                return 0;
            }
            "--prompt" => {
                i += 1;
            }
            "--apply" if i + 1 < args.len() => {
                apply_path = Some(&args[i + 1]);
                i += 2;
            }
            "--all" => {
                include_all = true;
                i += 1;
            }
            "--personal" => {
                personal = true;
                i += 1;
            }
            "--dir" | "--repo" if i + 1 < args.len() => {
                dir = &args[i + 1];
                i += 2;
            }
            "--cart" if i + 1 < args.len() => {
                cart_p = Some(&args[i + 1]);
                i += 2;
            }
            "--jsonl" if i + 1 < args.len() => {
                jsonl_p = Some(&args[i + 1]);
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--yes" | "-y" => {
                yes = true;
                i += 1;
            }
            "--allow-polarity-flip" => {
                allow_polarity_flip = true;
                i += 1;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            a if !a.starts_with('-') => {
                dir = a;
                i += 1;
            }
            other => {
                eprintln!("polish: unknown option '{other}' (run 'dotengram polish --help')");
                return 2;
            }
        }
    }

    let (jsonl_path, cart_path) = match resolve_polish_target(
        Path::new(dir),
        personal,
        cart_p.map(Path::new),
        jsonl_p.map(Path::new),
    ) {
        Ok(p) => p,
        Err(e) => {
            if json_mode {
                println!("{}", json!({"cmd": "polish", "ok": false, "error": e}));
            } else {
                eprintln!("polish: {e}");
            }
            return 1;
        }
    };

    let model_path = find_default_model_path();
    let bm = model_path
        .as_deref()
        .and_then(|p| BertModel::load_file(p).ok());

    if let Some(patch_src) = apply_path {
        let raw_patch = if patch_src == "-" {
            let mut s = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut s) {
                eprintln!("polish: failed reading patch from stdin: {e}");
                return 1;
            }
            s
        } else {
            match fs::read_to_string(patch_src) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("polish: cannot read patch file '{patch_src}': {e}");
                    return 1;
                }
            }
        };

        let ops = match parse_polish_patch(&raw_patch) {
            Ok(o) => o,
            Err(e) => {
                if json_mode {
                    println!("{}", json!({"cmd": "polish", "ok": false, "error": e}));
                } else {
                    eprintln!("polish: {e}");
                }
                return 2;
            }
        };

        let all_blocks = load_jsonl_blocks(&jsonl_path);
        let (validated, kept_count) = match validate_polish_ops(ops, &all_blocks, bm.as_ref()) {
            Ok(v) => v,
            Err(errs) => {
                if json_mode {
                    println!(
                        "{}",
                        json!({"cmd": "polish", "ok": false, "validation_errors": errs})
                    );
                } else {
                    eprintln!("polish: patch rejected due to validation error(s):");
                    for e in &errs {
                        eprintln!("  - {e}");
                    }
                }
                return 2;
            }
        };

        if validated.is_empty() {
            let msg = format!("No changes to apply ({kept_count} block(s) kept as-is).");
            if json_mode {
                println!(
                    "{}",
                    json!({"cmd": "polish", "ok": true, "applied": 0, "kept": kept_count, "dry_run": dry_run, "message": msg})
                );
            } else {
                println!("{msg}");
            }
            return 0;
        }

        let any_high_risk = validated
            .iter()
            .any(|v| v.has_polarity_flip || v.has_scoped_merge_risk);

        if !json_mode {
            println!(
                "DotEngram polish — {} proposed change(s) on {}\n",
                validated.len(),
                jsonl_path.display()
            );
            for (idx, v) in validated.iter().enumerate() {
                print_diff_op(idx, validated.len(), v);
            }
        }

        if dry_run {
            let ops_json: Vec<Value> = validated
                .iter()
                .map(|v| {
                    json!({
                        "op": v.op.op,
                        "old_keys": v.op.old_keys,
                        "new_key": v.op.new_key,
                        "new_text": v.op.new_text,
                        "reason": v.op.reason,
                        "warnings": v.warnings,
                        "has_polarity_flip": v.has_polarity_flip,
                        "has_scoped_merge_risk": v.has_scoped_merge_risk,
                        "cosine": v.cosine,
                    })
                })
                .collect();
            if json_mode {
                println!(
                    "{}",
                    json!({
                        "cmd": "polish",
                        "ok": true,
                        "dry_run": true,
                        "applied": 0,
                        "proposed": ops_json.len(),
                        "kept": kept_count,
                        "has_high_risk_warning": any_high_risk,
                        "ops": ops_json,
                    })
                );
            } else {
                println!("[DRY-RUN] 0 files written.");
            }
            return 0;
        }

        if yes && any_high_risk && !allow_polarity_flip {
            let msg = "Refusing --yes auto-apply because patch contains POLARITY_FLIP or SCOPED_MERGE_RISK warning(s). Review interactively without --yes (or pass --allow-polarity-flip if intentional).";
            if json_mode {
                println!(
                    "{}",
                    json!({"cmd": "polish", "ok": false, "applied": 0, "error": "high_risk_warning", "message": msg})
                );
            } else {
                eprintln!("polish: {msg}");
            }
            return 2;
        }

        // Interactive approval when `--yes` is not specified (EOF / Ctrl-D MUST cancel with 0 writes!)
        let approved: Vec<ValidatedOp> = if yes {
            validated
        } else {
            if patch_src == "-" {
                eprintln!(
                    "polish: reading patch from stdin requires --yes or --dry-run (pass a file path for interactive approval)"
                );
                return 2;
            }
            print!(
                "Apply {} change(s)? [y] apply all   [i] review one-by-one   [n] cancel: ",
                validated.len()
            );
            let _ = io::stdout().flush();
            let Some(ans) = read_stdin_line_strict() else {
                println!("\nCancelled (EOF). 0 files written.");
                return 0;
            };
            match ans.as_str() {
                "y" | "yes" => validated,
                "i" | "interactive" => {
                    let mut chosen = Vec::new();
                    for (idx, v) in validated.into_iter().enumerate() {
                        print!(
                            "Apply [{idx_n}] {} ({} -> {})? [y/n]: ",
                            v.op.op,
                            v.op.old_keys.join(" + "),
                            v.op.new_key,
                            idx_n = idx + 1
                        );
                        let _ = io::stdout().flush();
                        match read_stdin_line_strict().as_deref() {
                            Some("y" | "yes") => chosen.push(v),
                            Some("n" | "no" | "") => {}
                            None => {
                                println!("\nCancelled (EOF).");
                                break;
                            }
                            _ => {}
                        }
                    }
                    chosen
                }
                _ => {
                    println!("Cancelled. 0 files written.");
                    return 0;
                }
            }
        };

        if approved.is_empty() {
            if json_mode {
                println!(
                    "{}",
                    json!({"cmd": "polish", "ok": true, "applied": 0, "message": "Cancelled. 0 files written."})
                );
            } else {
                println!("No changes approved. 0 files written.");
            }
            return 0;
        }

        // Ordered locks: jsonl.wlock -> jsonl.lock -> cart.wlock
        let j_wlock_p = PathBuf::from(format!("{}.wlock", jsonl_path.display()));
        let j_lock_p = PathBuf::from(format!("{}.lock", jsonl_path.display()));
        let _j_wlock = FileLock::open(&j_wlock_p, true, false).ok();
        let _j_lock = FileLock::open(&j_lock_p, true, false).ok();
        let _c_wlock = cart_path.as_ref().and_then(|cp| {
            let c_wlock_p = PathBuf::from(format!("{}.wlock", cp.display()));
            FileLock::open(&c_wlock_p, true, false).ok()
        });

        let mut arr = load_jsonl_blocks(&jsonl_path);
        let now_ep = now_epoch();
        let mut added_undo: Vec<UndoRetired> = Vec::with_capacity(approved.len());
        let mut retired_undo: Vec<UndoRetired> = Vec::new();
        let mut applied_ops = 0usize;

        for v in &approved {
            let mut mv = 0i32;
            let mut inherited_scope = String::new();
            let mut inherited_vf = 0i64;
            let mut inherited_vu = 0i64;
            let mut first_meta = true;
            let mut retired_here = 0usize;

            for b in &mut arr {
                if !b.alive {
                    continue;
                }
                if v.op.old_keys.iter().any(|k| k == &b.key) || b.key == v.op.new_key {
                    if b.version > mv {
                        mv = b.version;
                    }
                    if first_meta {
                        inherited_scope = b.scope_tags.clone();
                        inherited_vf = b.valid_from_epoch;
                        inherited_vu = b.valid_until_epoch;
                        first_meta = false;
                    } else {
                        if b.scope_tags != inherited_scope {
                            inherited_scope.clear();
                        }
                        if b.valid_from_epoch != inherited_vf {
                            inherited_vf = 0;
                        }
                        if b.valid_until_epoch != inherited_vu {
                            inherited_vu = 0;
                        }
                    }
                    retired_undo.push(UndoRetired {
                        key: b.key.clone(),
                        version: b.version,
                        preview: make_preview(&b.text),
                    });
                    b.alive = false;
                    retired_here += 1;
                }
            }
            if retired_here == 0 {
                continue;
            }
            let new_ver = mv + 1;
            arr.push(JsonlBlock {
                key: v.op.new_key.clone(),
                text: v.op.new_text.clone(),
                scope_tags: inherited_scope,
                valid_from_epoch: inherited_vf,
                valid_until_epoch: inherited_vu,
                created_epoch: now_ep,
                alive: true,
                version: new_ver,
                source_file: "polished".to_string(),
                ..Default::default()
            });
            added_undo.push(UndoRetired {
                key: v.op.new_key.clone(),
                version: new_ver,
                preview: make_preview(&v.op.new_text),
            });
            applied_ops += 1;
        }

        if applied_ops == 0 {
            let msg = "No matching active blocks remained to polish.";
            if json_mode {
                println!("{}", json!({"cmd": "polish", "ok": true, "applied": 0, "message": msg}));
            } else {
                println!("{msg}");
            }
            return 0;
        }

        if let Err(e) = save_jsonl_blocks(&jsonl_path, &arr) {
            eprintln!("polish: write failed on {}: {e}", jsonl_path.display());
            return 1;
        }
        let mut recompiled = false;
        if let Some(ref cp) = cart_path {
            if let Err(e) = compile_jsonl_preserving_model(&jsonl_path, cp, model_path.as_deref()) {
                eprintln!("polish: recompile failed on {}: {e}", cp.display());
                return 1;
            }
            recompiled = true;
        }

        let replaced_n = retired_undo.len();
        record_undo_batch(&jsonl_path, cart_path.as_deref(), added_undo, retired_undo);
        audit_auto_log(
            &jsonl_path,
            "polish",
            &jsonl_path.display().to_string(),
            &format!("applied={applied_ops},replaced={replaced_n}"),
        );
        crate::activity::log(&crate::activity::mutation("polished", "batch"));

        if json_mode {
            println!(
                "{}",
                json!({
                    "cmd": "polish",
                    "ok": true,
                    "applied": applied_ops,
                    "replaced": replaced_n,
                    "kept": kept_count,
                    "recompiled_cart": recompiled,
                    "undo_hint": "dotengram undo",
                })
            );
        } else {
            println!(
                "Applied {applied_ops} polish change(s) ({replaced_n} block(s) replaced). Undo anytime with: dotengram undo"
            );
        }
        return 0;
    }

    // --prompt mode (default)
    let plan = match build_polish_plan(
        &jsonl_path,
        cart_path.as_deref(),
        bm.as_ref(),
        model_path.as_deref(),
        include_all,
    ) {
        Ok(p) => p,
        Err(e) => {
            if json_mode {
                println!("{}", json!({"cmd": "polish", "ok": false, "error": e}));
            } else {
                eprintln!("polish: {e}");
            }
            return 1;
        }
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&plan).unwrap_or_default());
    } else if plan["candidate_count"].as_u64().unwrap_or(0) == 0 {
        println!(
            "All memories look clean ({} active) — nothing to polish. Use 'dotengram polish --prompt --all' to review all non-imported rules.",
            plan["total_active"].as_u64().unwrap_or(0)
        );
    } else {
        println!("{}", format_polish_prompt(&plan));
    }
    0
}
