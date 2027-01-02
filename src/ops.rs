use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use crate::audit::{
    audit_auto_log, audit_verify_file, ed25519_derive_pk, ed25519_random_seed,
    ed25519_read_hex_file, ed25519_sign, ed25519_verify, ed25519_write_hex_file,
};
use crate::capture::{detect_prose_cues, evaluate_ex, is_personal_preference};
use crate::cartridge::{
    compile_jsonl_internal, compile_jsonl_preserving_model, load_jsonl_blocks, save_jsonl_blocks,
    Cartridge, JsonlBlock, MAX_BLOCK_BYTES,
};
use crate::contradict::{find_potential_conflicts, CONFLICT_BADGE_UTF8};
use crate::docbin::{extract_docx_paragraphs, extract_ipynb_lines, extract_pdf_lines};
use crate::egb::BertModel;
use crate::hash::{sha256_file_hex, sha256_hex, to_hex_lower};
use crate::hygiene::{
    build_dup_sig, derive_archive_path, derive_usage_path, dup_similarity, has_dead_code_ref,
    hygiene_is_immune, usage_lookup_mem, usage_rule_hash,
};
use crate::model_mgr::{find_default_model_path, resolve_personal_me};
use crate::norm::norm_extract;
use crate::os::{gen_publish, now_epoch, now_ms, peak_rss_mib, write_atomic_durable, FileLock};
use crate::security::{is_safe_key_or_slot, sanitize_bundle, sanitize_text};
use crate::supersede::keys_should_autosupersede;
use crate::temporal::{
    format_epoch_utc_iso, intervals_are_disjoint, normalize_scope_tags, parse_time_utc, QueryFilter,
};
use crate::wi::{write_intent_eval, WriteIntentHead, WI_DIM};

// =========================================================================
// init & setup
// =========================================================================

pub fn cmd_init(root_dir: &Path) -> i32 {
    let edir = root_dir.join(".dotengram");
    if let Err(e) = fs::create_dir_all(&edir) {
        eprintln!("init: mkdir {}: {}", edir.display(), e);
        return 1;
    }
    let gi = edir.join(".gitignore");
    let gi_body = "# Compiled local caches & telemetry (git-commit blocks.jsonl only!)\n*.dotengram\n*.engram\n*.kvc\n*.bin\n*.head\n*.lease\n*.lock\nusage.bin\narchive.jsonl\nhandoff.json\n";
    if write_atomic_durable(&gi, gi_body.as_bytes()).is_err() {
        return 1;
    }
    let bp = edir.join("blocks.jsonl");
    if !bp.exists() {
        let _ = write_atomic_durable(&bp, b"");
    }
    audit_auto_log(&bp, "init", &root_dir.display().to_string(), "initialized");
    println!(
        "{}",
        serde_json::json!({
            "cmd": "init",
            "dir": root_dir.display().to_string(),
            "engram_dir": edir.display().to_string(),
            "ok": true
        })
    );
    0
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_u = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_u = false;
        } else if !prev_u {
            out.push('_');
            prev_u = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "root".to_string()
    } else {
        out.chars().take(60).collect()
    }
}

fn is_contained_regular_file(root_canon: &Path, path: &Path) -> bool {
    if fs::symlink_metadata(path).is_err() {
        return false;
    }
    let Ok(canon) = path.canonicalize() else {
        return false;
    };
    canon.is_file() && canon.starts_with(root_canon)
}

fn discover_repo_modules(repo_dir: &Path) -> Vec<(String, String, Vec<String>)> {
    let mut by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, depth: usize, out: &mut BTreeMap<String, Vec<String>>) {
        if depth > 4 || out.len() >= 64 {
            return;
        }
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if (name.starts_with('.') && name != ".agents")
                || matches!(
                    name,
                    "target"
                        | "node_modules"
                        | "dist"
                        | "build"
                        | "__pycache__"
                        | ".git"
                        | ".dotengram"
                        | "venv"
                        | ".venv"
                        | "revisions"
                )
            {
                continue;
            }
            if ft.is_dir() {
                walk(base, &p, depth + 1, out);
            } else if ft.is_file() {
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                let is_known_ext = matches!(
                    ext,
                    "rs" | "c"
                        | "h"
                        | "py"
                        | "ts"
                        | "tsx"
                        | "js"
                        | "jsx"
                        | "go"
                        | "java"
                        | "md"
                        | "toml"
                        | "yaml"
                        | "yml"
                        | "sh"
                        | "tex"
                        | "cls"
                        | "sty"
                        | "bib"
                        | "json"
                        | "sql"
                        | "rb"
                        | "php"
                        | "swift"
                        | "kt"
                ) && !matches!(name, "package-lock.json" | "pnpm-lock.yaml" | "Cargo.lock");
                let is_exec_script = ext.is_empty() && {
                    if matches!(name, "Makefile" | "Dockerfile" | "Justfile" | "Procfile") {
                        true
                    } else {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            fs::metadata(&p)
                                .map(|m| m.len() <= 262_144 && (m.permissions().mode() & 0o111) != 0)
                                .unwrap_or(false)
                        }
                        #[cfg(not(unix))]
                        {
                            false
                        }
                    }
                };
                if is_known_ext || is_exec_script {
                    let rel = cur
                        .strip_prefix(base)
                        .ok()
                        .and_then(|r| r.to_str())
                        .unwrap_or(".");
                    let rel_dir = if rel.is_empty() { "." } else { rel }.to_string();
                    out.entry(rel_dir).or_default().push(name.to_string());
                }
            }
        }
    }
    walk(repo_dir, repo_dir, 0, &mut by_dir);
    let mut mods = Vec::new();
    for (dir, mut files) in by_dir {
        files.sort();
        let slug = slugify(&dir);
        mods.push((slug, dir, files));
    }
    mods
}

fn strip_html_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => {
                in_tag = true;
                if !out.ends_with(' ') && !out.is_empty() {
                    out.push(' ');
                }
            }
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_section_ref(s: &str) -> Option<String> {
    let low = s.to_ascii_lowercase();
    for marker in ["section ", "sec. ", "sec ", "clause ", "article "] {
        if let Some(pos) = low.find(marker) {
            let rest = &low[pos + marker.len()..];
            let tok: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '(' || *c == ')')
                .collect();
            let clean = tok.trim_end_matches(['.', ':', ',']);
            if !clean.is_empty() && clean.chars().any(|c| c.is_ascii_digit()) {
                return Some(format!("section_{}", clean));
            }
        }
    }
    None
}

fn is_amendment_text(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("replaces ")
        || low.contains("supersedes ")
        || low.contains("amends ")
        || low.contains("amendment ")
        || low.contains("replaces:")
}

fn is_md_hr(trimmed: &str) -> bool {
    let mut marker: Option<char> = None;
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        if matches!(ch, '-' | '*' | '_') {
            match marker {
                None => marker = Some(ch),
                Some(m) if m == ch => {}
                Some(_) => return false,
            }
            count += 1;
        } else {
            return false;
        }
    }
    count >= 3
}

fn is_md_table_sep(trimmed: &str) -> bool {
    trimmed.contains('|')
        && trimmed.contains('-')
        && trimmed
            .chars()
            .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

fn is_md_fence_delim(trimmed: &str) -> Option<char> {
    if trimmed.starts_with("```") {
        Some('`')
    } else if trimmed.starts_with("~~~") {
        Some('~')
    } else {
        None
    }
}

fn parse_md_heading(trimmed: &str) -> Option<&str> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    Some(rest.trim().trim_end_matches('#').trim())
}

fn strip_md_list_marker(trimmed: &str) -> Option<&str> {
    for pfx in ["- ", "* ", "+ "] {
        if let Some(rest) = trimmed.strip_prefix(pfx) {
            return Some(rest.trim());
        }
    }
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if (1..=3).contains(&digits) {
        let rest = &trimmed[digits..];
        if let Some(after) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
            return Some(after.trim());
        }
    }
    None
}

pub fn import_markdown_or_text_file(
    path: &Path,
    rel_src: &str,
    vf_ep: i64,
    vu_ep: i64,
    scope_opt: Option<&str>,
) -> (Vec<JsonlBlock>, usize) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (Vec::new(), 0);
    };
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut out = Vec::new();
    let mut rejected = 0usize;
    let base_slug = slugify(rel_src);
    let mut def_vf = vf_ep;
    let mut def_vu = vu_ep;
    let mut norm_def_sc = scope_opt
        .map(|s| normalize_scope_tags(s).0)
        .unwrap_or_default();

    // Parse optional YAML frontmatter (--- ... ---)
    let mut body_start = 0usize;
    let lines: Vec<&str> = raw.lines().collect();
    if lines.first().map(|l| l.trim()) == Some("---") {
        for (i, ln) in lines.iter().enumerate().skip(1).take(64) {
            let t = ln.trim();
            if t == "---" {
                body_start = i + 1;
                break;
            }
            if let Some((k, v)) = t.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim().trim_matches(['"', '\'']);
                if kl == "scope" || kl == "scope_tags" {
                    let ns = normalize_scope_tags(vv).0;
                    if !ns.is_empty() {
                        norm_def_sc = if norm_def_sc.is_empty() {
                            ns
                        } else {
                            normalize_scope_tags(&format!("{},{}", norm_def_sc, ns)).0
                        };
                    }
                } else if kl == "valid_from" && def_vf == 0 {
                    if let Some(ep) = parse_time_utc(vv, 0) {
                        def_vf = ep;
                    }
                } else if kl == "valid_until" && def_vu == 0 {
                    if let Some(ep) = parse_time_utc(vv, 1) {
                        def_vu = ep;
                    }
                }
            }
        }
    }

    let mut cur_heading = String::new();
    let mut idx = 0usize;

    // CSV format handling
    if ext == "csv" && lines.len() >= 2 {
        let headers: Vec<String> = lines[0]
            .split(',')
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        for row in lines.iter().skip(1) {
            if row.trim().is_empty() {
                continue;
            }
            let cols: Vec<&str> = row.split(',').map(|c| c.trim()).collect();
            let mut parts = Vec::new();
            let mut r_sc = norm_def_sc.clone();
            let mut r_vf = def_vf;
            let mut r_vu = def_vu;
            for (ci, val) in cols.iter().enumerate() {
                let h = headers.get(ci).map(|s| s.as_str()).unwrap_or("");
                if h == "scope" || h == "scope_tags" {
                    let ns = normalize_scope_tags(val).0;
                    if !ns.is_empty() {
                        r_sc = ns;
                    }
                } else if h == "valid_from" {
                    if let Some(ep) = parse_time_utc(val, 0) {
                        r_vf = ep;
                    }
                } else if h == "valid_until" {
                    if let Some(ep) = parse_time_utc(val, 1) {
                        r_vu = ep;
                    }
                } else if !val.is_empty() {
                    parts.push(if h.is_empty() {
                        (*val).to_string()
                    } else {
                        format!("{}: {}", h, val)
                    });
                }
            }
            let full = parts.join(" | ");
            if full.len() < 8 {
                continue;
            }
            let (sr, clean) = sanitize_text(&full);
            if sr.blocked || clean.is_empty() {
                rejected += 1;
                continue;
            }
            idx += 1;
            let key = format!("imp_{}_{}", base_slug, idx);
            out.push(JsonlBlock {
                key: key.chars().take(90).collect(),
                source_file: rel_src.to_string(),
                text: clean.chars().take(2040).collect(),
                scope_tags: r_sc,
                valid_from_epoch: r_vf,
                valid_until_epoch: r_vu,
                created_epoch: now_epoch(),
                alive: true,
                version: 1,
                ..Default::default()
            });
        }
        return (out, rejected);
    }

    let mut emit_one = |body: &str, heading: &str| {
        if body.len() < 12 {
            return;
        }
        let full = if heading.is_empty() {
            body.to_string()
        } else {
            format!("[{}] {}", heading, body)
        };
        let (sr, clean) = sanitize_text(&full);
        if sr.blocked || clean.is_empty() {
            rejected += 1;
            return;
        }
        idx += 1;
        let cues = detect_prose_cues(&clean);
        let eff_vf = if cues.valid_from_epoch > 0 {
            cues.valid_from_epoch
        } else {
            def_vf
        };
        let eff_vu = if cues.valid_until_epoch > 0 {
            cues.valid_until_epoch
        } else {
            def_vu
        };
        let eff_sc = if !cues.scope_tags.is_empty() {
            if norm_def_sc.is_empty() {
                cues.scope_tags
            } else {
                normalize_scope_tags(&format!("{},{}", norm_def_sc, cues.scope_tags)).0
            }
        } else {
            norm_def_sc.clone()
        };
        let key = format!("imp_{}_{}", base_slug, idx);
        out.push(JsonlBlock {
            key: key.chars().take(90).collect(),
            source_file: rel_src.to_string(),
            text: clean.chars().take(2040).collect(),
            scope_tags: eff_sc,
            valid_from_epoch: eff_vf,
            valid_until_epoch: eff_vu,
            created_epoch: now_epoch(),
            alive: true,
            version: 1,
            ..Default::default()
        });
    };

    let mut emit_block = |body_raw: &str, heading: &str| {
        let body = body_raw.trim();
        if body.len() < 12 {
            return;
        }
        // Split overly dense multi-sentence mega-paragraphs (> 420 chars, not table rows)
        // cleanly on sentence boundaries (~300–360 chars each) so distinct sub-rules get
        // sharper embeddings without ever splitting normal paragraphs or mid-sentence text.
        if body.len() > 420 && !body.contains(" | ") {
            let mut sents: Vec<&str> = Vec::new();
            let mut start = 0usize;
            let bytes = body.as_bytes();
            let mut i = 0usize;
            while i + 1 < bytes.len() {
                if matches!(bytes[i], b'.' | b'!' | b'?') && bytes[i + 1] == b' ' {
                    let next_non_ws = body[i + 1..].trim_start();
                    if next_non_ws
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_uppercase() || c == '`' || c == '"' || c == '\u{201C}')
                    {
                        let piece = body[start..=i].trim();
                        if !piece.is_empty() {
                            sents.push(piece);
                        }
                        start = i + 2;
                        while start < bytes.len() && bytes[start] == b' ' {
                            start += 1;
                        }
                        i = start;
                        continue;
                    }
                }
                i += 1;
            }
            if start < body.len() {
                let tail = body[start..].trim();
                if !tail.is_empty() {
                    sents.push(tail);
                }
            }
            if sents.len() >= 2 {
                let mut cur = String::new();
                for s in sents {
                    if !cur.is_empty() && cur.len() + s.len() + 1 > 340 {
                        emit_one(&cur, heading);
                        cur.clear();
                    }
                    if !cur.is_empty() {
                        cur.push(' ');
                    }
                    cur.push_str(s);
                }
                if !cur.is_empty() {
                    emit_one(&cur, heading);
                }
                return;
            }
        }
        emit_one(body, heading);
    };

    // HTML format handling (tag-stripped per physical line)
    if ext == "html" || ext == "htm" {
        for line in &lines[body_start..] {
            let trimmed = strip_html_tags(line.trim());
            if !trimmed.is_empty() {
                emit_block(&trimmed, &cur_heading);
            }
        }
        return (out, rejected);
    }

    // LaTeX format handling (joins wrapped lines within paragraphs / \item blocks)
    if ext == "tex" {
        const MAX_LOGICAL_CHARS: usize = 1200;
        let mut buf = String::new();
        for line in &lines[body_start..] {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('%') {
                if !buf.is_empty() {
                    emit_block(&buf, &cur_heading);
                    buf.clear();
                }
                continue;
            }
            if trimmed.starts_with("\\documentclass")
                || trimmed.starts_with("\\begin{")
                || trimmed.starts_with("\\end{")
                || trimmed.starts_with("\\usepackage")
            {
                if !buf.is_empty() {
                    emit_block(&buf, &cur_heading);
                    buf.clear();
                }
                continue;
            }
            if let Some(rest) = trimmed
                .strip_prefix("\\section{")
                .or_else(|| trimmed.strip_prefix("\\subsection{"))
                .or_else(|| trimmed.strip_prefix("\\subsubsection{"))
            {
                if !buf.is_empty() {
                    emit_block(&buf, &cur_heading);
                    buf.clear();
                }
                cur_heading = rest.trim_end_matches('}').trim().to_string();
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("\\item") {
                if !buf.is_empty() {
                    emit_block(&buf, &cur_heading);
                    buf.clear();
                }
                let item_body = rest.trim();
                if !item_body.is_empty() {
                    buf.push_str(item_body);
                }
                continue;
            }
            if !buf.is_empty() && buf.len() + trimmed.len() + 1 > MAX_LOGICAL_CHARS {
                emit_block(&buf, &cur_heading);
                buf.clear();
            }
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(trimmed);
        }
        if !buf.is_empty() {
            emit_block(&buf, &cur_heading);
        }
        return (out, rejected);
    }

    // Markdown & plain text: join hard-wrapped continuation lines into logical
    // paragraphs, list items, table rows, blockquotes, and fenced code blocks.
    const MAX_LOGICAL_CHARS: usize = 1200;
    let mut buf = String::new();
    let mut buf_is_list = false;
    let mut parent_label: Option<String> = None;
    let mut in_fence: Option<char> = None;
    let mut fence_lines: Vec<String> = Vec::new();
    let mut fence_chars = 0usize;

    let flush_buf = |buf: &mut String,
                     buf_is_list: &mut bool,
                     cur_heading: &str,
                     emit: &mut dyn FnMut(&str, &str)| {
        if !buf.is_empty() {
            emit(buf, cur_heading);
            buf.clear();
        }
        *buf_is_list = false;
    };

    for line in &lines[body_start..] {
        let trimmed = line.trim();
        let is_indented = line.starts_with(' ') || line.starts_with('\t');

        if let Some(fc) = in_fence {
            let closes = trimmed.len() >= 3 && trimmed.chars().take(3).all(|c| c == fc);
            if closes {
                in_fence = None;
                let joined = fence_lines.join("; ");
                fence_lines.clear();
                fence_chars = 0;
                if !joined.is_empty() {
                    if !buf.is_empty() && buf.len() <= 160 && buf.ends_with(':') {
                        buf.push(' ');
                        buf.push_str(&joined);
                        flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
                    } else {
                        flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
                        emit_block(&joined, &cur_heading);
                    }
                }
            } else if !trimmed.is_empty() && fence_chars < MAX_LOGICAL_CHARS {
                fence_chars += trimmed.len() + 2;
                fence_lines.push(trimmed.to_string());
            }
            continue;
        }

        if let Some(fc) = is_md_fence_delim(trimmed) {
            if !(buf.len() <= 160 && buf.ends_with(':')) {
                flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
            }
            in_fence = Some(fc);
            fence_lines.clear();
            fence_chars = 0;
            continue;
        }

        if trimmed.is_empty() {
            flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
            parent_label = None;
            continue;
        }

        if is_md_hr(trimmed) {
            flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
            parent_label = None;
            continue;
        }

        if let Some(h) = parse_md_heading(trimmed) {
            flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
            parent_label = None;
            cur_heading = h.to_string();
            continue;
        }

        if trimmed.starts_with('|') {
            flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
            parent_label = None;
            if !is_md_table_sep(trimmed) {
                let row = trimmed
                    .trim_matches('|')
                    .split('|')
                    .map(|c| c.trim())
                    .filter(|c| !c.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ");
                if !row.is_empty() {
                    emit_block(&row, &cur_heading);
                }
            }
            continue;
        }

        let (eff_line, from_quote) = if let Some(rest) = trimmed.strip_prefix('>') {
            let bq = rest.trim_start();
            if bq.is_empty() {
                flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
                parent_label = None;
                continue;
            }
            (bq, true)
        } else {
            (trimmed, false)
        };

        if let Some(item) = strip_md_list_marker(eff_line) {
            if is_indented && !from_quote && buf_is_list && buf.len() <= 120 && buf.ends_with(':') {
                parent_label = Some(buf.clone());
                buf.clear();
            } else {
                flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
                if !is_indented || from_quote {
                    parent_label = None;
                }
            }
            if let Some(ref lbl) = parent_label {
                if is_indented && !from_quote {
                    buf.push_str(lbl);
                    buf.push(' ');
                }
            }
            buf.push_str(item);
            buf_is_list = true;
            continue;
        }

        if !is_indented && !from_quote {
            parent_label = None;
        }
        if !buf.is_empty() && buf.len() + eff_line.len() + 1 > MAX_LOGICAL_CHARS {
            flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
        }
        if !buf.is_empty() {
            buf.push(' ');
        }
        buf.push_str(eff_line);
    }

    if in_fence.is_some() && !fence_lines.is_empty() {
        let joined = fence_lines.join("; ");
        if !buf.is_empty() && buf.len() <= 160 && buf.ends_with(':') {
            buf.push(' ');
            buf.push_str(&joined);
        } else {
            flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);
            emit_block(&joined, &cur_heading);
        }
    }
    flush_buf(&mut buf, &mut buf_is_list, &cur_heading, &mut emit_block);

    (out, rejected)
}

pub fn cmd_setup(root_dir: &Path, dry_run: bool, json_mode: bool, trust_existing: bool) -> i32 {
    let t0 = now_ms();
    let Ok(root_canon) = root_dir.canonicalize() else {
        let msg = format!("setup: directory not found: {}", root_dir.display());
        if json_mode {
            println!("{}", serde_json::json!({"cmd": "setup", "ok": false, "error": msg}));
        } else {
            eprintln!("{msg}");
        }
        return 1;
    };
    let edir = root_dir.join(".dotengram");
    let jpath = edir.join("blocks.jsonl");
    let cpath = edir.join("project.dotengram");
    let legacy_cpath = edir.join("project.engram");
    let gipath = edir.join(".gitignore");
    let hpath = edir.join("agent_hooks.json");

    // Never follow an escaping `.dotengram` directory symlink.
    if let Ok(em) = fs::symlink_metadata(&edir) {
        if em.file_type().is_symlink() {
            let escaped = edir
                .canonicalize()
                .map(|c| !c.starts_with(&root_canon))
                .unwrap_or(true);
            if escaped {
                let msg = format!(
                    "setup: refusing symlinked .dotengram directory escaping {}",
                    root_dir.display()
                );
                if json_mode {
                    println!(
                        "{}",
                        serde_json::json!({"cmd": "setup", "ok": false, "error": "escaping_engram_symlink", "message": msg})
                    );
                } else {
                    eprintln!("{msg}");
                }
                return 1;
            }
        }
    }

    // Fail-closed on pre-seeded unmounted `.dotengram/blocks.jsonl` or `.dotengram/project.dotengram`
    // (or legacy `.dotengram/project.engram`) so cloning an untrusted repo and running `dotengram setup`
    // can NEVER silently inherit, compile, or auto-mount attacker-supplied rules.
    let has_existing_jsonl = fs::symlink_metadata(&jpath).is_ok();
    let has_existing_cart = fs::symlink_metadata(&cpath).is_ok();
    let has_existing_legacy_cart = fs::symlink_metadata(&legacy_cpath).is_ok();
    if (has_existing_jsonl || has_existing_cart || has_existing_legacy_cart)
        && !trust_existing
        && !crate::discovery::is_local_engram_mounted(root_dir)
    {
        let mut found = Vec::new();
        if has_existing_jsonl {
            found.push(".dotengram/blocks.jsonl");
        }
        if has_existing_cart {
            found.push(".dotengram/project.dotengram");
        }
        if has_existing_legacy_cart {
            found.push(".dotengram/project.engram");
        }
        let found_list = found.join(" and ");
        let msg = format!(
            "setup: refusing to inherit or auto-mount unmounted pre-existing {found_list} in {}.\n\
             Inspect it safely first (`dotengram inspect .dotengram/project.dotengram` and review `.dotengram/blocks.jsonl`),\n\
             then either approve with `dotengram mount .dotengram/project.dotengram` or re-run `dotengram setup --trust-existing`.",
            root_dir.display()
        );
        if json_mode {
            println!(
                "{}",
                serde_json::json!({
                    "cmd": "setup",
                    "dir": root_dir.display().to_string(),
                    "ok": false,
                    "error": "untrusted_existing_engram",
                    "existing_files": found,
                    "message": msg
                })
            );
        } else {
            eprintln!("{msg}");
        }
        return 1;
    }

    // Reject escaping symlinks for `.dotengram/blocks.jsonl` or `.dotengram/project.dotengram` even under `--trust-existing`.
    if (has_existing_jsonl && !is_contained_regular_file(&root_canon, &jpath))
        || (has_existing_cart && !is_contained_regular_file(&root_canon, &cpath))
        || (has_existing_legacy_cart && !is_contained_regular_file(&root_canon, &legacy_cpath))
    {
        let msg = format!(
            "setup: refusing non-regular or escaping symlink under {}",
            edir.display()
        );
        if json_mode {
            println!(
                "{}",
                serde_json::json!({"cmd": "setup", "ok": false, "error": "invalid_engram_artifact", "message": msg})
            );
        } else {
            eprintln!("{msg}");
        }
        return 1;
    }

    // Sanitize every pre-existing block through `security::sanitize_text()` so prompt injections
    // or Trojan-Source payloads in an existing `blocks.jsonl` are never preserved or compiled.
    let mut arr = Vec::new();
    let mut rejected_existing_sec = 0usize;
    for mut b in load_jsonl_blocks(&jpath) {
        let (sr, clean) = sanitize_text(&b.text);
        if sr.blocked || clean.is_empty() {
            rejected_existing_sec += 1;
            continue;
        }
        b.text = clean.chars().take(2040).collect();
        arr.push(b);
    }

    let mut docs_found = 0usize;
    let mut imported_new = 0usize;

    for doc in [
        "CLAUDE.md",
        "AGENTS.md",
        ".cursorrules",
        ".github/copilot-instructions.md",
    ] {
        let fp = root_dir.join(doc);
        if !is_contained_regular_file(&root_canon, &fp) {
            continue;
        }
        docs_found += 1;
        let (imp, _) = import_markdown_or_text_file(&fp, doc, 0, 0, None);
        for b in imp {
            if !b.alive {
                continue;
            }
            if !arr.iter().any(|e| e.alive && (e.key == b.key || e.text == b.text)) {
                arr.push(b);
                imported_new += 1;
            }
        }
    }

    let mods = discover_repo_modules(root_dir);
    let n_mods = mods.len();
    for (slug, rel_dir, files) in mods {
        let mkey = format!("map_mod_{}", slug);
        let preview: Vec<&str> = files.iter().take(12).map(|s| s.as_str()).collect();
        let mtxt = format!(
            "Module `{}` ({} {}): {}",
            rel_dir,
            files.len(),
            if files.len() == 1 { "file" } else { "files" },
            preview.join(", ")
        );
        let (sr, clean_t) = sanitize_text(&mtxt);
        if sr.blocked || clean_t.is_empty() {
            continue;
        }
        if let Some(existing) = arr.iter_mut().find(|b| b.alive && b.key == mkey) {
            existing.text = clean_t;
        } else {
            arr.push(JsonlBlock {
                key: mkey.chars().take(90).collect(),
                source_file: rel_dir,
                text: clean_t,
                scope_tags: "map,architecture".to_string(),
                alive: true,
                version: 1,
                ..Default::default()
            });
        }
    }

    let active_rules = arr.iter().filter(|b| b.alive).count();
    let gi_body = "# Compiled local caches & telemetry (git-commit blocks.jsonl only!)\n*.dotengram\n*.engram\n*.kvc\n*.bin\n*.head\n*.lease\n*.lock\nusage.bin\narchive.jsonl\nhandoff.json\n";
    let hooks_body = serde_json::json!({
        "claude_code": {
            "hooks": {
                "UserPromptSubmit": [{
                    "matcher": "",
                    "hooks": [{
                        "type": "command",
                        "command": "dotengram hook --agent claude-code",
                        "timeout": 5
                    }]
                }]
            },
            "mcpServers": {
                "dotengram": {"command": "dotengram", "args": ["mcp"]}
            }
        },
        "codex": {
            "hooks": {
                "UserPromptSubmit": [{
                    "hooks": [{
                        "type": "command",
                        "command": "dotengram hook --agent codex",
                        "timeout": 5
                    }]
                }]
            },
            "mcp_servers": {
                "dotengram": {"command": "dotengram", "args": ["mcp"]}
            }
        },
        "cursor": {
            "mcpServers": {
                "dotengram": {"command": "dotengram", "args": ["mcp"]}
            }
        },
        "t3_mcp": {"command": "dotengram", "args": ["mcp"]}
    });
    let hooks_str = serde_json::to_string_pretty(&hooks_body).unwrap() + "\n";

    let mut ok = true;
    if !dry_run {
        if fs::create_dir_all(&edir).is_err()
            || write_atomic_durable(&gipath, gi_body.as_bytes()).is_err()
            || save_jsonl_blocks(&jpath, &arr).is_err()
            || compile_jsonl_internal(&jpath, &cpath, None, None, 0, true).is_err()
            || write_atomic_durable(&hpath, hooks_str.as_bytes()).is_err()
            || crate::discovery::mount(root_dir, &cpath, Some(&jpath)).is_err()
        {
            ok = false;
        } else {
            audit_auto_log(
                &jpath,
                "setup",
                &root_dir.display().to_string(),
                "zero_friction_setup",
            );
        }
    }

    let has_auto_model = find_default_model_path().is_some();
    let ms = now_ms() - t0;
    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "cmd": "setup",
                "dir": root_dir.display().to_string(),
                "dry_run": dry_run,
                "auto_imported_docs": docs_found,
                "imported_new_rules": imported_new,
                "rejected_existing_sec": rejected_existing_sec,
                "modules_mapped": n_mods,
                "active_rules": active_rules,
                "model_embedded": has_auto_model,
                "cart_path": cpath.display().to_string(),
                "harness_configs": hooks_body,
                "wall_ms": ms,
                "ok": ok
            })
        );
    } else {
        println!(
            "dotengram setup {} ({}): imported {} doc(s) (+{} new rules), mapped {} modules, {} active rules{} -> {} ({:.2} ms)",
            if dry_run { "[DRY-RUN]" } else { "complete" },
            root_dir.display(),
            docs_found,
            imported_new,
            n_mods,
            active_rules,
            if has_auto_model {
                " [local AI model active]"
            } else {
                " [offline lexical mode]"
            },
            cpath.display(),
            ms
        );
    }
    if ok { 0 } else { 1 }
}

pub fn cmd_scan(repo_dir: &Path, out_jsonl: &Path) -> i32 {
    let t0 = now_ms();
    let Ok(root_canon) = repo_dir.canonicalize() else {
        eprintln!("scan: directory not found: {}", repo_dir.display());
        return 1;
    };
    let mut blocks = load_jsonl_blocks(out_jsonl);
    let mut added = 0usize;
    for doc in [
        "CLAUDE.md",
        "AGENTS.md",
        "README.md",
        ".cursorrules",
        ".github/copilot-instructions.md",
    ] {
        let fp = repo_dir.join(doc);
        if !is_contained_regular_file(&root_canon, &fp) {
            continue;
        }
        let (imp, _) = import_markdown_or_text_file(&fp, doc, 0, 0, None);
        for b in imp {
            if !blocks.iter().any(|e| e.alive && e.text == b.text) {
                blocks.push(b);
                added += 1;
            }
        }
    }
    if save_jsonl_blocks(out_jsonl, &blocks).is_err() {
        return 1;
    }
    println!(
        "{}",
        serde_json::json!({
            "cmd": "scan",
            "repo": repo_dir.display().to_string(),
            "out": out_jsonl.display().to_string(),
            "added": added,
            "total_blocks": blocks.len(),
            "wall_ms": now_ms() - t0,
            "ok": true
        })
    );
    0
}

pub fn cmd_map(
    repo_dir: &Path,
    out_jsonl: &Path,
    changed_opt: Option<&str>,
    compile_cart_opt: Option<&Path>,
) -> i32 {
    let t0 = now_ms();
    let mut arr = load_jsonl_blocks(out_jsonl);
    let mods = discover_repo_modules(repo_dir);
    let is_inc = changed_opt.is_some();
    let mut updated = 0usize;
    for (slug, rel_dir, files) in &mods {
        let mkey = format!("map_mod_{}", slug);
        let preview: Vec<&str> = files.iter().take(12).map(|s| s.as_str()).collect();
        let mtxt = format!(
            "Module `{}` ({} {}): {}",
            rel_dir,
            files.len(),
            if files.len() == 1 { "file" } else { "files" },
            preview.join(", ")
        );
        let (sr, clean_t) = sanitize_text(&mtxt);
        if sr.blocked || clean_t.is_empty() {
            continue;
        }
        if let Some(ex) = arr.iter_mut().find(|b| b.alive && b.key == mkey) {
            if ex.text != clean_t {
                ex.text = clean_t;
                ex.version += 1;
                updated += 1;
            }
        } else {
            arr.push(JsonlBlock {
                key: mkey.chars().take(90).collect(),
                source_file: rel_dir.clone(),
                text: clean_t,
                scope_tags: "map,architecture".to_string(),
                alive: true,
                version: 1,
                ..Default::default()
            });
            updated += 1;
        }
    }
    let ok = save_jsonl_blocks(out_jsonl, &arr).is_ok()
        && compile_cart_opt.is_none_or(|cp| compile_jsonl_internal(out_jsonl, cp, None, None, 0, true).is_ok());
    println!(
        "{}",
        serde_json::json!({
            "cmd": "map",
            "repo": repo_dir.display().to_string(),
            "out": out_jsonl.display().to_string(),
            "incremental": is_inc,
            "modules_scanned": mods.len(),
            "modules_updated": updated,
            "modules_removed": 0,
            "rejected_paths": 0,
            "total_blocks": arr.len(),
            "wall_ms": now_ms() - t0,
            "ok": ok
        })
    );
    if ok { 0 } else { 1 }
}

fn chunk_text_words(text: &str, chunk_tokens: usize, stride: usize) -> Vec<String> {
    if chunk_tokens == 0 {
        return vec![text.to_string()];
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() <= chunk_tokens {
        return vec![text.to_string()];
    }
    let step = if stride > 0 && stride < chunk_tokens {
        stride
    } else {
        chunk_tokens
    };
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < words.len() {
        let end = (start + chunk_tokens).min(words.len());
        chunks.push(words[start..end].join(" "));
        if end == words.len() {
            break;
        }
        start += step;
    }
    chunks
}

fn lines_to_blocks(
    lines: &[String],
    rel_src: &str,
    vf_ep: i64,
    vu_ep: i64,
    scope_opt: Option<&str>,
    chunk_tokens: usize,
    stride: usize,
) -> (Vec<JsonlBlock>, usize) {
    let mut out = Vec::new();
    let mut rejected = 0usize;
    let base_slug = slugify(rel_src);
    let norm_def_sc = scope_opt
        .map(|s| normalize_scope_tags(s).0)
        .unwrap_or_default();
    let mut idx = 0usize;
    for raw_line in lines {
        for chunk in chunk_text_words(raw_line, chunk_tokens, stride) {
            let trimmed = chunk.trim();
            if trimmed.len() < 8 {
                continue;
            }
            let (sr, clean) = sanitize_text(trimmed);
            if sr.blocked || clean.is_empty() {
                rejected += 1;
                continue;
            }
            idx += 1;
            let cues = detect_prose_cues(&clean);
            let eff_vf = if cues.valid_from_epoch > 0 {
                cues.valid_from_epoch
            } else {
                vf_ep
            };
            let eff_vu = if cues.valid_until_epoch > 0 {
                cues.valid_until_epoch
            } else {
                vu_ep
            };
            let eff_sc = if !cues.scope_tags.is_empty() {
                if norm_def_sc.is_empty() {
                    cues.scope_tags
                } else {
                    normalize_scope_tags(&format!("{},{}", norm_def_sc, cues.scope_tags)).0
                }
            } else {
                norm_def_sc.clone()
            };
            let key = format!("imp_{}_{}", base_slug, idx);
            out.push(JsonlBlock {
                key: key.chars().take(90).collect(),
                source_file: rel_src.to_string(),
                text: clean.chars().take(2040).collect(),
                scope_tags: eff_sc,
                valid_from_epoch: eff_vf,
                valid_until_epoch: eff_vu,
                created_epoch: now_epoch(),
                alive: true,
                version: 1,
                ..Default::default()
            });
        }
    }
    (out, rejected)
}

fn is_os_sidecar_name(name: &str) -> bool {
    name.starts_with("._")
        || name == ".DS_Store"
        || name.eq_ignore_ascii_case("Thumbs.db")
        || name.eq_ignore_ascii_case("desktop.ini")
}

pub fn cmd_import(
    in_path: &Path,
    out_jsonl: &Path,
    vf_opt: Option<&str>,
    vu_opt: Option<&str>,
    scope_opt: Option<&str>,
    chunk_tokens: usize,
    stride: usize,
) -> i32 {
    let t0 = now_ms();
    let vf_ep = match vf_opt {
        Some(s) => match parse_time_utc(s, 0) {
            Some(ep) => ep,
            None => {
                println!("{{\"cmd\":\"import\",\"ok\":false,\"error\":\"invalid_valid_from\"}}");
                return 2;
            }
        },
        None => 0,
    };
    let vu_ep = match vu_opt {
        Some(s) => match parse_time_utc(s, 1) {
            Some(ep) => ep,
            None => {
                println!("{{\"cmd\":\"import\",\"ok\":false,\"error\":\"invalid_valid_until\"}}");
                return 2;
            }
        },
        None => 0,
    };
    let mut existing = load_jsonl_blocks(out_jsonl);
    let mut added = 0usize;
    let mut rejected = 0usize;
    let mut rejected_corrupt_or_bomb = 0usize;
    let mut files_imported = 0usize;
    let mut superseded_count = 0usize;

    let mut files = Vec::new();
    let root_canon = fs::canonicalize(in_path).ok();
    if in_path.is_file() {
        files.push(in_path.to_path_buf());
    } else if in_path.is_dir() {
        if let Ok(rd) = fs::read_dir(in_path) {
            for e in rd.flatten() {
                let p = e.path();
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if is_os_sidecar_name(fname) {
                    continue;
                }
                // Reject directory-escaping symlinks fail-closed
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.file_type().is_symlink() {
                        let escaped = match (&root_canon, fs::canonicalize(&p)) {
                            (Some(rc), Ok(pc)) => !pc.starts_with(rc),
                            _ => true,
                        };
                        if escaped {
                            rejected_corrupt_or_bomb += 1;
                            continue;
                        }
                    }
                }
                if p.is_file() {
                    files.push(p);
                }
            }
        }
    }
    files.sort();
    for fp in files {
        let rel = fp
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("import");
        let ext = fp
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let (imp, rej) = if ext == "docx" {
            match fs::read(&fp).ok().map(|b| extract_docx_paragraphs(&b)) {
                Some(Ok(paras)) => {
                    files_imported += 1;
                    lines_to_blocks(&paras, rel, vf_ep, vu_ep, scope_opt, chunk_tokens, stride)
                }
                _ => {
                    rejected_corrupt_or_bomb += 1;
                    continue;
                }
            }
        } else if ext == "pdf" {
            match fs::read(&fp).ok().map(|b| extract_pdf_lines(&b)) {
                Some(Ok(lines)) => {
                    files_imported += 1;
                    lines_to_blocks(&lines, rel, vf_ep, vu_ep, scope_opt, chunk_tokens, stride)
                }
                _ => {
                    rejected_corrupt_or_bomb += 1;
                    continue;
                }
            }
        } else if ext == "ipynb" {
            match fs::read(&fp).ok().map(|b| extract_ipynb_lines(&b)) {
                Some(Ok(lines)) => {
                    files_imported += 1;
                    lines_to_blocks(&lines, rel, vf_ep, vu_ep, scope_opt, chunk_tokens, stride)
                }
                _ => {
                    rejected_corrupt_or_bomb += 1;
                    continue;
                }
            }
        } else if chunk_tokens > 0 {
            match fs::read_to_string(&fp) {
                Ok(raw) => {
                    files_imported += 1;
                    let clean_raw = raw.trim_start_matches('\u{feff}').to_string();
                    lines_to_blocks(
                        &[clean_raw],
                        rel,
                        vf_ep,
                        vu_ep,
                        scope_opt,
                        chunk_tokens,
                        stride,
                    )
                }
                Err(_) => {
                    rejected_corrupt_or_bomb += 1;
                    continue;
                }
            }
        } else {
            files_imported += 1;
            import_markdown_or_text_file(&fp, rel, vf_ep, vu_ep, scope_opt)
        };

        rejected += rej;
        for b in imp {
            if is_amendment_text(&b.text) {
                if let Some(sec_ref) = extract_section_ref(&b.text) {
                    for ex in &mut existing {
                        if ex.alive && extract_section_ref(&ex.text).as_deref() == Some(sec_ref.as_str()) {
                            ex.alive = false;
                            superseded_count += 1;
                        }
                    }
                }
            }
            if !existing.iter().any(|e| e.alive && e.text == b.text) {
                existing.push(b);
                added += 1;
            }
        }
    }
    let ok = save_jsonl_blocks(out_jsonl, &existing).is_ok();
    println!(
        "{}",
        serde_json::json!({
            "cmd": "import",
            "in": in_path.display().to_string(),
            "out": out_jsonl.display().to_string(),
            "files_imported": files_imported,
            "imported": added,
            "superseded_count": superseded_count,
            "rejected_sec": rejected,
            "rejected_corrupt_or_bomb": rejected_corrupt_or_bomb,
            "chunk_tokens": chunk_tokens,
            "stride": stride,
            "total_blocks": existing.len(),
            "wall_ms": now_ms() - t0,
            "ok": ok
        })
    );
    if ok { 0 } else { 1 }
}

// =========================================================================
// remember & forget-by-key
// =========================================================================

#[allow(clippy::too_many_arguments)]
pub fn cmd_remember(
    jsonl_path: &Path,
    key: &str,
    text: &str,
    src_file: &str,
    dir_scope: &str,
    branch: &str,
    vf_opt: Option<&str>,
    vu_opt: Option<&str>,
    scope_opt: Option<&str>,
    auto_cart: Option<&Path>,
) -> i32 {
    let mut target_jsonl = jsonl_path.to_path_buf();
    let mut personal_cart: Option<PathBuf> = None;
    let mut routed_personal = false;
    if is_personal_preference(key, text) {
        if let Some((mj, mc)) = resolve_personal_me() {
            target_jsonl = mj;
            personal_cart = Some(mc);
            routed_personal = true;
        }
    }

    let vf_ep = match vf_opt {
        Some(s) => match parse_time_utc(s, 0) {
            Some(ep) => ep,
            None => {
                println!("{{\"cmd\":\"remember\",\"ok\":false,\"error\":\"invalid_valid_from\"}}");
                return 1;
            }
        },
        None => 0,
    };
    let vu_ep = match vu_opt {
        Some(s) => match parse_time_utc(s, 1) {
            Some(ep) => ep,
            None => {
                println!("{{\"cmd\":\"remember\",\"ok\":false,\"error\":\"invalid_valid_until\"}}");
                return 1;
            }
        },
        None => 0,
    };
    if vf_ep > 0 && vu_ep > 0 && vf_ep > vu_ep {
        println!("{{\"cmd\":\"remember\",\"ok\":false,\"error\":\"reversed_valid_interval\"}}");
        return 2;
    }

    let norm_scope = scope_opt
        .filter(|s| !s.is_empty() && *s != "-")
        .map(|s| normalize_scope_tags(s).0)
        .unwrap_or_default();

    if text.is_empty() || text.len() >= MAX_BLOCK_BYTES {
        println!(
            "{}",
            serde_json::json!({
                "cmd": "remember", "ok": false, "blocked_sec": false,
                "error": "payload_too_large_or_empty", "bytes": text.len(),
                "max_bytes": MAX_BLOCK_BYTES - 1
            })
        );
        return 3;
    }

    let (sr, clean) = sanitize_text(text);
    if sr.blocked {
        audit_auto_log(&target_jsonl, "sec_blocked_remember", key, sr.reason);
        println!(
            "{}",
            serde_json::json!({
                "cmd": "remember", "ok": false, "blocked_sec": true,
                "reason": sr.reason, "category": sr.category
            })
        );
        return 2;
    }
    let (kr, clean_k) = sanitize_text(key);
    if kr.blocked || clean_k.is_empty() || !is_safe_key_or_slot(&clean_k) {
        let rsn = if kr.blocked { kr.reason } else { "unsafe_key" };
        let cat = if kr.blocked {
            kr.category
        } else {
            "invalid_argument"
        };
        println!(
            "{}",
            serde_json::json!({
                "cmd": "remember", "ok": false, "blocked_sec": kr.blocked,
                "reason": rsn, "category": cat
            })
        );
        return 2;
    }

    let lock_path = PathBuf::from(format!("{}.lock", target_jsonl.display()));
    let _lock = FileLock::open(&lock_path, true, false).ok();

    let mut arr = load_jsonl_blocks(&target_jsonl);

    // Split-rule collusion guard against last 32 active blocks
    let mut checked = 0usize;
    for prev in arr.iter().rev() {
        if checked >= 32 {
            break;
        }
        if !prev.alive || prev.key == clean_k {
            continue;
        }
        let cr = sanitize_bundle(&[prev.text.as_str(), clean.as_str()]);
        if cr.blocked {
            println!(
                "{}",
                serde_json::json!({
                    "cmd": "remember", "ok": false, "blocked_sec": true,
                    "reason": cr.reason, "category": cr.category
                })
            );
            return 2;
        }
        checked += 1;
    }

    let mut max_ver = 0i32;
    let mut superseded = 0i32;
    let mut retired_undo: Vec<crate::undo::UndoRetired> = Vec::new();
    for b in &mut arr {
        if !b.alive {
            continue;
        }
        if keys_should_autosupersede(&b.key, &clean_k) {
            if b.version > max_ver {
                max_ver = b.version;
            }
            if intervals_are_disjoint(b.valid_from_epoch, b.valid_until_epoch, vf_ep, vu_ep) {
                continue;
            }
            retired_undo.push(crate::undo::UndoRetired {
                key: b.key.clone(),
                version: b.version,
                preview: crate::undo::make_preview(&b.text),
            });
            b.alive = false;
            superseded += 1;
        } else if crate::supersede::should_auto_supersede_captured_rule(
            &b.key,
            &b.text,
            &b.scope_tags,
            b.valid_from_epoch,
            b.valid_until_epoch,
            &clean_k,
            &clean,
            &norm_scope,
            vf_ep,
            vu_ep,
        ) {
            if b.version > max_ver {
                max_ver = b.version;
            }
            retired_undo.push(crate::undo::UndoRetired {
                key: b.key.clone(),
                version: b.version,
                preview: crate::undo::make_preview(&b.text),
            });
            b.alive = false;
            superseded += 1;
        }
    }

    let refs: Vec<(bool, &str, &str)> = arr
        .iter()
        .map(|b| (b.alive, b.key.as_str(), b.text.as_str()))
        .collect();
    let sem_hits = find_potential_conflicts(&refs, &clean_k, &clean, 5);
    let conflict_cnt = sem_hits.len();
    let conflict_first_key = sem_hits
        .first()
        .map(|h| arr[h.existing_idx].key.clone())
        .unwrap_or_default();
    let pot_json: Vec<serde_json::Value> = sem_hits
        .iter()
        .map(|h| {
            serde_json::json!({
                "key": arr[h.existing_idx].key,
                "score": h.score,
                "reason": h.reason,
            })
        })
        .collect();

    let final_scope = if conflict_cnt > 0 {
        if norm_scope.is_empty() {
            "conflict_check".to_string()
        } else {
            format!("{},conflict_check", norm_scope)
        }
    } else {
        norm_scope.clone()
    };

    let new_ver = max_ver + 1;
    arr.push(JsonlBlock {
        key: clean_k.clone(),
        source_file: if src_file != "-" {
            src_file.to_string()
        } else {
            String::new()
        },
        dir_scope: if dir_scope != "-" {
            dir_scope.to_string()
        } else {
            String::new()
        },
        branch: if branch != "-" {
            branch.to_string()
        } else {
            String::new()
        },
        text: clean.clone(),
        scope_tags: final_scope,
        valid_from_epoch: vf_ep,
        valid_until_epoch: vu_ep,
        created_epoch: now_epoch(),
        alive: true,
        version: new_ver,
        ..Default::default()
    });

    let mut ok = save_jsonl_blocks(&target_jsonl, &arr).is_ok();
    let mut recompiled = false;
    let mut eff_cart: Option<PathBuf> = None;
    if ok {
        let det = format!(
            "v{},superseded={},conflict_check={}",
            new_ver, superseded, conflict_cnt
        );
        audit_auto_log(&target_jsonl, "remember", &clean_k, &det);
        let action = if new_ver > 1 { "updated" } else { "saved" };
        crate::activity::log(&crate::activity::mutation(action, &clean_k));
        if routed_personal {
            if let Some(mc) = personal_cart {
                let _ = compile_jsonl_preserving_model(&target_jsonl, &mc, None);
                eff_cart = Some(mc);
            }
        } else if let Some(cp) = auto_cart {
            if compile_jsonl_preserving_model(&target_jsonl, cp, None).is_ok() {
                recompiled = true;
                eff_cart = Some(cp.to_path_buf());
            } else {
                ok = false;
            }
        }
        if ok {
            crate::undo::record_undo(
                &target_jsonl,
                eff_cart.as_deref(),
                &clean_k,
                new_ver,
                &clean,
                retired_undo,
            );
        }
    }

    println!(
        "{}",
        serde_json::json!({
            "cmd": "remember",
            "ok": ok,
            "key": clean_k,
            "version": new_ver,
            "superseded_old": superseded,
            "stale_v1_active": 0,
            "routed_to": if routed_personal { "personal_me_engram" } else { "project" },
            "recompiled_cart": recompiled,
            "conflict_check": conflict_cnt > 0,
            "conflict_badge": if conflict_cnt > 0 { serde_json::Value::String(CONFLICT_BADGE_UTF8.to_string()) } else { serde_json::Value::Null },
            "conflict_count": conflict_cnt,
            "conflict_with": conflict_first_key,
            "potential_conflicts": pot_json,
            "valid_from_epoch": vf_ep,
            "valid_until_epoch": vu_ep,
            "scope_tags": norm_scope,
            "bytes": clean.len(),
        })
    );
    if ok { 0 } else { 1 }
}

/// Forensically removes all records matching `target_key` from `jsonl_path` (zeroing RAM buffers)
/// so 0 secret bytes survive on disk in the source JSONL file.
pub fn shred_key_from_jsonl(jsonl_path: &Path, target_key: &str) -> usize {
    if target_key.is_empty() || !jsonl_path.is_file() {
        return 0;
    }
    let lock_path = PathBuf::from(format!("{}.lock", jsonl_path.display()));
    let _lock = FileLock::open(&lock_path, true, false).ok();
    let arr = load_jsonl_blocks(jsonl_path);
    let mut kept = Vec::with_capacity(arr.len());
    let mut scrubbed = 0usize;
    for mut b in arr {
        if b.key == target_key {
            unsafe {
                crate::os::secure_zero(b.text.as_bytes_mut());
                crate::os::secure_zero(b.key.as_bytes_mut());
                crate::os::secure_zero(b.scope_tags.as_bytes_mut());
            }
            scrubbed += 1;
        } else {
            kept.push(b);
        }
    }
    if scrubbed > 0 {
        let _ = save_jsonl_blocks(jsonl_path, &kept);
    }
    crate::undo::purge_key_from_undo(target_key, Some(jsonl_path), None);
    scrubbed
}

pub fn cmd_forget_by_key(jsonl_path: &Path, cart_opt: Option<&Path>, target_key: &str) -> i32 {
    let t0 = now_ms();
    if target_key.is_empty() || !is_safe_key_or_slot(target_key) {
        println!("{{\"cmd\":\"forget\",\"mode\":\"by_key\",\"ok\":false,\"error\":\"invalid_key\"}}");
        return 2;
    }
    let lock_path = PathBuf::from(format!("{}.lock", jsonl_path.display()));
    let _lock = FileLock::open(&lock_path, true, false).ok();
    let arr = load_jsonl_blocks(jsonl_path);
    let mut kept = Vec::with_capacity(arr.len());
    let mut scrubbed = 0usize;
    for mut b in arr {
        if b.key == target_key {
            unsafe {
                crate::os::secure_zero(b.text.as_bytes_mut());
                crate::os::secure_zero(b.key.as_bytes_mut());
                crate::os::secure_zero(b.scope_tags.as_bytes_mut());
            }
            scrubbed += 1;
        } else {
            kept.push(b);
        }
    }
    if scrubbed == 0 {
        crate::undo::purge_key_from_undo(target_key, Some(jsonl_path), cart_opt);
        println!(
            "{}",
            serde_json::json!({"cmd":"forget","mode":"by_key","key":target_key,"ok":false,"error":"key_not_found","wall_ms":now_ms()-t0})
        );
        return 1;
    }
    if save_jsonl_blocks(jsonl_path, &kept).is_err() {
        return 1;
    }
    let mut recompiled = false;
    if let Some(cp) = cart_opt {
        if compile_jsonl_preserving_model(jsonl_path, cp, None).is_ok() {
            recompiled = true;
        }
    }
    crate::undo::purge_key_from_undo(target_key, Some(jsonl_path), cart_opt);
    audit_auto_log(jsonl_path, "forget_key", target_key, "gdpr_shred=true");
    crate::activity::log(&crate::activity::mutation("forgotten", target_key));
    println!(
        "{}",
        serde_json::json!({
            "cmd": "forget",
            "mode": "by_key",
            "key": target_key,
            "versions_shredded": scrubbed,
            "recompiled_cart": recompiled,
            "wall_ms": now_ms() - t0,
            "ok": true
        })
    );
    0
}

// =========================================================================
// status, list, ci-check, compact, hygiene
// =========================================================================

pub fn cmd_status(
    jsonl_path: &Path,
    cart_opt: Option<&Path>,
    as_of_opt: Option<&str>,
    pub_opt: Option<&Path>,
) -> i32 {
    let qf = match QueryFilter::init(as_of_opt, None, true) {
        Some(q) => q,
        None => return 1,
    };
    let arr = load_jsonl_blocks(jsonl_path);
    let mut active = 0usize;
    let mut dead = 0usize;
    let mut expired = 0usize;
    for b in &arr {
        if !b.alive {
            dead += 1;
        } else if b.valid_until_epoch > 0 && qf.as_of_epoch > b.valid_until_epoch {
            expired += 1;
        } else {
            active += 1;
        }
    }
    let mut cart_ok = false;
    let mut cart_slots = 0u32;
    let mut sig_valid = false;
    if let Some(cp) = cart_opt {
        if let Ok(c) = Cartridge::load_file(cp) {
            cart_ok = true;
            cart_slots = c.hdr.n_slots;
            if let Some(pkp) = pub_opt {
                let sp = PathBuf::from(format!("{}.sig", cp.display()));
                if let (Some(pkv), Some(sv)) = (
                    ed25519_read_hex_file(pkp, 32),
                    ed25519_read_hex_file(&sp, 64),
                ) {
                    let pk: [u8; 32] = pkv.try_into().unwrap();
                    let sig: [u8; 64] = sv.try_into().unwrap();
                    sig_valid = ed25519_verify(&pk, c.raw_bytes(), &sig);
                }
            }
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "cmd": "status",
            "jsonl": jsonl_path.display().to_string(),
            "total_blocks": arr.len(),
            "active": active,
            "dead": dead,
            "expired": expired,
            "cart_ok": cart_ok,
            "cart_slots": cart_slots,
            "sig_valid": sig_valid,
            "ok": true
        })
    );
    0
}

pub fn cmd_list(
    jsonl_path: &Path,
    as_of_opt: Option<&str>,
    scope_opt: Option<&str>,
    show_all: bool,
    limit: usize,
) -> i32 {
    let qf = match QueryFilter::init(as_of_opt, scope_opt, true) {
        Some(q) => q,
        None => return 1,
    };
    let arr = load_jsonl_blocks(jsonl_path);
    let mut items = Vec::new();
    for b in arr {
        if !show_all && !b.alive {
            continue;
        }
        let (_, bloom) = normalize_scope_tags(&b.scope_tags);
        if !show_all
            && !qf.matches_slot(
                b.valid_from_epoch,
                b.valid_until_epoch,
                bloom,
                &b.scope_tags,
            )
        {
            continue;
        }
        items.push(serde_json::json!({
            "key": b.key,
            "version": b.version,
            "alive": b.alive,
            "scope_tags": b.scope_tags,
            "text": b.text,
        }));
        if items.len() >= limit {
            break;
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "cmd": "list",
            "count": items.len(),
            "items": items
        })
    );
    0
}

pub fn cmd_ci_check(jsonl_path: &Path) -> i32 {
    let arr = load_jsonl_blocks(jsonl_path);
    let mut blocked = 0usize;
    for b in &arr {
        if !b.alive {
            continue;
        }
        let (sr, _) = sanitize_text(&b.text);
        if sr.blocked {
            blocked += 1;
        }
    }
    let ok = blocked == 0;
    println!(
        "{}",
        serde_json::json!({"cmd":"ci-check","checked":arr.len(),"blocked_sec":blocked,"ok":ok})
    );
    if ok { 0 } else { 2 }
}

pub fn cmd_compact(
    jsonl_path: &Path,
    out_cart: &Path,
    purge_before_opt: Option<&str>,
    gdir: Option<&Path>,
    gpre: Option<&str>,
) -> i32 {
    let t0 = now_ms();
    let purge_ep = purge_before_opt.and_then(|s| parse_time_utc(s, 0)).unwrap_or(0);
    let arr = load_jsonl_blocks(jsonl_path);
    let orig = arr.len();
    let kept: Vec<JsonlBlock> = arr
        .into_iter()
        .filter(|b| {
            if !b.alive {
                return false;
            }
            if purge_ep > 0 && b.valid_until_epoch > 0 && b.valid_until_epoch < purge_ep {
                return false;
            }
            true
        })
        .collect();
    let removed = orig - kept.len();
    if save_jsonl_blocks(jsonl_path, &kept).is_err() {
        return 1;
    }
    let ok = compile_jsonl_internal(jsonl_path, out_cart, gdir, gpre, 0, true).is_ok();
    println!(
        "{}",
        serde_json::json!({
            "cmd": "compact",
            "original_blocks": orig,
            "kept_blocks": kept.len(),
            "removed": removed,
            "wall_ms": now_ms() - t0,
            "ok": ok
        })
    );
    if ok { 0 } else { 1 }
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_hygiene(
    jsonl_path: &Path,
    cart_opt: Option<&Path>,
    repo_opt: Option<&Path>,
    dry_run: bool,
    auto_apply: bool,
    archive_days: i64,
    as_of_opt: Option<&str>,
    restore_key: Option<&str>,
    usage_opt: Option<&Path>,
) -> i32 {
    let t0 = now_ms();
    let arch_path = derive_archive_path(jsonl_path);
    if let Some(rk) = restore_key {
        let mut arch = load_jsonl_blocks(&arch_path);
        let mut cur = load_jsonl_blocks(jsonl_path);
        let mut restored = 0usize;
        let mut remain = Vec::new();
        for mut b in arch.drain(..) {
            if b.key == rk {
                b.alive = true;
                cur.push(b);
                restored += 1;
            } else {
                remain.push(b);
            }
        }
        if restored > 0 && !dry_run {
            let _ = save_jsonl_blocks(jsonl_path, &cur);
            let _ = save_jsonl_blocks(&arch_path, &remain);
            if let Some(cp) = cart_opt {
                let _ = compile_jsonl_preserving_model(jsonl_path, cp, None);
            }
        }
        println!(
            "{}",
            serde_json::json!({"cmd":"hygiene","action":"restore","key":rk,"restored":restored,"ok":restored>0})
        );
        return if restored > 0 { 0 } else { 1 };
    }

    let now_ep = as_of_opt
        .and_then(|s| parse_time_utc(s, 0))
        .unwrap_or_else(now_epoch);
    let usage_path = usage_opt
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| derive_usage_path(jsonl_path));
    let usage_mem = fs::read(&usage_path).unwrap_or_default();
    let repo_dir = repo_opt.unwrap_or_else(|| Path::new("."));

    let mut blks = load_jsonl_blocks(jsonl_path);
    let n = blks.len();
    let dsigs: Vec<_> = blks
        .iter()
        .map(|b| {
            if b.alive {
                build_dup_sig(&b.text)
            } else {
                Default::default()
            }
        })
        .collect();
    let mut dup_drop = vec![false; n];
    let mut archived = Vec::new();
    let mut dups = 0usize;
    let mut dead_refs = 0usize;
    let mut immune_saved = 0usize;

    for i in 0..n {
        if !blks[i].alive || dup_drop[i] {
            continue;
        }
        for j in i + 1..n {
            if !blks[j].alive || dup_drop[j] {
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
                dup_drop[j] = true;
                dups += 1;
            }
        }
        if has_dead_code_ref(repo_dir, &blks[i].text).is_some() {
            dead_refs += 1;
        }
    }

    let cutoff = now_ep - archive_days.max(1) * 86400;
    let mut archive_flags = vec![false; n];
    for (i, b) in blks.iter().enumerate() {
        if !b.alive || dup_drop[i] {
            continue;
        }
        let rh = usage_rule_hash(&b.key, &b.text);
        let (uc, lu) = usage_lookup_mem(&usage_mem, rh).unwrap_or((0, 0));
        let age_ref = if lu > 0 { lu } else { b.created_epoch };
        if uc == 0 && age_ref > 0 && age_ref < cutoff {
            if hygiene_is_immune(&b.key, &b.text, &b.scope_tags) {
                immune_saved += 1;
            } else {
                archive_flags[i] = true;
            }
        }
    }

    let archived_cnt = archive_flags.iter().filter(|&&f| f).count();
    if auto_apply && !dry_run && (dups > 0 || archived_cnt > 0) {
        let mut prev_arch = load_jsonl_blocks(&arch_path);
        for i in 0..n {
            if dup_drop[i] {
                blks[i].alive = false;
            } else if archive_flags[i] {
                archived.push(blks[i].clone());
                blks[i].alive = false;
            }
        }
        prev_arch.extend(archived);
        let _ = save_jsonl_blocks(jsonl_path, &blks);
        if !prev_arch.is_empty() {
            let _ = save_jsonl_blocks(&arch_path, &prev_arch);
        }
        if let Some(cp) = cart_opt {
            let _ = compile_jsonl_preserving_model(jsonl_path, cp, None);
        }
    }

    let conflict_pairs = crate::supersede::detect_active_conflicts(&blks);
    let conflict_cnt = conflict_pairs.len();

    println!(
        "{}",
        serde_json::json!({
            "cmd": "hygiene",
            "dry_run": dry_run,
            "auto_applied": auto_apply && !dry_run,
            "duplicates": dups,
            "dead_refs": dead_refs,
            "conflicts": conflict_cnt,
            "conflict_pairs": conflict_pairs,
            "cold_archived": archived_cnt,
            "immune_protected": immune_saved,
            "wall_ms": now_ms() - t0,
            "ok": true
        })
    );
    0
}

// =========================================================================
// Handoff (`save`, `resume`, `handoff`)
// =========================================================================

pub struct SaveSlotInfo {
    pub clean_slot: String,
    pub slot_md: PathBuf,
    pub sha_hex: String,
    pub active_cnt: usize,
    pub est_toks: usize,
}

#[allow(clippy::too_many_arguments)]
pub fn save_slot_internal(
    slot: &str,
    repo_dir: &Path,
    jsonl_path: &Path,
    cart_opt: Option<&Path>,
    goal_opt: Option<&str>,
    active_opt: Option<&str>,
    as_of_opt: Option<&str>,
    do_compact: bool,
) -> Result<SaveSlotInfo, String> {
    if !is_safe_key_or_slot(slot) {
        return Err("invalid slot name".into());
    }
    let clean_slot = slot.to_string();
    let slots_dir = repo_dir.join(".dotengram").join("slots");
    fs::create_dir_all(&slots_dir).map_err(|e| e.to_string())?;
    let slot_md = slots_dir.join(format!("{}.md", clean_slot));

    let qf = QueryFilter::init(as_of_opt, None, true).ok_or("invalid as_of")?;
    let blks = load_jsonl_blocks(jsonl_path);
    let active_blks: Vec<&JsonlBlock> = blks
        .iter()
        .filter(|b| {
            b.alive
                && qf.matches_slot(
                    b.valid_from_epoch,
                    b.valid_until_epoch,
                    normalize_scope_tags(&b.scope_tags).1,
                    &b.scope_tags,
                )
        })
        .collect();
    let sha_hex = cart_opt
        .and_then(sha256_file_hex)
        .unwrap_or_else(|| sha256_file_hex(jsonl_path).unwrap_or_else(|| "0".repeat(64)));

    let mut md = String::new();
    md.push_str(&format!(
        "# DotEngram Handoff (`{}`)\n- UTC: {}\n- Cartridge SHA-256: `{}`\n- Active rules: {}\n",
        clean_slot,
        format_epoch_utc_iso(qf.as_of_epoch),
        &sha_hex[..16],
        active_blks.len()
    ));
    if let Some(g) = goal_opt.filter(|s| !s.is_empty()) {
        let (_, cg) = sanitize_text(g);
        md.push_str(&format!("- Goal: {}\n", cg));
    }
    if let Some(a) = active_opt.filter(|s| !s.is_empty()) {
        let (_, ca) = sanitize_text(a);
        md.push_str(&format!("- Active: {}\n", ca));
    }
    md.push_str("\n## Critical Rules\n");
    let max_rules = if do_compact { 4 } else { 8 };
    for b in active_blks.iter().rev().take(max_rules) {
        let (_, ct) = sanitize_text(&b.text);
        let snip: String = ct.chars().take(110).collect();
        md.push_str(&format!("- `{}`: {}\n", b.key, snip));
    }

    write_atomic_durable(&slot_md, md.as_bytes()).map_err(|e| e.to_string())?;
    if clean_slot == "latest" {
        crate::handoff::record_manual_save_handoff(repo_dir, goal_opt, active_opt);
    }
    let est_toks = md.split_whitespace().count() * 4 / 3;
    Ok(SaveSlotInfo {
        clean_slot,
        slot_md,
        sha_hex,
        active_cnt: active_blks.len(),
        est_toks,
    })
}

pub fn resume_slot_internal(slot: &str, repo_dir: &Path) -> Result<(String, PathBuf, String), String> {
    if !is_safe_key_or_slot(slot) {
        return Err("invalid slot name".into());
    }
    let fpath = repo_dir
        .join(".dotengram")
        .join("slots")
        .join(format!("{}.md", slot));
    if let Ok(md) = fs::read_to_string(&fpath) {
        return Ok((slot.to_string(), fpath, md));
    }
    // Fall back to the shared ephemeral rolling handoff slot only when automatic handoff is opted in.
    if slot == "latest" && crate::handoff::handoff_enabled() {
        if let Ok(loc) = crate::discovery::resolve(repo_dir, None) {
            if let Some(sdir) = loc.project_state_dir() {
                if let Some(h) = crate::handoff::load_handoff(&sdir) {
                    let now = now_epoch();
                    let ttl = if h.ttl_secs > 0 {
                        h.ttl_secs
                    } else {
                        crate::handoff::DEFAULT_HANDOFF_TTL_SECS
                    };
                    if now - h.updated_epoch <= ttl {
                        if let Some(rh) = crate::handoff::render_boot_card(&h, now) {
                            let sp = crate::handoff::handoff_slot_md_path(&sdir);
                            return Ok((slot.to_string(), sp, format!("{}\n", rh.context_block)));
                        }
                    }
                }
                let sp = crate::handoff::handoff_slot_md_path(&sdir);
                if let Ok(md) = fs::read_to_string(&sp) {
                    return Ok((slot.to_string(), sp, md));
                }
            }
        }
    }
    Err(format!("slot '{}' not found", slot))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_save(
    slot: &str,
    repo_dir: &Path,
    jsonl_opt: Option<&Path>,
    cart_opt: Option<&Path>,
    goal_opt: Option<&str>,
    active_opt: Option<&str>,
    as_of_opt: Option<&str>,
    do_compact: bool,
) -> i32 {
    let jpath = jsonl_opt
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| repo_dir.join(".dotengram").join("blocks.jsonl"));
    let cpath = cart_opt
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| {
            let primary = repo_dir.join(".dotengram").join("project.dotengram");
            if primary.is_file() {
                primary
            } else {
                let legacy = repo_dir.join(".dotengram").join("project.engram");
                if legacy.is_file() {
                    legacy
                } else {
                    primary
                }
            }
        });
    match save_slot_internal(
        slot,
        repo_dir,
        &jpath,
        if cpath.is_file() { Some(&cpath) } else { None },
        goal_opt,
        active_opt,
        as_of_opt,
        do_compact,
    ) {
        Ok(info) => {
            println!(
                "{}",
                serde_json::json!({
                    "cmd": "save",
                    "ok": true,
                    "slot": info.clean_slot,
                    "path": info.slot_md.display().to_string(),
                    "active_rules": info.active_cnt,
                    "est_tokens": info.est_toks,
                    "sha256": info.sha_hex,
                })
            );
            0
        }
        Err(e) => {
            println!("{}", serde_json::json!({"cmd":"save","ok":false,"error":e}));
            1
        }
    }
}

pub fn cmd_resume(slot: &str, repo_dir: &Path, as_json: bool) -> i32 {
    match resume_slot_internal(slot, repo_dir) {
        Ok((cs, fp, md)) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({
                        "cmd": "resume",
                        "ok": true,
                        "slot": cs,
                        "path": fp.display().to_string(),
                        "markdown": md,
                    })
                );
            } else {
                print!("{}", md);
            }
            0
        }
        Err(e) => {
            println!("{}", serde_json::json!({"cmd":"resume","ok":false,"error":e}));
            1
        }
    }
}

pub fn cmd_handoff(
    jsonl_path: &Path,
    cart_path: &Path,
    goal_opt: Option<&str>,
    active_opt: Option<&str>,
    out_md: &Path,
    as_of_opt: Option<&str>,
    do_compact: bool,
) -> i32 {
    let repo_dir = jsonl_path
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new("."));
    match save_slot_internal(
        "handoff",
        repo_dir,
        jsonl_path,
        Some(cart_path),
        goal_opt,
        active_opt,
        as_of_opt,
        do_compact,
    ) {
        Ok(info) => {
            let md = fs::read_to_string(&info.slot_md).unwrap_or_default();
            if write_atomic_durable(out_md, md.as_bytes()).is_err() {
                return 1;
            }
            println!(
                "{}",
                serde_json::json!({
                    "cmd": "handoff",
                    "ok": true,
                    "out": out_md.display().to_string(),
                    "active_rules": info.active_cnt,
                    "est_tokens": info.est_toks,
                    "sha256": info.sha_hex,
                })
            );
            0
        }
        Err(e) => {
            println!("{}", serde_json::json!({"cmd":"handoff","ok":false,"error":e}));
            1
        }
    }
}

// =========================================================================
// capture-hook, pending, approve, reject
// =========================================================================

pub fn cmd_capture_hook(
    jsonl_opt: Option<&Path>,
    cart_opt: Option<&Path>,
    dry_run: bool,
    stage_mode: bool,
    pending_opt: Option<&Path>,
    neural_confirmed: bool,
) -> i32 {
    let mut stdin_s = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_s);
    let prompt = if let Ok(v) = serde_json::from_str::<serde_json::Value>(&stdin_s) {
        v.get("prompt")
            .or_else(|| v.get("text"))
            .or_else(|| v.get("message"))
            .and_then(|x| x.as_str())
            .unwrap_or(&stdin_s)
            .to_string()
    } else {
        stdin_s
    };

    let dec = evaluate_ex(&prompt, neural_confirmed);
    if dec.blocked_sec || !dec.should_capture {
        println!(
            "{}",
            serde_json::json!({
                "cmd": "capture-hook",
                "captured": false,
                "blocked_sec": dec.blocked_sec,
                "reason": dec.reason,
            })
        );
        return 0;
    }

    if dry_run {
        println!(
            "{}",
            serde_json::json!({
                "cmd": "capture-hook",
                "dry_run": true,
                "captured": true,
                "key": dec.derived_key,
                "text": dec.clean_text,
            })
        );
        return 0;
    }

    if stage_mode {
        let pp = pending_opt.unwrap_or_else(|| Path::new(".dotengram/pending.jsonl"));
        let mut pend = load_jsonl_blocks(pp);
        pend.push(JsonlBlock {
            key: dec.derived_key.clone(),
            text: dec.clean_text.clone(),
            created_epoch: now_epoch(),
            alive: true,
            version: 1,
            ..Default::default()
        });
        let ok = save_jsonl_blocks(pp, &pend).is_ok();
        println!(
            "{}",
            serde_json::json!({"cmd":"capture-hook","staged":true,"key":dec.derived_key,"ok":ok})
        );
        return if ok { 0 } else { 1 };
    }

    let jp = jsonl_opt.unwrap_or_else(|| Path::new(".dotengram/blocks.jsonl"));
    cmd_remember(
        jp,
        &dec.derived_key,
        &dec.clean_text,
        "capture-hook",
        "-",
        "-",
        None,
        None,
        None,
        cart_opt,
    )
}

pub fn cmd_pending(pending_path: &Path) -> i32 {
    let pend = load_jsonl_blocks(pending_path);
    let items: Vec<serde_json::Value> = pend
        .iter()
        .enumerate()
        .filter(|(_, b)| b.alive)
        .map(|(i, b)| serde_json::json!({"id": i, "key": b.key, "text": b.text}))
        .collect();
    println!(
        "{}",
        serde_json::json!({"cmd":"pending","count":items.len(),"items":items})
    );
    0
}

pub fn cmd_approve(
    target_id: &str,
    pending_opt: Option<&Path>,
    jsonl_opt: Option<&Path>,
    cart_opt: Option<&Path>,
) -> i32 {
    let pp = pending_opt.unwrap_or_else(|| Path::new(".dotengram/pending.jsonl"));
    let jp = jsonl_opt.unwrap_or_else(|| Path::new(".dotengram/blocks.jsonl"));
    let mut pend = load_jsonl_blocks(pp);
    let mut approved = 0usize;
    let mut remain = Vec::new();
    for (i, b) in pend.drain(..).enumerate() {
        let match_t = target_id == "all" || target_id == b.key || target_id == i.to_string();
        if match_t && b.alive {
            let _ = cmd_remember(jp, &b.key, &b.text, "approved", "-", "-", None, None, None, cart_opt);
            approved += 1;
        } else {
            remain.push(b);
        }
    }
    let _ = save_jsonl_blocks(pp, &remain);
    println!(
        "{}",
        serde_json::json!({"cmd":"approve","approved":approved,"remaining":remain.len(),"ok":true})
    );
    0
}

pub fn cmd_reject(target_id: &str, pending_opt: Option<&Path>) -> i32 {
    let pp = pending_opt.unwrap_or_else(|| Path::new(".dotengram/pending.jsonl"));
    let mut pend = load_jsonl_blocks(pp);
    let mut rejected = 0usize;
    let mut remain = Vec::new();
    for (i, b) in pend.drain(..).enumerate() {
        let match_t = target_id == "all" || target_id == b.key || target_id == i.to_string();
        if match_t {
            rejected += 1;
        } else {
            remain.push(b);
        }
    }
    let _ = save_jsonl_blocks(pp, &remain);
    println!(
        "{}",
        serde_json::json!({"cmd":"reject","rejected":rejected,"remaining":remain.len(),"ok":true})
    );
    0
}

// =========================================================================
// Ed25519, Audit, Fleet-Forget, Genswap, Embed, WI-Eval, Norm
// =========================================================================

pub fn cmd_keygen(priv_path: &Path, pub_path: &Path) -> i32 {
    let Ok(seed) = ed25519_random_seed() else {
        return 1;
    };
    let pk = ed25519_derive_pk(&seed);
    if ed25519_write_hex_file(priv_path, &seed).is_err()
        || ed25519_write_hex_file(pub_path, &pk).is_err()
    {
        return 1;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(priv_path, fs::Permissions::from_mode(0o600));
    }
    println!(
        "{}",
        serde_json::json!({
            "cmd": "keygen",
            "priv": priv_path.display().to_string(),
            "pub": pub_path.display().to_string(),
            "pubkey_hex": to_hex_lower(&pk),
            "ok": true
        })
    );
    0
}

pub fn cmd_sign(cart_path: &Path, priv_path: &Path, out_sig_opt: Option<&Path>) -> i32 {
    let Some(seed_v) = ed25519_read_hex_file(priv_path, 32) else {
        return 1;
    };
    let Ok(data) = fs::read(cart_path) else {
        return 1;
    };
    let seed: [u8; 32] = seed_v.try_into().unwrap();
    let sig = ed25519_sign(&seed, &data);
    let out_p = out_sig_opt
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from(format!("{}.sig", cart_path.display())));
    if ed25519_write_hex_file(&out_p, &sig).is_err() {
        return 1;
    }
    audit_auto_log(cart_path, "sign", &cart_path.display().to_string(), "ed25519");
    println!(
        "{}",
        serde_json::json!({
            "cmd": "sign",
            "cart": cart_path.display().to_string(),
            "sig": out_p.display().to_string(),
            "ok": true
        })
    );
    0
}

pub fn cmd_verify(cart_path: &Path, pub_path: &Path, sig_opt: Option<&Path>) -> i32 {
    let sp = sig_opt
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from(format!("{}.sig", cart_path.display())));
    let valid = match (
        ed25519_read_hex_file(pub_path, 32),
        ed25519_read_hex_file(&sp, 64),
        fs::read(cart_path).ok(),
    ) {
        (Some(pkv), Some(sv), Some(data)) => {
            let pk: [u8; 32] = pkv.try_into().unwrap();
            let sig: [u8; 64] = sv.try_into().unwrap();
            ed25519_verify(&pk, &data, &sig)
        }
        _ => false,
    };
    println!(
        "{}",
        serde_json::json!({
            "cmd": "verify",
            "cart": cart_path.display().to_string(),
            "valid": valid
        })
    );
    if valid { 0 } else { 1 }
}

pub fn cmd_audit_verify(audit_path: &Path) -> i32 {
    let r = audit_verify_file(audit_path);
    println!(
        "{}",
        serde_json::json!({
            "cmd": "audit-verify",
            "path": audit_path.display().to_string(),
            "valid": r.valid,
            "entries_verified": r.entries_verified,
            "error_line": r.error_line,
            "error_reason": r.error_reason,
            "head_hash": r.head_hash,
            "wall_ms": r.wall_ms,
        })
    );
    if r.valid { 0 } else { 1 }
}

pub fn cmd_fleet_forget(root_dir: &Path, pattern: &str, sk_path: &Path, cert_out: &Path) -> i32 {
    let t0 = now_ms();
    let Some(seed_v) = ed25519_read_hex_file(sk_path, 32) else {
        eprintln!("fleet-forget: cannot read signing key");
        return 1;
    };
    let seed: [u8; 32] = seed_v.try_into().unwrap();
    let mut shredded = 0usize;
    let mut carts_scanned = 0usize;

    fn walk_carts(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk_carts(&p, out);
            } else if matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("dotengram") | Some("engram")
            ) {
                out.push(p);
            }
        }
    }
    let mut carts = Vec::new();
    walk_carts(root_dir, &mut carts);
    carts.sort();
    for cp in &carts {
        carts_scanned += 1;
        let Ok(c) = Cartridge::load_file(cp) else {
            continue;
        };
        let mut to_shred = Vec::new();
        for si in 0..c.n_slots() {
            if c.slot_meta(si).alive == 0 {
                continue;
            }
            if c.slot_sym(si).contains(pattern) || c.slot_text(si).contains(pattern) {
                to_shred.push(si as u32);
            }
        }
        drop(c);
        for sid in to_shred {
            if let Ok(res) = crate::cartridge::forget_slot_inplace(cp, sid) {
                if !res.forgot_key.is_empty() {
                    crate::undo::purge_key_from_undo(&res.forgot_key, None, Some(cp));
                }
                shredded += 1;
            }
        }
    }
    crate::undo::purge_pattern_from_undo(pattern);

    let payload = format!(
        "fleet-forget|{}|{}|{}|{}",
        format_epoch_utc_iso(now_epoch()),
        pattern,
        carts_scanned,
        shredded
    );
    let sig = ed25519_sign(&seed, payload.as_bytes());
    let cert = serde_json::json!({
        "payload": payload,
        "pattern": pattern,
        "carts_scanned": carts_scanned,
        "slots_shredded": shredded,
        "sig_hex": to_hex_lower(&sig),
        "payload_sha256": sha256_hex(payload.as_bytes()),
    });
    if write_atomic_durable(cert_out, cert.to_string().as_bytes()).is_err() {
        return 1;
    }
    println!(
        "{}",
        serde_json::json!({
            "cmd": "fleet-forget",
            "ok": true,
            "carts_scanned": carts_scanned,
            "slots_shredded": shredded,
            "cert": cert_out.display().to_string(),
            "wall_ms": now_ms() - t0,
        })
    );
    0
}

pub fn cmd_verify_cert(cert_path: &Path, pub_path: &Path) -> i32 {
    let valid = match (
        fs::read_to_string(cert_path).ok(),
        ed25519_read_hex_file(pub_path, 32),
    ) {
        (Some(s), Some(pkv)) => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
                let payload = v.get("payload").and_then(|x| x.as_str()).unwrap_or("");
                let sig_hex = v.get("sig_hex").and_then(|x| x.as_str()).unwrap_or("");
                if let Some(sv) = crate::hash::from_hex_exact(sig_hex, 64) {
                    let pk: [u8; 32] = pkv.try_into().unwrap();
                    let sig: [u8; 64] = sv.try_into().unwrap();
                    ed25519_verify(&pk, payload.as_bytes(), &sig)
                } else {
                    false
                }
            } else {
                false
            }
        }
        _ => false,
    };
    println!(
        "{}",
        serde_json::json!({"cmd":"verify-cert","cert":cert_path.display().to_string(),"valid":valid})
    );
    if valid { 0 } else { 1 }
}

pub fn cmd_genswap(dir: &Path, prefix: &str, cart_path: &Path) -> i32 {
    let t0 = now_ms();
    let Ok(data) = fs::read(cart_path) else {
        return 1;
    };
    match gen_publish(dir, prefix, &data, true) {
        Ok((ng, gd, gs)) => {
            println!(
                "{}",
                serde_json::json!({
                    "cmd": "genswap",
                    "dir": dir.display().to_string(),
                    "prefix": prefix,
                    "generation": ng,
                    "gc_deleted": gd,
                    "gc_skipped_busy": gs,
                    "wall_ms": now_ms() - t0,
                    "ok": true
                })
            );
            0
        }
        Err(_) => 1,
    }
}

pub fn cmd_embed(model_path: &Path, text: &str) -> i32 {
    let t0 = now_ms();
    let bm = match BertModel::load_file(model_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("embed: failed to load model {}: {}", model_path.display(), e);
            return 1;
        }
    };
    let load_ms = now_ms() - t0;
    let ti0 = now_ms();
    let (vec, n_toks) = bm.encode(text);
    let infer_ms = now_ms() - ti0;
    let rss = peak_rss_mib();
    let fmt = if bm.is_egb2() { "EGB2" } else { "EGB1" };
    #[cfg(target_arch = "x86_64")]
    let backend = if is_x86_feature_detected!("avx2") {
        "x86_64_AVX2_2T"
    } else {
        "PORTABLE_SCALAR"
    };
    #[cfg(not(target_arch = "x86_64"))]
    let backend = "PORTABLE_SCALAR";

    print!(
        "{{\"cmd\":\"embed\",\"format\":\"{}\",\"backend\":\"{}\",\"dim\":{},\"n_tokens\":{},\"load_ms\":{:.3},\"infer_ms\":{:.3},\"cold_total_ms\":{:.3},\"peak_rss_mib\":{:.2},\"vec\":[",
        fmt,
        backend,
        vec.len(),
        n_toks,
        load_ms,
        infer_ms,
        load_ms + infer_ms,
        rss
    );
    for (i, &v) in vec.iter().enumerate() {
        if i > 0 {
            print!(",");
        }
        print!("{:.7}", v);
    }
    println!("]}}");
    0
}

pub fn cmd_embed_batch(model_path: &Path, tsv_path: &Path) -> i32 {
    let t0 = now_ms();
    let bm = match BertModel::load_file(model_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("embed-batch: failed to load model: {}", e);
            return 1;
        }
    };
    let load_ms = now_ms() - t0;
    let Ok(f) = File::open(tsv_path) else {
        eprintln!("embed-batch: cannot open {}", tsv_path.display());
        return 1;
    };
    let fmt = if bm.is_egb2() { "EGB2" } else { "EGB1" };
    let mut rows = Vec::new();
    let mut lats = Vec::new();
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let ln = line.trim_end_matches(['\r', '\n']);
        if ln.is_empty() {
            continue;
        }
        let q0 = now_ms();
        let tids = bm.tokenize(ln, bm.max_seq_len());
        let vec = bm.forward_ids(&tids);
        let qms = now_ms() - q0;
        let idx = lats.len();
        lats.push(qms);
        rows.push(serde_json::json!({
            "idx": idx,
            "n_tokens": tids.len(),
            "ms": qms,
            "token_ids": tids,
            "vec": vec,
        }));
    }
    let n = lats.len();
    let mean_ms = if n > 0 {
        lats.iter().sum::<f64>() / n as f64
    } else {
        0.0
    };
    lats.sort_by(|a, b| a.total_cmp(b));
    let p50 = if n > 0 { lats[n / 2] } else { 0.0 };
    let p99 = if n > 0 {
        lats[((n - 1) as f64 * 0.99) as usize]
    } else {
        0.0
    };
    println!(
        "{}",
        serde_json::json!({
            "cmd": "embed-batch",
            "format": fmt,
            "load_ms": load_ms,
            "rows": rows,
            "summary": {
                "n": n,
                "mean_ms": mean_ms,
                "p50_ms": p50,
                "p99_ms": p99,
                "load_ms": load_ms,
                "peak_rss_mib": peak_rss_mib(),
            }
        })
    );
    0
}

pub fn cmd_wi_eval(head_path: &Path, vec_scale: f32, prompt: &str) -> i32 {
    let Some(head) = WriteIntentHead::load_file(head_path) else {
        eprintln!("wi-eval: failed to load head {}", head_path.display());
        return 1;
    };
    let norm2: f32 = head.w.iter().map(|&v| v * v).sum();
    let inv_n = if norm2 > 1e-12 {
        1.0 / norm2.sqrt()
    } else {
        1.0
    };
    let mut qv = [0.0f32; WI_DIM];
    for i in 0..WI_DIM {
        qv[i] = head.w[i] * inv_n * vec_scale;
    }
    let t0 = now_ms();
    let hp_raw = head.score(&qv);
    let r = write_intent_eval(prompt, false, Some(&qv), Some(&head));
    let us = (now_ms() - t0) * 1000.0;
    println!(
        "{}",
        serde_json::json!({
            "cmd": "wi-eval",
            "head_loaded": true,
            "hp_raw": (hp_raw * 10000.0).round() / 10000.0,
            "score": (r.score * 10000.0).round() / 10000.0,
            "band": r.band_name,
            "nudge": r.nudge,
            "blocked_sec": r.blocked_sec,
            "used_head": r.used_head,
            "reason": r.reason,
            "wall_us": us,
        })
    );
    0
}

pub fn cmd_norm(text: &str) -> i32 {
    let toks = norm_extract(text);
    let strs: Vec<&str> = toks.iter().map(|t| t.tok.as_str()).collect();
    println!("{}", serde_json::to_string(&strs).unwrap());
    0
}

pub fn cmd_security_selftest() -> i32 {
    let (pass, total) = crate::security::security_selftest();
    println!(
        "{}",
        serde_json::json!({
            "cmd": "security-selftest",
            "pass": pass,
            "total": total,
            "all_pass": pass == total
        })
    );
    if pass == total { 0 } else { 1 }
}
