//! Ephemeral cross-agent rolling session handoff (strictly opt-in; OFF by default).
//!
//! Fresh threads stay clean by default and local Codex/Claude session transcripts are NEVER read
//! unless the user explicitly opts in via `dotengram handoff enable`, `install.sh --with-handoff`,
//! or `DOTENGRAM_HANDOFF=1`. Manual `dotengram save` / `dotengram resume` (CLI & MCP) remains available
//! on demand at all times.
//!
//! When opted in, ephemeral checkpoints are stored per-repository under
//! `~/.dotengram/projects/<repo_sha256>/handoff.json` (plus a readable markdown mirror at
//! `slots/latest.md`) with a default 24-hour TTL so transient turn context never pollutes
//! standing memory or dirties git working trees.
//!
//! Security guarantee: every captured and rendered string is secret-redacted and passed through
//! `security::sanitize_text` + `security::sanitize_bundle` fail-closed.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

use serde_json::{json, Value};

use crate::discovery::{common_repo_root, Location};
use crate::os::{home_dir, now_epoch, write_atomic_durable, FileLock};
use crate::retrieval::est_tokens;
use crate::security::{sanitize_bundle, sanitize_text};

pub const DEFAULT_HANDOFF_TTL_SECS: i64 = 86_400; // 24 hours
pub const HANDOFF_MAX_TOKENS: usize = 250;
const MAX_TRANSCRIPT_TAIL_BYTES: u64 = 256 * 1024;
const MAX_TRANSCRIPT_HEAD_BYTES: usize = 8192;
const MAX_CANDIDATE_TRANSCRIPTS: usize = 10;

#[derive(Debug, Clone, Default)]
pub struct RollingHandoff {
    pub version: u32,
    pub last_agent: String,
    pub session_id: String,
    pub updated_epoch: i64,
    pub ttl_secs: i64,
    pub repo_root: String,
    pub worktree: String,
    pub branch: String,
    pub dirty_files: Vec<String>,
    pub diff_stat: String,
    pub goal: String,
    pub decisions: Vec<String>,
    pub next_steps: Vec<String>,
    pub source: String,
    pub source_mtime: i64,
    pub consumed_by: Vec<String>,
}

impl RollingHandoff {
    fn to_json_value(&self) -> Value {
        json!({
            "version": self.version,
            "last_agent": self.last_agent,
            "session_id": self.session_id,
            "updated_epoch": self.updated_epoch,
            "ttl_secs": self.ttl_secs,
            "repo_root": self.repo_root,
            "worktree": self.worktree,
            "branch": self.branch,
            "dirty_files": self.dirty_files,
            "diff_stat": self.diff_stat,
            "goal": self.goal,
            "decisions": self.decisions,
            "next_steps": self.next_steps,
            "source": self.source,
            "source_mtime": self.source_mtime,
            "consumed_by": self.consumed_by,
        })
    }

    fn from_json_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let get_str = |k: &str| {
            obj.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        };
        let get_vec = |k: &str| -> Vec<String> {
            obj.get(k)
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let version = obj.get("version").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let updated_epoch = obj
            .get("updated_epoch")
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
        if version == 0 || updated_epoch <= 0 {
            return None;
        }
        Some(Self {
            version,
            last_agent: get_str("last_agent"),
            session_id: get_str("session_id"),
            updated_epoch,
            ttl_secs: obj
                .get("ttl_secs")
                .and_then(|x| x.as_i64())
                .unwrap_or(DEFAULT_HANDOFF_TTL_SECS),
            repo_root: get_str("repo_root"),
            worktree: get_str("worktree"),
            branch: get_str("branch"),
            dirty_files: get_vec("dirty_files"),
            diff_stat: get_str("diff_stat"),
            goal: get_str("goal"),
            decisions: get_vec("decisions"),
            next_steps: get_vec("next_steps"),
            source: get_str("source"),
            source_mtime: obj
                .get("source_mtime")
                .and_then(|x| x.as_i64())
                .unwrap_or(0),
            consumed_by: get_vec("consumed_by"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct RenderedHandoff {
    pub context_block: String,
    pub badge_summary: String,
    pub est_tokens: usize,
    pub agent_label: String,
    pub age_label: String,
    pub preview_lines: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct GitSnapshot {
    branch: String,
    dirty_files: Vec<String>,
    dirty_total: usize,
    diff_stat: String,
}

#[derive(Debug, Clone, Default)]
struct ParsedTranscript {
    agent: String,
    session_id: String,
    cwd: String,
    branch: String,
    goal: String,
    decisions: Vec<String>,
    next_steps: Vec<String>,
    mtime: i64,
}

pub fn handoff_pref_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".dotengram").join("handoff_enabled"))
}

pub fn read_handoff_pref() -> bool {
    let Some(p) = handoff_pref_path() else {
        return false;
    };
    let Ok(raw) = fs::read_to_string(p) else {
        return false;
    };
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes" | "enabled"
    )
}

pub fn write_handoff_pref(enable: bool) -> std::io::Result<()> {
    let p = handoff_pref_path().ok_or_else(|| std::io::Error::other("no home directory"))?;
    if enable {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        write_atomic_durable(&p, b"1\n")
    } else {
        match fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Returns `(source, enabled)` where `source` is `"env"`, `"config"`, or `"default"`.
/// Automatic rolling handoff is strictly opt-in (OFF by default).
pub fn handoff_state() -> (&'static str, bool) {
    if let Ok(v) = std::env::var("DOTENGRAM_HANDOFF") {
        let low = v.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "0" | "false" | "off" | "no" | "none") {
            return ("env", false);
        }
        if matches!(low.as_str(), "1" | "true" | "on" | "yes" | "enabled") {
            return ("env", true);
        }
    }
    if read_handoff_pref() {
        ("config", true)
    } else {
        ("default", false)
    }
}

pub fn handoff_enabled() -> bool {
    handoff_state().1
}

pub fn handoff_status_label() -> &'static str {
    if handoff_enabled() {
        "enabled"
    } else {
        "off (opt-in)"
    }
}

pub fn cmd_handoff_toggle(action: &str) -> i32 {
    match action {
        "enable" => match write_handoff_pref(true) {
            Ok(()) => {
                let (src, eff) = handoff_state();
                println!(
                    "{}",
                    json!({
                        "cmd": "handoff",
                        "action": "enable",
                        "enabled": eff,
                        "status": handoff_status_label(),
                        "source": src,
                        "config_path": handoff_pref_path().map(|p| p.display().to_string()),
                        "ttl_secs": handoff_ttl_secs(),
                        "ok": true
                    })
                );
                0
            }
            Err(e) => {
                println!(
                    "{}",
                    json!({"cmd":"handoff","action":"enable","ok":false,"error":e.to_string()})
                );
                1
            }
        },
        "disable" => match write_handoff_pref(false) {
            Ok(()) => {
                let (src, eff) = handoff_state();
                println!(
                    "{}",
                    json!({
                        "cmd": "handoff",
                        "action": "disable",
                        "enabled": eff,
                        "status": handoff_status_label(),
                        "source": src,
                        "ok": true
                    })
                );
                0
            }
            Err(e) => {
                println!(
                    "{}",
                    json!({"cmd":"handoff","action":"disable","ok":false,"error":e.to_string()})
                );
                1
            }
        },
        "status" => {
            let (src, eff) = handoff_state();
            println!(
                "{}",
                json!({
                    "cmd": "handoff",
                    "action": "status",
                    "enabled": eff,
                    "status": handoff_status_label(),
                    "source": src,
                    "config_path": handoff_pref_path().map(|p| p.display().to_string()),
                    "ttl_secs": handoff_ttl_secs(),
                    "ok": true
                })
            );
            0
        }
        other => {
            eprintln!("handoff: unknown action '{}' (expected enable|disable|status)", other);
            1
        }
    }
}

pub fn handoff_ttl_secs() -> i64 {
    std::env::var("DOTENGRAM_HANDOFF_TTL")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|s| s.clamp(1, 604_800))
        .unwrap_or(DEFAULT_HANDOFF_TTL_SECS)
}

pub fn normalize_agent(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        "" => "unknown".to_string(),
        "codex" | "openai-codex" | "codex-cli" | "openai" => "codex".to_string(),
        "claude" | "claude-code" | "claudecode" | "claude_code" => "claude-code".to_string(),
        "opencode" | "open-code" | "open_code" => "opencode".to_string(),
        "gemini" | "gemini-cli" | "gemini_cli" | "antigravity" => "gemini".to_string(),
        "cursor" => "cursor".to_string(),
        "windsurf" => "windsurf".to_string(),
        other => {
            let clean: String = other
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(24)
                .collect();
            if clean.is_empty() {
                "unknown".to_string()
            } else {
                clean
            }
        }
    }
}

pub fn detect_agent(
    cli_agent: Option<&str>,
    payload: &serde_json::Map<String, Value>,
    event: &str,
) -> String {
    if let Some(a) = cli_agent.filter(|s| !s.trim().is_empty()) {
        return normalize_agent(a);
    }
    for key in ["agent", "client", "source_agent"] {
        if let Some(s) = payload.get(key).and_then(|v| v.as_str()) {
            let n = normalize_agent(s);
            if n != "unknown" {
                return n;
            }
        }
    }
    if let Some(tp) = payload.get("transcript_path").and_then(|v| v.as_str()) {
        let low = tp.to_ascii_lowercase();
        if low.contains("/.codex/") || low.contains("\\.codex\\") {
            return "codex".to_string();
        }
        if low.contains("/.claude/") || low.contains("\\.claude\\") {
            return "claude-code".to_string();
        }
    }
    if let Some(m) = payload.get("model").and_then(|v| v.as_str()) {
        let low = m.to_ascii_lowercase();
        if low.contains("claude") {
            return "claude-code".to_string();
        }
        if low.starts_with("gpt-")
            || low.starts_with("o1")
            || low.starts_with("o3")
            || low.starts_with("o4")
            || low.contains("codex")
        {
            return "codex".to_string();
        }
        if low.contains("gemini") {
            return "gemini".to_string();
        }
    }
    if event == "PreInvocation" || event == "BeforeAgent" {
        return "gemini".to_string();
    }
    if std::env::var_os("CODEX_SESSION_ID").is_some()
        || std::env::var_os("CODEX_THREAD_ID").is_some()
    {
        return "codex".to_string();
    }
    if std::env::var_os("CLAUDECODE").is_some()
        || std::env::var_os("CLAUDE_CODE").is_some()
        || std::env::var_os("CLAUDE_PROJECT_DIR").is_some()
    {
        return "claude-code".to_string();
    }
    if std::env::var_os("OPENCODE").is_some() || std::env::var_os("OPENCODE_SESSION").is_some() {
        return "opencode".to_string();
    }
    if std::env::var_os("GEMINI_CLI").is_some() {
        return "gemini".to_string();
    }
    if std::env::var_os("CURSOR_TRACE_ID").is_some() {
        return "cursor".to_string();
    }
    "unknown".to_string()
}

pub fn agent_display_name(agent: &str) -> String {
    match normalize_agent(agent).as_str() {
        "codex" => "Codex".to_string(),
        "claude-code" => "Claude Code".to_string(),
        "opencode" => "OpenCode".to_string(),
        "gemini" => "Gemini CLI".to_string(),
        "cursor" => "Cursor".to_string(),
        "windsurf" => "Windsurf".to_string(),
        "unknown" => "previous agent".to_string(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => "previous agent".to_string(),
            }
        }
    }
}

pub fn format_age_compact(age_secs: i64) -> String {
    let s = age_secs.max(0);
    if s < 60 {
        format!("{}s ago", s.max(1))
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else {
        format!("{}h ago", s / 3600)
    }
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    while out.ends_with(' ') {
        out.pop();
    }
    out.push('\u{2026}');
    out
}

/// Redact common credentials/API tokens inline so ephemeral handoffs never leak secrets.
fn redact_secrets(input: &str) -> Option<String> {
    if input.contains("BEGIN ") && input.contains("PRIVATE KEY") {
        return None;
    }
    let mut out = Vec::new();
    let mut redact_next = false;
    for tok in input.split_whitespace() {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let cleaned = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        let low = cleaned.to_ascii_lowercase();
        if low == "bearer" {
            out.push(tok.to_string());
            redact_next = true;
            continue;
        }
        let looks_like_key = (cleaned.starts_with("sk-") && cleaned.len() >= 16)
            || (cleaned.starts_with("ghp_") && cleaned.len() >= 20)
            || (cleaned.starts_with("gho_") && cleaned.len() >= 20)
            || (cleaned.starts_with("github_pat_") && cleaned.len() >= 24)
            || (cleaned.starts_with("AKIA") && cleaned.len() >= 16)
            || (cleaned.starts_with("AIza") && cleaned.len() >= 24)
            || (cleaned.starts_with("hf_") && cleaned.len() >= 16)
            || (cleaned.starts_with("xox") && cleaned.contains('-') && cleaned.len() >= 18);
        if looks_like_key {
            out.push("[REDACTED]".to_string());
            continue;
        }
        if let Some((k, v)) = cleaned.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if (kl.contains("secret")
                || kl.contains("token")
                || kl.contains("password")
                || kl.contains("api_key")
                || kl.contains("apikey"))
                && v.len() >= 6
            {
                out.push(format!("{}=[REDACTED]", k));
                continue;
            }
        }
        out.push(tok.to_string());
    }
    Some(out.join(" "))
}

/// Sanitize a single handoff line fail-closed (secret redaction + prompt-injection guard).
pub fn clean_handoff_line(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let redacted = redact_secrets(trimmed)?;
    let (sr, clean) = sanitize_text(&redacted);
    if sr.blocked {
        return None;
    }
    let collapsed = clean
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_start_matches(['#', '-', '*', '>', ' '])
        .trim()
        .to_string();
    if collapsed.len() < 3 {
        return None;
    }
    Some(truncate_utf8(&collapsed, max_chars))
}

fn is_injected_wrapper(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty()
        || t.starts_with("[DotEngram ")
        || t.starts_with("<environment_context>")
        || t.starts_with("<INSTRUCTIONS>")
        || t.starts_with("<permissions")
        || t.starts_with("<turn_aborted>")
        || t.starts_with("<system-reminder>")
        || t.starts_with("# AGENTS.md")
}

fn strip_code_fences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(4096));
    let mut in_fence = false;
    for line in raw.lines() {
        let t = line.trim_start();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn extract_signals_from_assistant(raw: &str) -> (Vec<String>, Vec<String>) {
    let body = strip_code_fences(raw);
    let mut decisions: Vec<String> = Vec::new();
    let mut next_steps: Vec<String> = Vec::new();
    let mut fallback_lines: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    const NEXT_CUES: &[&str] = &[
        "next step",
        "next:",
        "remaining",
        "still need",
        "todo",
        "to do",
        "pending",
        "blocked",
        "quota",
        "rate limit",
        "left to",
        "not yet",
        "follow up",
        "follow-up",
        "after this",
        "[ ]",
        "need to ",
        "needs to ",
    ];
    const DECISION_CUES: &[&str] = &[
        "decided",
        "implemented",
        "fixed",
        "updated",
        "added",
        "changed",
        "switched",
        "resolved",
        "found",
        "root cause",
        "discovered",
        "kept ",
        "wired",
        "verified",
        "migrated",
        "refactored",
        "separated",
        "configured",
        "created",
        "replaced",
    ];

    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.len() < 12 || trimmed.starts_with('|') {
            continue;
        }
        // Split long paragraphs on sentence boundaries, but keep bullets intact.
        let candidates: Vec<&str> = if trimmed.starts_with("- ")
            || trimmed.starts_with("* ")
            || trimmed.starts_with("1.")
            || trimmed.starts_with("2.")
            || trimmed.starts_with("3.")
        {
            vec![trimmed]
        } else if trimmed.len() > 180 {
            trimmed.split(". ").collect()
        } else {
            vec![trimmed]
        };

        for cand in candidates {
            let Some(clean) = clean_handoff_line(cand, 135) else {
                continue;
            };
            if clean.len() < 14 {
                continue;
            }
            let key = clean.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                continue;
            }
            if NEXT_CUES.iter().any(|c| key.contains(c)) {
                if next_steps.len() < 3 {
                    next_steps.push(clean);
                }
            } else if DECISION_CUES.iter().any(|c| key.contains(c)) {
                if decisions.len() < 3 {
                    decisions.push(clean);
                }
            } else if fallback_lines.len() < 3 && !clean.ends_with(':') {
                fallback_lines.push(clean);
            }
        }
    }

    if decisions.is_empty() {
        for fl in fallback_lines.into_iter().take(2) {
            decisions.push(fl);
        }
    }
    (decisions, next_steps)
}

fn capture_git_snapshot(cwd: &Path) -> GitSnapshot {
    let mut snap = GitSnapshot::default();
    if !cwd.is_dir() {
        return snap;
    }
    let has_git = cwd.ancestors().any(|p| p.join(".git").exists());
    if !has_git {
        return snap;
    }

    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
    {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout);
            if let Some(clean) = clean_handoff_line(raw.trim(), 64) {
                snap.branch = clean;
            }
        }
    }

    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(["status", "--porcelain"])
        .output()
    {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout);
            for line in raw.lines() {
                if line.len() < 4 {
                    continue;
                }
                let code = line[..2].trim();
                let path_part = line[3..].trim();
                if path_part.is_empty() {
                    continue;
                }
                snap.dirty_total += 1;
                if snap.dirty_files.len() < 8 {
                    let entry = format!("{} {}", if code.is_empty() { "M" } else { code }, path_part);
                    if let Some(clean) = clean_handoff_line(&entry, 64) {
                        snap.dirty_files.push(clean);
                    }
                }
            }
        }
    }

    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(["diff", "--shortstat"])
        .output()
    {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout);
            if let Some(clean) = clean_handoff_line(raw.trim(), 72) {
                snap.diff_stat = clean;
            }
        }
    }

    snap
}

fn read_head_and_tail(path: &Path) -> Option<(String, String, i64)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let len = meta.len();
    let mut f = File::open(path).ok()?;

    let head_len = (len as usize).min(MAX_TRANSCRIPT_HEAD_BYTES);
    let mut head_buf = vec![0u8; head_len];
    f.read_exact(&mut head_buf).ok()?;
    let head = String::from_utf8_lossy(&head_buf).into_owned();

    let tail = if len <= MAX_TRANSCRIPT_TAIL_BYTES {
        let mut full = Vec::with_capacity(len as usize);
        f.seek(SeekFrom::Start(0)).ok()?;
        f.read_to_end(&mut full).ok()?;
        String::from_utf8_lossy(&full).into_owned()
    } else {
        let start = len - MAX_TRANSCRIPT_TAIL_BYTES;
        f.seek(SeekFrom::Start(start)).ok()?;
        let mut tail_buf = Vec::with_capacity(MAX_TRANSCRIPT_TAIL_BYTES as usize);
        f.read_to_end(&mut tail_buf).ok()?;
        // Skip first partial line
        if let Some(nl) = tail_buf.iter().position(|&b| b == b'\n') {
            String::from_utf8_lossy(&tail_buf[nl + 1..]).into_owned()
        } else {
            String::from_utf8_lossy(&tail_buf).into_owned()
        }
    };
    Some((head, tail, mtime))
}

fn extract_content_text(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(obj) = item.as_object() {
                    let kind = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if matches!(kind, "" | "text" | "input_text" | "output_text") {
                        if let Some(t) = obj.get("text").and_then(|v| v.as_str()) {
                            if !t.trim().is_empty() {
                                parts.push(t.trim());
                            }
                        }
                    }
                } else if let Some(s) = item.as_str() {
                    if !s.trim().is_empty() {
                        parts.push(s.trim());
                    }
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn parse_transcript_file(path: &Path, hint_agent: &str) -> Option<ParsedTranscript> {
    let (head, tail, mtime) = read_head_and_tail(path)?;
    let mut pt = ParsedTranscript {
        agent: normalize_agent(hint_agent),
        mtime,
        ..Default::default()
    };

    // Inspect head for session_meta / cwd / session_id / branch
    for line in head.lines().take(24) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(obj) = v.as_object() else {
            continue;
        };
        // Codex format
        if obj.get("type").and_then(|x| x.as_str()) == Some("session_meta") {
            if pt.agent == "unknown" {
                pt.agent = "codex".to_string();
            }
            if let Some(p) = obj.get("payload").and_then(|x| x.as_object()) {
                if pt.cwd.is_empty() {
                    if let Some(c) = p.get("cwd").and_then(|x| x.as_str()) {
                        pt.cwd = c.to_string();
                    }
                }
                if pt.session_id.is_empty() {
                    if let Some(sid) = p
                        .get("session_id")
                        .or_else(|| p.get("id"))
                        .and_then(|x| x.as_str())
                    {
                        pt.session_id = sid.to_string();
                    }
                }
                if pt.branch.is_empty() {
                    if let Some(br) = p
                        .get("git")
                        .and_then(|g| g.get("branch"))
                        .and_then(|x| x.as_str())
                    {
                        pt.branch = br.to_string();
                    }
                }
            }
        }
        // Claude Code format
        if pt.cwd.is_empty() {
            if let Some(c) = obj.get("cwd").and_then(|x| x.as_str()) {
                pt.cwd = c.to_string();
            }
        }
        if pt.session_id.is_empty() {
            if let Some(sid) = obj
                .get("sessionId")
                .or_else(|| obj.get("session_id"))
                .and_then(|x| x.as_str())
            {
                pt.session_id = sid.to_string();
            }
        }
        if pt.branch.is_empty() {
            if let Some(br) = obj.get("gitBranch").and_then(|x| x.as_str()) {
                pt.branch = br.to_string();
            }
        }
    }

    let mut user_msgs: Vec<String> = Vec::new();
    let mut assistant_msgs: Vec<String> = Vec::new();
    let mut quota_or_error_note: Option<String> = None;

    for line in tail.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(obj) = v.as_object() else {
            continue;
        };
        let kind = obj.get("type").and_then(|x| x.as_str()).unwrap_or("");

        // Codex records
        match kind {
            "turn_context" => {
                if let Some(p) = obj.get("payload").and_then(|x| x.as_object()) {
                    if let Some(c) = p.get("cwd").and_then(|x| x.as_str()) {
                        pt.cwd = c.to_string();
                    }
                }
            }
            "response_item" => {
                if let Some(p) = obj.get("payload").and_then(|x| x.as_object()) {
                    if p.get("type").and_then(|x| x.as_str()) == Some("message") {
                        let role = p.get("role").and_then(|x| x.as_str()).unwrap_or("");
                        let txt = p
                            .get("content")
                            .map(extract_content_text)
                            .unwrap_or_default();
                        if role == "user" && !is_injected_wrapper(&txt) {
                            user_msgs.push(txt);
                        } else if role == "assistant" && !txt.trim().is_empty() {
                            assistant_msgs.push(txt);
                        }
                    }
                }
            }
            "event_msg" => {
                if let Some(p) = obj.get("payload").and_then(|x| x.as_object()) {
                    let ptype = p.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    match ptype {
                        "user_message" => {
                            let txt = p
                                .get("message")
                                .or_else(|| p.get("text"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("");
                            if !is_injected_wrapper(txt) {
                                user_msgs.push(txt.to_string());
                            }
                        }
                        "agent_message" => {
                            let txt = p
                                .get("message")
                                .or_else(|| p.get("text"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("");
                            if !txt.trim().is_empty() {
                                assistant_msgs.push(txt.to_string());
                            }
                        }
                        "task_complete" => {
                            if let Some(last) = p.get("last_agent_message").and_then(|x| x.as_str())
                            {
                                if !last.trim().is_empty() {
                                    assistant_msgs.push(last.to_string());
                                }
                            }
                            if let Some(err) = p.get("error") {
                                if let Some(es) = err.as_str().filter(|s| !s.trim().is_empty()) {
                                    quota_or_error_note = Some(es.to_string());
                                } else if err.is_object() {
                                    if let Some(es) = err
                                        .get("message")
                                        .or_else(|| err.get("code"))
                                        .and_then(|x| x.as_str())
                                    {
                                        quota_or_error_note = Some(es.to_string());
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            // Claude Code records (`type: "user" | "assistant"`)
            "user" | "assistant" => {
                if pt.agent == "unknown" {
                    pt.agent = "claude-code".to_string();
                }
                if obj.get("isMeta").and_then(|x| x.as_bool()) == Some(true) {
                    continue;
                }
                if let Some(c) = obj.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        pt.cwd = c.to_string();
                    }
                }
                if let Some(sid) = obj
                    .get("sessionId")
                    .or_else(|| obj.get("session_id"))
                    .and_then(|x| x.as_str())
                {
                    if !sid.is_empty() {
                        pt.session_id = sid.to_string();
                    }
                }
                let txt = obj
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .or_else(|| obj.get("content"))
                    .map(extract_content_text)
                    .unwrap_or_default();
                if kind == "user" && !is_injected_wrapper(&txt) {
                    user_msgs.push(txt);
                } else if kind == "assistant" && !txt.trim().is_empty() {
                    assistant_msgs.push(txt);
                }
            }
            _ => {}
        }
    }

    // Latest substantive user prompt becomes active goal.
    for um in user_msgs.iter().rev() {
        let cleaned_prompt = crate::hook::extract_clean_prompt(um);
        if let Some(g) = clean_handoff_line(&cleaned_prompt, 155) {
            if g.len() >= 8 {
                pt.goal = g;
                break;
            }
        }
    }

    // Extract decisions & next steps from the last 2-3 assistant replies.
    let mut decisions = Vec::new();
    let mut next_steps = Vec::new();
    for am in assistant_msgs.iter().rev().take(3) {
        let (d, n) = extract_signals_from_assistant(am);
        for item in d {
            if decisions.len() < 3 && !decisions.contains(&item) {
                decisions.push(item);
            }
        }
        for item in n {
            if next_steps.len() < 3 && !next_steps.contains(&item) {
                next_steps.push(item);
            }
        }
    }
    if let Some(err_note) = quota_or_error_note {
        let low = err_note.to_ascii_lowercase();
        let summary = if low.contains("quota") || low.contains("rate") || low.contains("limit") {
            "Previous turn was interrupted by quota/rate limit — resume remaining work."
        } else {
            "Previous turn ended with an error — inspect status and continue."
        };
        if next_steps.len() < 3 && !next_steps.iter().any(|s| s == summary) {
            next_steps.insert(0, summary.to_string());
            next_steps.truncate(3);
        }
    }

    pt.decisions = decisions;
    pt.next_steps = next_steps;

    if pt.goal.is_empty() && pt.decisions.is_empty() && pt.next_steps.is_empty() {
        return None;
    }
    Some(pt)
}

fn collect_jsonl_files(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<(i64, PathBuf)>) {
    if depth > max_depth {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            collect_jsonl_files(&p, depth + 1, max_depth, out);
        } else if ft.is_file() && p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.push((mtime, p));
        }
    }
}

fn path_matches_repo(transcript_cwd: &str, repo_root: &Path, worktree_root: &Path) -> bool {
    if transcript_cwd.is_empty() {
        return false;
    }
    let tc = Path::new(transcript_cwd);
    if tc == repo_root || tc == worktree_root {
        return true;
    }
    if let Ok(common) = common_repo_root(tc) {
        if common == repo_root {
            return true;
        }
    }
    if let Ok(canon) = tc.canonicalize() {
        if canon == repo_root || canon == worktree_root || canon.starts_with(repo_root) {
            return true;
        }
    }
    false
}

fn discover_newer_local_transcript(
    loc: &Location,
    current_session_id: &str,
    current_transcript_path: Option<&str>,
    min_mtime_exclusive: i64,
    ttl_secs: i64,
) -> Option<ParsedTranscript> {
    let now = now_epoch();
    let cutoff = now - ttl_secs;
    let mut candidates: Vec<(i64, PathBuf, &'static str)> = Vec::new();

    // 1. Codex sessions (`$CODEX_HOME/sessions` or `~/.codex/sessions`)
    let codex_sessions = std::env::var_os("CODEX_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".codex")))
        .map(|d| d.join("sessions"));
    if let Some(cs) = codex_sessions.filter(|p| p.is_dir()) {
        let mut files = Vec::new();
        collect_jsonl_files(&cs, 0, 4, &mut files);
        for (mt, p) in files {
            if mt >= cutoff && mt > min_mtime_exclusive {
                candidates.push((mt, p, "codex"));
            }
        }
    }

    // 2. Claude Code sessions (`$CLAUDE_CONFIG_DIR/projects` or `~/.claude/projects`)
    let claude_projects = std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".claude")))
        .map(|d| d.join("projects"));
    if let Some(cp) = claude_projects.filter(|p| p.is_dir()) {
        let mut files = Vec::new();
        collect_jsonl_files(&cp, 0, 2, &mut files);
        for (mt, p) in files {
            if mt >= cutoff && mt > min_mtime_exclusive {
                candidates.push((mt, p, "claude-code"));
            }
        }
    }

    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    let cur_tp_canon = current_transcript_path
        .filter(|s| !s.is_empty())
        .and_then(|s| Path::new(s).canonicalize().ok());

    for (_, path, hint_agent) in candidates.into_iter().take(MAX_CANDIDATE_TRANSCRIPTS) {
        if let Some(ref ctp) = cur_tp_canon {
            if path.canonicalize().ok().as_ref() == Some(ctp) {
                continue;
            }
        }
        let Some(pt) = parse_transcript_file(&path, hint_agent) else {
            continue;
        };
        if !current_session_id.is_empty() && pt.session_id == current_session_id {
            continue;
        }
        if !path_matches_repo(&pt.cwd, &loc.repo_root, &loc.worktree_root) {
            continue;
        }
        return Some(pt);
    }
    None
}

pub fn handoff_json_path(state_dir: &Path) -> PathBuf {
    state_dir.join("handoff.json")
}

pub fn handoff_slot_md_path(state_dir: &Path) -> PathBuf {
    state_dir.join("slots").join("latest.md")
}

pub fn load_handoff(state_dir: &Path) -> Option<RollingHandoff> {
    let raw = fs::read_to_string(handoff_json_path(state_dir)).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    RollingHandoff::from_json_value(&val)
}

fn save_handoff_locked(state_dir: &Path, h: &RollingHandoff) -> std::io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let bytes = serde_json::to_vec_pretty(&h.to_json_value())?;
    let jp = handoff_json_path(state_dir);
    write_atomic_durable(&jp, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&jp, fs::Permissions::from_mode(0o600));
    }

    // Also mirror human-readable markdown to `slots/latest.md` for `dotengram resume` / inspection.
    if let Some(rendered) = render_boot_card(h, now_epoch()) {
        let sdir = state_dir.join("slots");
        let _ = fs::create_dir_all(&sdir);
        let _ = write_atomic_durable(
            &handoff_slot_md_path(state_dir),
            format!("{}\n", rendered.context_block).as_bytes(),
        );
    }
    Ok(())
}

fn worktree_label(worktree: &Path, repo_root: &Path) -> String {
    if worktree == repo_root {
        return String::new();
    }
    worktree
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| clean_handoff_line(s, 48))
        .unwrap_or_default()
}

/// Capture/update the ephemeral rolling handoff on a `Stop` hook event.
pub fn record_stop_handoff(
    loc: &Location,
    cwd: &Path,
    agent: &str,
    session_id: &str,
    last_assistant_message: Option<&str>,
    transcript_path: Option<&str>,
) -> Option<RollingHandoff> {
    if !handoff_enabled() {
        return None;
    }
    let state_dir = loc.project_state_dir()?;
    let _ = fs::create_dir_all(&state_dir);
    let _lock = FileLock::open(&state_dir.join("handoff.lock"), true, false).ok();

    let prev = load_handoff(&state_dir);
    let norm_agent = normalize_agent(agent);
    let git = capture_git_snapshot(cwd);
    let now = now_epoch();
    let ttl = handoff_ttl_secs();

    let parsed_tx = transcript_path
        .filter(|p| !p.is_empty())
        .map(Path::new)
        .filter(|p| p.is_file())
        .and_then(|p| parse_transcript_file(p, &norm_agent));

    let mut decisions = Vec::new();
    let mut next_steps = Vec::new();

    // Prefer immediate `last_assistant_message` (no async transcript lag), then enrich from transcript.
    if let Some(msg) = last_assistant_message.filter(|s| !s.trim().is_empty()) {
        let (d, n) = extract_signals_from_assistant(msg);
        decisions.extend(d);
        next_steps.extend(n);
    }

    let mut goal = String::new();
    let mut source_mtime = now;
    if let Some(ref pt) = parsed_tx {
        if !pt.goal.is_empty() {
            goal = pt.goal.clone();
        }
        for d in &pt.decisions {
            if decisions.len() < 3 && !decisions.contains(d) {
                decisions.push(d.clone());
            }
        }
        for n in &pt.next_steps {
            if next_steps.len() < 3 && !next_steps.contains(n) {
                next_steps.push(n.clone());
            }
        }
        if pt.mtime > 0 {
            source_mtime = pt.mtime;
        }
    }

    // Carry forward prior goal/decisions within the same session if this Stop turn was brief.
    if let Some(ref p) = prev {
        let same_session = !session_id.is_empty() && p.session_id == session_id;
        let fresh = (now - p.updated_epoch) <= p.ttl_secs.max(60);
        if same_session && fresh {
            if goal.is_empty() && !p.goal.is_empty() {
                goal = p.goal.clone();
            }
            for d in &p.decisions {
                if decisions.len() < 3 && !decisions.contains(d) {
                    decisions.push(d.clone());
                }
            }
        }
    }

    let branch = if !git.branch.is_empty() {
        git.branch
    } else if let Some(ref pt) = parsed_tx {
        clean_handoff_line(&pt.branch, 64).unwrap_or_default()
    } else {
        String::new()
    };

    if goal.is_empty() && decisions.is_empty() && next_steps.is_empty() && git.dirty_files.is_empty()
    {
        return None;
    }

    let eff_sid = if !session_id.is_empty() {
        session_id.to_string()
    } else {
        parsed_tx
            .as_ref()
            .map(|p| p.session_id.clone())
            .unwrap_or_default()
    };

    let mut consumed_by = Vec::new();
    if !eff_sid.is_empty() {
        consumed_by.push(format!("{}:{}", norm_agent, eff_sid));
    }

    let h = RollingHandoff {
        version: 1,
        last_agent: norm_agent,
        session_id: eff_sid,
        updated_epoch: now,
        ttl_secs: ttl,
        repo_root: loc.repo_root.display().to_string(),
        worktree: worktree_label(&loc.worktree_root, &loc.repo_root),
        branch,
        dirty_files: git.dirty_files,
        diff_stat: git.diff_stat,
        goal,
        decisions,
        next_steps,
        source: "stop_hook".to_string(),
        source_mtime,
        consumed_by,
    };

    if save_handoff_locked(&state_dir, &h).is_ok() {
        Some(h)
    } else {
        None
    }
}

/// Mirror a manual `dotengram save latest` into the rolling handoff so the next agent picks it up automatically.
pub fn record_manual_save_handoff(
    repo_dir: &Path,
    goal_opt: Option<&str>,
    active_opt: Option<&str>,
) {
    if !handoff_enabled() {
        return;
    }
    let Ok(loc) = crate::discovery::resolve(repo_dir, None) else {
        return;
    };
    let Some(state_dir) = loc.project_state_dir() else {
        return;
    };
    let _ = fs::create_dir_all(&state_dir);
    let _lock = FileLock::open(&state_dir.join("handoff.lock"), true, false).ok();

    let goal = goal_opt
        .and_then(|g| clean_handoff_line(g, 155))
        .unwrap_or_default();
    let mut next_steps = Vec::new();
    if let Some(a) = active_opt.and_then(|s| clean_handoff_line(s, 135)) {
        next_steps.push(a);
    }
    let git = capture_git_snapshot(repo_dir);
    if goal.is_empty() && next_steps.is_empty() && git.dirty_files.is_empty() {
        return;
    }
    let now = now_epoch();
    let h = RollingHandoff {
        version: 1,
        last_agent: detect_agent(None, &serde_json::Map::new(), ""),
        session_id: String::new(),
        updated_epoch: now,
        ttl_secs: handoff_ttl_secs(),
        repo_root: loc.repo_root.display().to_string(),
        worktree: worktree_label(&loc.worktree_root, &loc.repo_root),
        branch: git.branch,
        dirty_files: git.dirty_files,
        diff_stat: git.diff_stat,
        goal,
        decisions: Vec::new(),
        next_steps,
        source: "manual_save".to_string(),
        source_mtime: now,
        consumed_by: Vec::new(),
    };
    let _ = save_handoff_locked(&state_dir, &h);
}

/// Check if a fresh rolling handoff (from `Stop` hook, manual save, or local quota-crash transcript
/// fallback) should be injected once into the current session/agent, and mark it consumed.
pub fn consume_handoff_for_session(
    loc: &Location,
    cwd: &Path,
    current_agent: &str,
    current_session_id: &str,
    current_transcript_path: Option<&str>,
    is_session_start: bool,
) -> Option<RenderedHandoff> {
    if !handoff_enabled() {
        return None;
    }
    let state_dir = loc.project_state_dir()?;
    let now = now_epoch();
    let ttl = handoff_ttl_secs();
    let norm_cur_agent = normalize_agent(current_agent);

    // Fast path: if `handoff.json` exists and this exact session already consumed or authored it,
    // skip locking and transcript scanning completely (~0.05 ms).
    if !current_session_id.is_empty() {
        let fast_key = format!("{}:{}", norm_cur_agent, current_session_id);
        if let Some(existing) = load_handoff(&state_dir) {
            if existing.session_id == current_session_id
                || existing.consumed_by.iter().any(|k| k == &fast_key)
            {
                return None;
            }
        }
    }

    let _ = fs::create_dir_all(&state_dir);
    let _lock = FileLock::open(&state_dir.join("handoff.lock"), true, false).ok();

    let mut handoff_opt = load_handoff(&state_dir);
    let existing_mtime = handoff_opt
        .as_ref()
        .map(|h| h.source_mtime.max(h.updated_epoch))
        .unwrap_or(0);

    // Local quota-crash fallback: check if another session's Codex or Claude Code transcript on
    // disk for this repo is newer than our stored checkpoint.
    if let Some(pt) = discover_newer_local_transcript(
        loc,
        current_session_id,
        current_transcript_path,
        existing_mtime,
        ttl,
    ) {
        let git = capture_git_snapshot(cwd);
        let branch = if !git.branch.is_empty() {
            git.branch
        } else {
            clean_handoff_line(&pt.branch, 64).unwrap_or_default()
        };
        let mut consumed_by = Vec::new();
        if !pt.session_id.is_empty() {
            consumed_by.push(format!("{}:{}", pt.agent, pt.session_id));
        }
        let synth = RollingHandoff {
            version: 1,
            last_agent: pt.agent,
            session_id: pt.session_id,
            updated_epoch: if pt.mtime > 0 { pt.mtime } else { now },
            ttl_secs: ttl,
            repo_root: loc.repo_root.display().to_string(),
            worktree: worktree_label(&loc.worktree_root, &loc.repo_root),
            branch,
            dirty_files: git.dirty_files,
            diff_stat: git.diff_stat,
            goal: pt.goal,
            decisions: pt.decisions,
            next_steps: pt.next_steps,
            source: "transcript_fallback".to_string(),
            source_mtime: pt.mtime,
            consumed_by,
        };
        let _ = save_handoff_locked(&state_dir, &synth);
        handoff_opt = Some(synth);
    }

    let mut h = handoff_opt?;
    let eff_ttl = if h.ttl_secs > 0 { h.ttl_secs } else { ttl };
    if now - h.updated_epoch > eff_ttl {
        return None;
    }

    // Never hand off a session's own checkpoint back to itself.
    if !current_session_id.is_empty() && h.session_id == current_session_id {
        return None;
    }

    let consumer_key = if !current_session_id.is_empty() {
        format!("{}:{}", norm_cur_agent, current_session_id)
    } else {
        format!("{}:anon:{}", norm_cur_agent, h.updated_epoch)
    };
    if h.consumed_by.iter().any(|k| k == &consumer_key) {
        return None;
    }

    // Decide whether this invocation represents a handoff boundary:
    // - Always on `SessionStart`
    // - Always on a cross-agent switch (`last_agent != current_agent`)
    // - Always when a distinct `session_id` starts (e.g. fresh session after quota reset)
    // - Always after an explicit manual save
    // - Skip anonymous same-agent `UserPromptSubmit` to avoid noisy repeat triggers.
    let agent_switched = h.last_agent != norm_cur_agent;
    let new_named_session = !current_session_id.is_empty() && current_session_id != h.session_id;
    if !(is_session_start || agent_switched || new_named_session || h.source == "manual_save") {
        return None;
    }

    // Refresh live git status/diff so the receiving agent sees any edits made right before crash.
    let live_git = capture_git_snapshot(cwd);
    if !live_git.branch.is_empty() {
        h.branch = live_git.branch;
    }
    if !live_git.dirty_files.is_empty() {
        h.dirty_files = live_git.dirty_files;
    }
    if !live_git.diff_stat.is_empty() {
        h.diff_stat = live_git.diff_stat;
    }

    let rendered = render_boot_card(&h, now)?;

    h.consumed_by.push(consumer_key);
    if h.consumed_by.len() > 32 {
        let drain_n = h.consumed_by.len() - 32;
        h.consumed_by.drain(0..drain_n);
    }
    let _ = save_handoff_locked(&state_dir, &h);
    Some(rendered)
}

/// Render a <= 250-token security-sanitized handoff boot card.
/// Runs both per-field sanitization and bundle-level collusion checks fail-closed.
pub fn render_boot_card(h: &RollingHandoff, now_ep: i64) -> Option<RenderedHandoff> {
    let agent_label = agent_display_name(&h.last_agent);
    let age_label = format_age_compact(now_ep - h.updated_epoch);

    let clean_branch = clean_handoff_line(&h.branch, 48).unwrap_or_default();
    let clean_wt = clean_handoff_line(&h.worktree, 48).unwrap_or_default();
    let clean_goal = clean_handoff_line(&h.goal, 155).unwrap_or_default();
    let clean_decisions: Vec<String> = h
        .decisions
        .iter()
        .filter_map(|d| clean_handoff_line(d, 130))
        .take(3)
        .collect();
    let clean_next: Vec<String> = h
        .next_steps
        .iter()
        .filter_map(|n| clean_handoff_line(n, 120))
        .take(3)
        .collect();
    let clean_files: Vec<String> = h
        .dirty_files
        .iter()
        .filter_map(|f| clean_handoff_line(f, 56))
        .take(6)
        .collect();
    let clean_diff = clean_handoff_line(&h.diff_stat, 68).unwrap_or_default();

    if clean_goal.is_empty()
        && clean_decisions.is_empty()
        && clean_next.is_empty()
        && clean_files.is_empty()
    {
        return None;
    }

    let header = if !clean_branch.is_empty() {
        format!(
            "[DotEngram Handoff \u{2014} from {} ({} \u{00B7} branch: {})]",
            agent_label, age_label, clean_branch
        )
    } else {
        format!(
            "[DotEngram Handoff \u{2014} from {} ({})]",
            agent_label, age_label
        )
    };

    let mut lines: Vec<String> = vec![header];
    let mut preview_lines: Vec<String> = Vec::new();
    let mut cur_toks = est_tokens(&lines[0]);

    let mut push_if_fits = |line: String, preview: bool| -> bool {
        let lt = est_tokens(&line);
        if cur_toks + lt > HANDOFF_MAX_TOKENS {
            return false;
        }
        if preview && preview_lines.len() < 3 {
            preview_lines.push(line.clone());
        }
        cur_toks += lt;
        lines.push(line);
        true
    };

    if !clean_goal.is_empty() {
        push_if_fits(format!("Goal: {}", clean_goal), true);
    }
    if !clean_decisions.is_empty() {
        let mut added_hdr = false;
        for d in &clean_decisions {
            if !added_hdr {
                if !push_if_fits("Decisions:".to_string(), false) {
                    break;
                }
                added_hdr = true;
            }
            if !push_if_fits(format!("- {}", d), true) {
                break;
            }
        }
    }
    if !clean_next.is_empty() {
        let mut added_hdr = false;
        for n in &clean_next {
            if !added_hdr {
                if !push_if_fits("Next:".to_string(), false) {
                    break;
                }
                added_hdr = true;
            }
            if !push_if_fits(format!("- {}", n), true) {
                break;
            }
        }
    }
    if !clean_files.is_empty() || !clean_wt.is_empty() || !clean_diff.is_empty() {
        let mut ws_parts: Vec<String> = Vec::new();
        if !clean_wt.is_empty() {
            ws_parts.push(format!("worktree={}", clean_wt));
        }
        if !clean_files.is_empty() {
            ws_parts.push(format!("dirty: {}", clean_files.join(", ")));
        }
        if !clean_diff.is_empty() {
            ws_parts.push(clean_diff);
        }
        if !ws_parts.is_empty() {
            push_if_fits(format!("Workspace: {}", ws_parts.join(" \u{00B7} ")), false);
        }
    }

    // Fail-closed bundle-level security verification across all assembled lines.
    let line_refs: Vec<&str> = lines.iter().map(|s| s.as_str()).collect();
    if sanitize_bundle(&line_refs).blocked {
        return None;
    }

    let context_block = lines.join("\n");
    let est_toks = est_tokens(&context_block).min(HANDOFF_MAX_TOKENS);
    let badge_summary = format!(
        "handed off from {} ({} \u{00B7} {} tok)",
        agent_label, age_label, est_toks
    );
    Some(RenderedHandoff {
        context_block,
        badge_summary,
        est_tokens: est_toks,
        agent_label,
        age_label,
        preview_lines,
    })
}
