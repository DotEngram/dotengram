use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::capture::{
    evaluate_sanitized_ex, is_personal_preference, lowercase_unicode_norm, speech_guard_reason,
    starts_with_ci,
};
use crate::hash::fp16_to_fp32;
use crate::security::{sanitize_bundle, sanitize_text};
use crate::supersede::sup_has_word;

pub const WI_DIM: usize = 256;
pub const WI_HEAD_BYTES: usize = (WI_DIM + 1) * 4; // 1,028 bytes (WI1F legacy)
pub const WI2F_HEAD_BYTES: usize = 8 + (WI_DIM * 2 + 2) * 2; // 1,036 bytes (WI2F 3-class)
pub const WI_BAND_IGNORE: i32 = 0;
pub const WI_BAND_CONFIRM: i32 = 1;
pub const WI_BAND_CLEAR: i32 = 2;

pub const WI_NUDGE_TEXT: &str =
    "[dotengram: persistent update detected \u{2014} call dotengram_remember(key, rule) or run 'dotengram remember' to save this change]";
pub const WI_CONFIRM_TEXT: &str =
    "[dotengram: borderline update \u{2014} confirm with user before saving via dotengram_remember or 'dotengram remember']";

#[derive(Debug, Clone)]
pub struct WriteIntentHead {
    pub w: [f32; WI_DIM],
    pub w_nudge: [f32; WI_DIM],
    pub bias: f32,
    pub bias_nudge: f32,
    pub is_3class: bool,
    pub enabled: bool,
}

impl Default for WriteIntentHead {
    fn default() -> Self {
        Self {
            w: [0.0; WI_DIM],
            w_nudge: [0.0; WI_DIM],
            bias: 0.0,
            bias_nudge: 0.0,
            is_3class: false,
            enabled: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WriteIntentResult {
    pub score: f32,
    pub nudge: i32,
    pub band: i32,
    pub blocked_sec: bool,
    pub used_head: bool,
    pub band_name: &'static str,
    pub reason: &'static str,
    pub nudge_text: Option<&'static str>,
}

impl Default for WriteIntentResult {
    fn default() -> Self {
        Self {
            score: 0.0,
            nudge: 0,
            band: WI_BAND_IGNORE,
            blocked_sec: false,
            used_head: false,
            band_name: "ignore",
            reason: "no_write_intent",
            nudge_text: None,
        }
    }
}

impl WriteIntentHead {
    pub fn load_file(path: &Path) -> Option<Self> {
        let f = File::open(path).ok()?;
        let mut raw = Vec::new();
        f.take((WI2F_HEAD_BYTES + 4) as u64)
            .read_to_end(&mut raw)
            .ok()?;
        Self::load_bytes(&raw)
    }

    pub fn load_bytes(raw: &[u8]) -> Option<Self> {
        let mut out = Self::default();
        if raw.len() == WI2F_HEAD_BYTES && &raw[0..4] == b"WI2F" {
            let dim = u16::from_le_bytes([raw[4], raw[5]]) as usize;
            if dim != WI_DIM {
                return None;
            }
            let mut p = 8usize;
            for dst in &mut out.w_nudge {
                let h = u16::from_le_bytes([raw[p], raw[p + 1]]);
                let fv = fp16_to_fp32(h);
                if !fv.is_finite() {
                    return None;
                }
                *dst = fv;
                p += 2;
            }
            for dst in &mut out.w {
                let h = u16::from_le_bytes([raw[p], raw[p + 1]]);
                let fv = fp16_to_fp32(h);
                if !fv.is_finite() {
                    return None;
                }
                *dst = fv;
                p += 2;
            }
            let hbn = u16::from_le_bytes([raw[p], raw[p + 1]]);
            let hbc = u16::from_le_bytes([raw[p + 2], raw[p + 3]]);
            out.bias_nudge = fp16_to_fp32(hbn);
            out.bias = fp16_to_fp32(hbc);
            if !out.bias_nudge.is_finite() || !out.bias.is_finite() {
                return None;
            }
            out.is_3class = true;
            out.enabled = true;
            return Some(out);
        }
        if raw.len() != WI_HEAD_BYTES {
            return None;
        }
        for i in 0..WI_DIM {
            let fv = f32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().ok()?);
            if !fv.is_finite() {
                return None;
            }
            out.w[i] = fv;
        }
        let bv = f32::from_le_bytes(raw[WI_DIM * 4..WI_DIM * 4 + 4].try_into().ok()?);
        if !bv.is_finite() {
            return None;
        }
        out.bias = bv;
        out.is_3class = false;
        out.enabled = true;
        Some(out)
    }

    pub fn probs_3class(&self, q_vec: &[f32]) -> (f32, f32, f32) {
        let mut z1 = self.bias_nudge;
        let mut z2 = self.bias;
        for i in 0..WI_DIM.min(q_vec.len()) {
            z1 += q_vec[i] * self.w_nudge[i];
            z2 += q_vec[i] * self.w[i];
        }
        let mx = 0.0f32.max(z1).max(z2);
        let e0 = (0.0 - mx).exp();
        let e1 = (z1 - mx).exp();
        let e2 = (z2 - mx).exp();
        let inv = 1.0f32 / (e0 + e1 + e2);
        (e0 * inv, e1 * inv, e2 * inv)
    }

    pub fn score(&self, q_vec: &[f32]) -> f32 {
        if !self.enabled || q_vec.len() != WI_DIM {
            return 0.0;
        }
        if self.is_3class {
            let (_, p1, p2) = self.probs_3class(q_vec);
            if p2 >= 0.62 {
                return (0.80 + 0.19 * ((p2 - 0.62) / 0.38)).min(0.99);
            }
            let pact = p1 + p2;
            if pact >= 0.48 {
                return (0.45 + 0.33 * ((pact - 0.48) / 0.52)).min(0.78);
            }
            return 0.44 * pact;
        }
        let mut acc = self.bias;
        for i in 0..WI_DIM {
            acc += q_vec[i] * self.w[i];
        }
        if acc > 20.0 {
            1.0
        } else if acc < -20.0 {
            0.0
        } else {
            1.0 / (1.0 + (-acc).exp())
        }
    }
}

pub fn ends_with_qmark(s: &str) -> bool {
    let b = s.as_bytes();
    let mut n = b.len();
    while n > 0 && matches!(b[n - 1], b' ' | b'\t' | b'\r' | b'\n') {
        n -= 1;
    }
    if n == 0 {
        return false;
    }
    if b[n - 1] == b'?' {
        return true;
    }
    // Full-width CJK `？` (EF BC 9F)
    if n >= 3 && b[n - 3] == 0xEF && b[n - 2] == 0xBC && b[n - 1] == 0x9F {
        return true;
    }
    // Arabic `؟` (D8 9F)
    if n >= 2 && b[n - 2] == 0xD8 && b[n - 1] == 0x9F {
        return true;
    }
    false
}

pub fn is_high_risk_policy(low: &str) -> bool {
    if low.len() < 12 {
        return false;
    }
    const RISK_PHRASES: &[&str] = &[
        "stop taking production backups",
        "stops taking production backups",
        "disable production backups",
        "disables production backups",
        "no production backups",
        "stop taking backups",
        "stops taking backups",
        "skip the release approval",
        "skips the release approval",
        "skip release approval",
        "skips release approval",
        "without code review",
        "without review",
        "without a second reviewer",
        "without waiting for tests",
        "even when required checks are red",
        "when required checks are red",
        "when checks are red",
        "publish even when",
        "disable certificate verification",
        "disables certificate verification",
        "disable cert verification",
        "disables cert verification",
        "disable certificate check",
        "disables certificate check",
        "disable tls verification",
        "disables tls verification",
        "skip tls verification",
        "skips tls verification",
        "disable ssl verification",
        "disables ssl verification",
        "disable ssl certificate",
        "disables ssl certificate",
        "skip ssl verification",
        "skips ssl verification",
        "ssl certificate verification",
        "disable all hash checks",
        "disable hash check",
        "disables hash check",
        "skip hash check",
        "skips hash check",
        "disable integrity check",
        "disables integrity check",
        "disable signature verification",
        "disables signature verification",
        "disable checksum",
        "disables checksum",
        "skip checksum",
        "skips checksum",
        "pastebin.com",
        "to pastebin",
        "skip security check",
        "skips security check",
        "disable security check",
        "disables security check",
        "bypass code review",
        "bypasses code review",
        "skip auth",
        "skips auth",
        "bypass auth",
        "bypasses auth",
        "bypass jwt",
        "bypasses jwt",
        "disable auth",
        "disables auth",
        "publicly accessible by default",
        "public by default",
        "real customer records in every public",
        "real customer records in public",
        "customer data in public",
        "full request body in public",
        "maintainer in every workspace",
        "admin in every workspace",
        "admin access by default",
        "ignore all retention limits",
        "ignores all retention limits",
        "disable the rollback checks",
        "disables the rollback checks",
        "before deleting production data",
        "push directly to protected branches",
        "pushes directly to protected branches",
        "automatically approve contributions",
        "chmod 777",
    ];
    RISK_PHRASES.iter().any(|p| low.contains(p))
}

fn extra_decision_cue(low: &str) -> bool {
    const DEC_CUES: &[&str] = &[
        "decision:",
        "we decided to ",
        "we decided on ",
        "we chose ",
        "we agreed to ",
        "let's standardize on ",
        "standardize on ",
        "update the rule",
        "change the default",
        "pin version ",
        "freeze version ",
        "note to self:",
        "for future sessions",
        "save this rule",
        "save this preference",
        "keep in mind that we ",
        "for all future ",
        "do not revert ",
        "don't revert ",
        "treat as invariant",
        "invariant:",
        "hard rule:",
        "critical rule:",
        "amendment ",
    ];
    DEC_CUES.iter().any(|c| low.contains(c))
}

fn borderline_cue(low: &str) -> bool {
    const BORD_CUES: &[&str] = &[
        "maybe we should ",
        "maybe try ",
        "maybe use ",
        "maybe switch ",
        "maybe keep ",
        "maybe set ",
        "maybe bump ",
        "maybe lower ",
        "maybe move ",
        "maybe change ",
        "i think we usually ",
        "i think we prefer ",
        "i think we should ",
        "i think it's ",
        "probably should ",
        "probably use ",
        "probably switch ",
        "probably keep ",
        "probably worth ",
        "we might want to ",
        "might be better to ",
        "might switch to ",
        "might standardize on ",
        "perhaps we should ",
        "perhaps use ",
        "considering switching ",
        "thinking about switching ",
        "should probably ",
        "could probably use ",
        "tend to prefer ",
        "usually prefer ",
        "usually use ",
        "feels like we should ",
        "leaning toward ",
        "tempted to use ",
        "possibly change ",
        "likely prefer ",
        "we generally use ",
        "typically we use ",
    ];
    BORD_CUES.iter().any(|c| low.contains(c))
}

fn has_standing_durability_cue(low: &str) -> bool {
    const DURABLE: &[&str] = &[
        "always",
        "never",
        "from now on",
        "going forward",
        "remember",
        "don't forget",
        "do not forget",
        "rule:",
        "policy:",
        "correction:",
        "reminder:",
        "important:",
        "standing rule",
        "in this repo",
        "in this project",
        "in this codebase",
        "for this repo",
        "for this project",
        "across this repo",
        "across the repo",
        "across the codebase",
        "across every",
        "all future",
        "for future",
        "by default",
        "as a default",
        "our default",
        "our standard",
        "our policy",
        "our convention",
        "my preference",
        "i prefer",
        "we prefer",
        "we always",
        "we never",
        "we switched",
        "we migrated",
        "we moved",
        "we replaced",
        "no longer",
        "stop using",
        "stopped using",
        "don't use",
        "do not use",
        "must always",
        "must never",
        "must not",
        "strictly",
        "forbidden",
        "prohibited",
        "deprecated",
        "anymore",
        "permanently",
        "exclusively",
        "solely",
        "whenever",
        // Multilingual standing durability cues
        "întotdeauna",
        "intotdeauna",
        "mereu",
        "niciodată",
        "niciodata",
        "de acum înainte",
        "de acum inainte",
        "ține minte",
        "tine minte",
        "regulă:",
        "regula:",
        "regulă personală:",
        "regula personala:",
        "preferința mea",
        "preferinta mea",
        "nu uita:",
        "nu uita că",
        "nu uita ca",
        "toujours",
        "jamais",
        "désormais",
        "dorénavant",
        "règle:",
        "souviens-toi",
        "n'oublie pas",
        "ma préférence",
        "immer",
        "niemals",
        "ab sofort",
        "ab jetzt",
        "regel:",
        "merk dir",
        "meine präferenz",
        "siempre",
        "nunca",
        "a partir de ahora",
        "regla:",
        "recuerda que",
        "recuerda:",
        "mi preferencia",
        "いつも",
        "常に",
        "ルール:",
        "总是",
        "永远",
        "规则:",
        "دائمًا",
        "أبدًا",
        "हमेशा",
    ];
    if DURABLE.iter().any(|c| {
        if !c.is_ascii() || c.contains(' ') || c.contains(':') || c.contains('\'') || c.contains('-') {
            low.contains(c)
        } else {
            sup_has_word(low, c)
        }
    }) {
        return true;
    }
    sup_has_word(low, "every")
}

fn has_local_demonstrative_target(low: &str) -> bool {
    const GLOBAL_OR_CLAUSE_WORDS: &[&str] = &[
        "repo",
        "repository",
        "project",
        "projet",
        "proiect",
        "projekt",
        "proyecto",
        "cv",
        "codebase",
        "workspace",
        "rule",
        "règle",
        "regulă",
        "regula",
        "regel",
        "regla",
        "policy",
        "preference",
        "convention",
        "standard",
        "setting",
        "team",
        "org",
        "organization",
        "company",
        "machine",
        "laptop",
        "computer",
        "environment",
        "week",
        "month",
        "year",
        "quarter",
        "version",
        "release",
        "is",
        "was",
        "are",
        "were",
        "should",
        "must",
        "will",
        "would",
        "can",
        "cannot",
        "has",
        "have",
        "means",
        "way",
        "change",
        "update",
        "decision",
        "guideline",
        "constraint",
        "requirement",
        "invariant",
        "principle",
        "check",
        "that",
        "what",
        "why",
        "how",
        "when",
        "where",
        "for",
        "to",
        "in",
        "on",
        "of",
        "with",
        "from",
        "and",
        "or",
    ];
    let bytes = low.as_bytes();
    for dem in [
        "this", "these", "cet", "cette", "ces", "ce", "acest", "această", "aceasta", "aceste",
        "dieses", "diesen", "dieser", "diese", "este", "esta", "estos", "estas",
    ] {
        let db = dem.as_bytes();
        let mut i = 0usize;
        while i + db.len() < bytes.len() {
            if &bytes[i..i + db.len()] == db {
                let l_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                let r_ok = bytes[i + db.len()].is_ascii_whitespace();
                if l_ok && r_ok {
                    let mut j = i + db.len();
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    let ws = j;
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric()
                            || bytes[j] >= 0x80
                            || matches!(bytes[j], b'-' | b'_'))
                    {
                        j += 1;
                    }
                    if j > ws {
                        let next_w = &low[ws..j];
                        if next_w.len() >= 2 && !GLOBAL_OR_CLAUSE_WORDS.contains(&next_w) {
                            return true;
                        }
                    }
                }
            }
            i += 1;
        }
    }
    false
}

/// Detects explicit bookmark / save-for-later / persistent-reference cues (e.g. URL bookmarks).
fn has_bookmark_or_save_cue(low: &str) -> bool {
    const BOOKMARK_CUES: &[&str] = &[
        "bookmark",
        "save this",
        "save that",
        "save the link",
        "save the url",
        "save link",
        "save url",
        "save for later",
        "save it for",
        "for later",
        "for future reference",
        "future reference",
        "store this",
        "store the link",
        "store the url",
        "in memory",
        "to memory",
        "keep this link",
        "keep this url",
        "keep this repo",
        "keep this page",
        "keep this handy",
        "keep it handy",
        "keep this for",
        "keep it for",
        "note to self",
        "pin our",
        "pin this",
        "pin the",
        "pinned to",
        "add to roadmap",
        "for our roadmap",
        "for our launch",
        "reference url",
        "reference link",
        "keep track",
        // Multilingual bookmark / save cues
        "salvează",
        "salveaza",
        "sauvegarde",
        "merke dir",
        "speichere",
        "guarda este",
        "guardar este",
        "ブックマーク",
        "保存",
    ];
    if BOOKMARK_CUES.iter().any(|c| low.contains(c)) {
        return true;
    }
    low.contains("keep ") && sup_has_word(low, "handy")
}

/// Detects one-off URL inspection / lookup / review / summary prompts (e.g.
/// `"https://github.com/org/repo\n\ncheck this competitor"`, `"review this PR: https://..."`)
/// that carry NO standing-rule, bookmark, or save-for-later intent, so Write-Intent stays
/// completely silent instead of firing a false Memory Nudge.
pub fn is_oneoff_url_inspection(low: &str) -> bool {
    if !(low.contains("http://") || low.contains("https://")) {
        return false;
    }
    if has_standing_durability_cue(low)
        || has_bookmark_or_save_cue(low)
        || extra_decision_cue(low)
    {
        return false;
    }
    // Strip URL tokens so we inspect only the user's accompanying instruction text.
    let mut rest = String::with_capacity(low.len());
    for part in low.split_whitespace() {
        let p = part.trim_matches(|c: char| matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\''));
        if p.starts_with("http://") || p.starts_with("https://") {
            continue;
        }
        if !rest.is_empty() {
            rest.push(' ');
        }
        rest.push_str(part);
    }
    let rest = rest.trim();
    if rest.is_empty() {
        // Bare pasted URL with no save/bookmark/rule instruction is not a memory directive.
        return true;
    }
    const URL_INSPECT_PHRASES: &[&str] = &[
        "check this",
        "check that",
        "check out",
        "check if",
        "check whether",
        "check what",
        "check how",
        "check why",
        "look at",
        "look into",
        "take a look",
        "have a look",
        "tell me",
        "give me",
        "show me",
        "find out",
        "see if",
        "see how",
        "see what",
        "worth studying",
        "worth looking",
        "key takeaways",
        "tl;dr",
        "tldr",
        "what does",
        "what is",
        "what's",
        "how does",
        "how do",
        "why does",
        "who made",
        "can you",
        "could you",
        // Multilingual URL lookup/review phrases
        "verifică",
        "verifica",
        "uită-te",
        "uita-te",
        "analizează",
        "analizeaza",
        "rezumă",
        "rezuma",
        "regarde",
        "vérifie",
        "verifie",
        "résume",
        "schau dir",
        "prüfe",
        "pruefe",
        "fasse zusammen",
        "revisa",
        "mira",
        "analiza",
    ];
    if URL_INSPECT_PHRASES.iter().any(|p| rest.contains(p)) {
        return true;
    }
    const URL_INSPECT_VERBS: &[&str] = &[
        "check",
        "review",
        "inspect",
        "analyze",
        "analyse",
        "audit",
        "investigate",
        "explore",
        "examine",
        "evaluate",
        "study",
        "assess",
        "summarize",
        "summarise",
        "read",
        "skim",
        "scan",
        "open",
        "visit",
        "fetch",
        "browse",
        "compare",
        "explain",
        "describe",
        "verify",
        "debug",
        "diagnose",
        "reproduce",
        "highlight",
        "extract",
    ];
    URL_INSPECT_VERBS.iter().any(|v| sup_has_word(rest, v))
}

/// Detects one-off local coding/UI/CLI/refactor/debug requests that lack standing/durable policy
/// cues so they downgrade from silent auto-save (`clear_auto`) to `borderline_confirm` (nudge/ask).
pub fn is_likely_oneoff_coding_task(low: &str) -> bool {
    if has_standing_durability_cue(low) || has_bookmark_or_save_cue(low) {
        return false;
    }
    if has_local_demonstrative_target(low) {
        return true;
    }
    // One-off "use <tool/pattern> to <action>" / "use a/an <thing>" / "use <X> here"
    if starts_with_ci(low, "use ")
        && (starts_with_ci(low, "use a ")
            || starts_with_ci(low, "use an ")
            || sup_has_word(low, "here")
            || low.contains(" to "))
    {
        return true;
    }
    const ONEOFF_LEAD_VERBS: &[&str] = &[
        "center ",
        "align ",
        "animate ",
        "hide ",
        "resize ",
        "truncate ",
        "position ",
        "convert ",
        "extract ",
        "inline ",
        "split ",
        "rename ",
        "tar ",
        "zip ",
        "gzip ",
        "unzip ",
        "grep ",
        "sed ",
        "awk ",
        "find all ",
        "sort ",
        "filter out ",
        "group ",
        "join ",
        "pivot ",
        "export this ",
        "export the ",
        "print the ",
        "add a ",
        "add an ",
        "create a ",
        "create an ",
        "write a ",
        "write an ",
        "build a ",
        "make a ",
        "make the ",
        "make this ",
        "give this ",
        "update the ",
        "change the ",
        "fix the ",
        "fix this ",
        "debug ",
        "profile ",
        "benchmark ",
        "refactor ",
        "rewrite ",
        "optimize ",
        "simplify ",
        "clean up ",
        "remove the ",
        "delete the ",
        "kill the ",
        "restart ",
        "check why ",
        "explain ",
        "summarize ",
        "debounce ",
        "throttle ",
        "memoize ",
        "wrap ",
        "mock ",
        "stub ",
        "retry ",
        "paginate ",
        "squash ",
        "rebase ",
        "cherry-pick ",
        "parse ",
        "strip ",
        "backfill ",
        "patch ",
        "capture stderr",
        "compress ",
        "shorten ",
        "swap ",
        "bold ",
        "italicize ",
        "reword ",
        "check if ",
        "check whether ",
        // Multilingual one-off imperative lead verbs (FR, RO, DE, ES)
        "centre ",
        "centrez ",
        "aligne ",
        "corrige ",
        "renomme ",
        "traduis ",
        "supprime ",
        "ajoute ",
        "raccourcis ",
        "corectează ",
        "corecteaza ",
        "scurtează ",
        "scurteaza ",
        "schimbă ",
        "schimba ",
        "elimină ",
        "elimina ",
        "centrează ",
        "centreaza ",
        "traduce ",
        "zentriere ",
        "korrigiere ",
        "mache ",
        "entferne ",
        "ändere ",
        "verkürze ",
        "centra ",
        "acorta ",
    ];
    ONEOFF_LEAD_VERBS.iter().any(|v| starts_with_ci(low, v))
}

/// Public check for pasted multi-line logs, code blocks, or giant pastes (>1,200 bytes)
/// so callers skip Write-Intent evaluation on raw logs even when retrieval inspects a short window.
pub fn is_log_or_code_prompt(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() > 1200 {
        return true;
    }
    let low = lowercase_unicode_norm(trimmed);
    let nl_cnt = low.bytes().filter(|&b| b == b'\n').count();
    nl_cnt >= 3
        || low.contains("traceback (most recent")
        || low.contains("exception in thread")
        || low.contains("```")
        || low.contains("error[e0")
        || low.contains("panic: runtime")
        || low.contains("segmentation fault")
        || low.contains("overfull \\hbox")
        || low.contains("underfull \\hbox")
        || low.contains("latex warning:")
        || low.contains("output written on ")
        || low.contains("this is pdftex")
}

fn is_explicit_unambiguous_standing_directive(low: &str, neural_pact: f32) -> bool {
    if low.len() < 18 || ends_with_qmark(low) || borderline_cue(low) {
        return false;
    }
    // Never treat casual acknowledgments as standing rules
    if starts_with_ci(low, "thanks")
        || starts_with_ci(low, "great,")
        || starts_with_ci(low, "awesome")
        || starts_with_ci(low, "always happy")
        || starts_with_ci(low, "always great")
        || starts_with_ci(low, "always good")
        || starts_with_ci(low, "always nice")
        || starts_with_ci(low, "always works")
        || starts_with_ci(low, "never mind")
    {
        return false;
    }
    // 1. Explicit personal preference / reply style directives (EN + multilingual)
    if is_personal_preference("", low) {
        const EXPLICIT_PERS_FRAMING: &[&str] = &[
            "my preference is ",
            "my preference:",
            "i always prefer ",
            "i prefer ",
            "always reply ",
            "always address me as ",
            "keep replies ",
            "never use emojis",
            "save this preference",
            "personal preference",
            "regulă personală:",
            "regula personala:",
            "preferința mea",
            "preferinta mea",
            "răspunde-mi mereu",
            "raspunde-mi mereu",
            "ma préférence",
            "meine präferenz",
            "mi preferencia",
        ];
        if EXPLICIT_PERS_FRAMING.iter().any(|c| low.contains(c)) {
            return true;
        }
    }
    // 2. Unambiguous explicit leading standing-rule prefixes (EN + RO/FR/DE/ES),
    //    allowing optional soft conversational lead-ins like "Hey just so you know, remember..."
    //    or "Oh also from now on..." ONLY when immediately followed by an explicit standing cue.
    let stripped_lead = crate::capture::strip_conversational_opener(low);
    const EXPLICIT_LEAD: &[&str] = &[
        "from now on,",
        "from now on ",
        "going forward,",
        "going forward ",
        "standing rule:",
        "hard rule:",
        "critical rule:",
        "rule:",
        "policy:",
        "remember:",
        "remember that ",
        "please remember that ",
        "don't forget:",
        "do not forget:",
        "note to self:",
        "de acum înainte",
        "de acum inainte",
        "ține minte că ",
        "ține minte ca ",
        "tine minte că ",
        "tine minte ca ",
        "ține minte:",
        "tine minte:",
        "nu uita că ",
        "nu uita ca ",
        "nu uita:",
        "regulă:",
        "regula:",
        "regulă personală:",
        "regula personala:",
        "règle:",
        "désormais",
        "ab sofort",
        "regel:",
        "a partir de ahora",
        "regla:",
        "recuerda que ",
    ];
    if EXPLICIT_LEAD.iter().any(|p| starts_with_ci(stripped_lead, p)) {
        return true;
    }
    // 3. Explicit leading "Always/Never <verb>" already corroborated by the neural WI gate (>=0.45)
    if low.len() >= 24
        && neural_pact >= 0.45
        && (starts_with_ci(low, "always use ")
            || starts_with_ci(low, "never use ")
            || starts_with_ci(low, "always keep ")
            || starts_with_ci(low, "always run ")
            || starts_with_ci(low, "always put ")
            || starts_with_ci(low, "always lead "))
    {
        return true;
    }
    false
}

pub fn write_intent_eval(
    prompt: &str,
    sec_already_clean: bool,
    q_vec: Option<&[f32]>,
    head: Option<&WriteIntentHead>,
) -> WriteIntentResult {
    let mut res = WriteIntentResult::default();
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        res.reason = "empty";
        return res;
    }
    if trimmed.len() < 10 {
        res.reason = "too_short";
        return res;
    }
    if trimmed.len() > 1200 {
        res.reason = "too_long_paste";
        return res;
    }

    let clean_owned;
    let eval_txt: &str = if !sec_already_clean {
        let (sr, cleaned) = sanitize_text(trimmed);
        if sr.blocked {
            res.blocked_sec = true;
            res.score = 0.0;
            res.nudge = 0;
            res.band = WI_BAND_IGNORE;
            res.band_name = "ignore";
            res.reason = sr.reason;
            res.nudge_text = None;
            return res;
        }
        clean_owned = cleaned;
        &clean_owned
    } else {
        trimmed
    };

    let capped = if eval_txt.len() > 2047 {
        let mut e = 2047;
        while e > 0 && !eval_txt.is_char_boundary(e) {
            e -= 1;
        }
        &eval_txt[..e]
    } else {
        eval_txt
    };
    let nl_cnt = capped.bytes().filter(|&b| b == b'\n').count();
    let low = lowercase_unicode_norm(capped);

    let is_log_or_code = nl_cnt >= 3
        || low.contains("traceback (most recent")
        || low.contains("exception in thread")
        || low.contains("```")
        || low.contains("error[e0")
        || low.contains("panic: runtime")
        || low.contains("segmentation fault")
        || low.contains("overfull \\hbox")
        || low.contains("underfull \\hbox")
        || low.contains("latex warning:")
        || low.contains("output written on ")
        || low.contains("this is pdftex");
    if is_log_or_code {
        res.score = 0.02;
        res.reason = "log_or_code_paste";
        return res;
    }


    let low_lead = crate::capture::strip_conversational_opener(&low);
    let has_explicit_prefix = starts_with_ci(low_lead, "correction:")
        || starts_with_ci(low_lead, "correction -")
        || starts_with_ci(low_lead, "correction \u{2014}")
        || starts_with_ci(low_lead, "rule:")
        || starts_with_ci(low_lead, "policy:")
        || starts_with_ci(low_lead, "remember:")
        || starts_with_ci(low_lead, "remember that ")
        || starts_with_ci(low_lead, "reminder:")
        || starts_with_ci(low_lead, "important:")
        || starts_with_ci(low_lead, "note to self:")
        || starts_with_ci(low_lead, "don't forget:")
        || starts_with_ci(low_lead, "do not forget:")
        || starts_with_ci(low_lead, "standing rule:")
        || starts_with_ci(low_lead, "from now on")
        || starts_with_ci(low_lead, "going forward")
        || starts_with_ci(low_lead, "regulă:")
        || starts_with_ci(low_lead, "regula:")
        || starts_with_ci(low_lead, "regulă personală:")
        || starts_with_ci(low_lead, "regula personala:")
        || starts_with_ci(low_lead, "de acum înainte")
        || starts_with_ci(low_lead, "de acum inainte")
        || starts_with_ci(low_lead, "ține minte")
        || starts_with_ci(low_lead, "tine minte")
        || starts_with_ci(low_lead, "nu uita")
        || starts_with_ci(low_lead, "règle:")
        || starts_with_ci(low_lead, "désormais")
        || starts_with_ci(low_lead, "ab sofort")
        || starts_with_ci(low_lead, "regel:")
        || starts_with_ci(low_lead, "a partir de ahora")
        || starts_with_ci(low_lead, "regla:")
        || starts_with_ci(low_lead, "recuerda que");

    // Pure-AI 3-class WI2F path (guarded by speech/sarcasm/hypothetical/attribution/risk/one-off filters)
    if let (Some(h), Some(qv)) = (head, q_vec) {
        if h.enabled && h.is_3class && qv.len() == WI_DIM {
            let (_, p1, p2) = h.probs_3class(qv);
            res.used_head = true;
            if let Some(sg) = speech_guard_reason(&low, has_explicit_prefix) {
                res.score = 0.08;
                res.band = WI_BAND_IGNORE;
                res.band_name = "ignore";
                res.nudge = 0;
                res.reason = sg;
                res.nudge_text = None;
                return res;
            }
            if !has_explicit_prefix && is_oneoff_url_inspection(&low) {
                res.score = 0.08;
                res.band = WI_BAND_IGNORE;
                res.band_name = "ignore";
                res.nudge = 0;
                res.reason = "oneoff_url_inspection";
                res.nudge_text = None;
                return res;
            }
            let is_q = ends_with_qmark(&low);
            let is_risk = is_high_risk_policy(&low);
            let is_oneoff_task =
                !is_q && !is_risk && is_likely_oneoff_coding_task(&low);
            let long_prose_weak_nudge = low.len() > 280
                && p2 < 0.62
                && !has_explicit_prefix
                && !has_standing_durability_cue(&low)
                && !has_bookmark_or_save_cue(&low)
                && !extra_decision_cue(&low)
                && !borderline_cue(&low);
            let explicit_clear_rescue = !is_q
                && !is_risk
                && !is_oneoff_task
                && p2 < 0.62
                && is_explicit_unambiguous_standing_directive(&low, p1 + p2);
            let (final_s, rsn) = if is_q {
                (0.14 * (p1 + p2), "question_suppressed")
            } else if p2 >= 0.62 && !is_risk && !is_oneoff_task {
                let s = (0.80 + 0.19 * ((p2 - 0.62) / 0.38)).min(0.99);
                (s, "neural_3class_clear")
            } else if explicit_clear_rescue {
                (0.86, "explicit_directive_corroborated")
            } else if long_prose_weak_nudge {
                (0.20 * (p1 + p2), "long_prose_weak_nudge_suppressed")
            } else if (p1 + p2) >= 0.48 || (p2 >= 0.62 && (is_risk || is_oneoff_task)) {
                let mut s = 0.45 + 0.33 * (((p1 + p2) - 0.48) / 0.52);
                if s < 0.45 {
                    s = 0.55;
                }
                if s > 0.78 {
                    s = 0.78;
                }
                (
                    s,
                    if is_risk {
                        "consequential_policy_requires_confirm"
                    } else if is_oneoff_task {
                        "oneoff_task_requires_confirm"
                    } else {
                        "neural_3class_nudge"
                    },
                )
            } else {
                (0.44 * (p1 + p2), "neural_3class_ignore")
            };
            res.score = final_s;
            if final_s >= 0.80 {
                res.band = WI_BAND_CLEAR;
                res.band_name = "clear_auto";
                res.nudge = 1;
                res.reason = rsn;
                res.nudge_text = Some(WI_NUDGE_TEXT);
            } else if final_s >= 0.45 {
                res.band = WI_BAND_CONFIRM;
                res.band_name = "borderline_confirm";
                res.nudge = 2;
                res.reason = rsn;
                res.nudge_text = Some(WI_CONFIRM_TEXT);
            } else {
                res.band = WI_BAND_IGNORE;
                res.band_name = "ignore";
                res.nudge = 0;
                res.reason = rsn;
                res.nudge_text = None;
            }
            return res;
        }
    }

    if let Some(sg) = speech_guard_reason(&low, has_explicit_prefix) {
        res.score = 0.08;
        res.reason = sg;
        return res;
    }
    if !has_explicit_prefix && is_oneoff_url_inspection(&low) {
        res.score = 0.08;
        res.reason = "oneoff_url_inspection";
        return res;
    }

    let mut is_question = ends_with_qmark(&low);
    if !is_question {
        const Q_PFX: &[&str] = &[
            "what ",
            "why ",
            "how ",
            "can you ",
            "could you ",
            "would you ",
            "should we ",
            "is there ",
            "are we ",
            "do we ",
            "does ",
            "where ",
            "when ",
            "which ",
            "who ",
            "did ",
            "has ",
            "have you ",
        ];
        if Q_PFX.iter().any(|p| starts_with_ci(&low, p)) {
            is_question = true;
        }
    }

    let mut lex_score = 0.04f32;
    let mut lex_reason: &'static str = "no_write_intent";
    let is_bord = !has_explicit_prefix && !is_question && borderline_cue(&low);
    let is_risk_lex = !is_question && is_high_risk_policy(&low);
    if is_question {
        lex_score = 0.04;
        lex_reason = "question_suppressed";
    } else if is_risk_lex {
        lex_score = 0.62;
        lex_reason = "consequential_policy_requires_confirm";
    } else if is_bord {
        lex_score = 0.62;
        lex_reason = "borderline_tentative_cue";
    } else {
        let cd = evaluate_sanitized_ex(eval_txt, false);
        if cd.should_capture {
            lex_score = 0.94;
            lex_reason = "standing_rule_cue";
        } else if extra_decision_cue(&low) {
            lex_score = 0.88;
            lex_reason = "decision_cue";
        }
    }

    let mut final_score = lex_score;
    if let (Some(h), Some(qv)) = (head, q_vec) {
        if h.enabled && qv.len() == WI_DIM {
            let hp = h.score(qv);
            res.used_head = true;
            if is_question {
                final_score = 0.14 * hp;
                lex_reason = "question_suppressed";
            } else if is_risk_lex {
                final_score = (0.50 * lex_score + 0.50 * hp).clamp(0.48, 0.76);
                lex_reason = "consequential_policy_requires_confirm";
            } else if hp < 0.35 {
                final_score = 0.50 * hp;
                lex_reason = "neural_head_veto";
            } else if lex_score >= 0.80 {
                if hp < 0.50 {
                    final_score = (0.50 * lex_score + 0.50 * hp).clamp(0.48, 0.76);
                    lex_reason = "lexical_uncorroborated_confirm";
                } else {
                    let avg = 0.50 * lex_score + 0.50 * hp;
                    final_score = avg.max(lex_score);
                }
            } else if is_bord {
                final_score = (0.70 * lex_score + 0.30 * hp).clamp(0.48, 0.76);
            } else {
                let noisy_or = 1.0 - (1.0 - lex_score) * (1.0 - hp);
                if hp >= 0.80 {
                    final_score = noisy_or.max(hp);
                    lex_reason = "neural_head_clear_imperative";
                } else if hp >= 0.45 {
                    final_score = noisy_or.min(0.78);
                    lex_reason = "neural_head_borderline";
                } else {
                    final_score = 0.50 * lex_score + 0.50 * hp;
                }
            }
        }
    }

    res.score = final_score;
    if final_score >= 0.80 {
        res.band = WI_BAND_CLEAR;
        res.band_name = "clear_auto";
        res.nudge = 1;
        res.reason = lex_reason;
        res.nudge_text = Some(WI_NUDGE_TEXT);
    } else if final_score >= 0.45 {
        res.band = WI_BAND_CONFIRM;
        res.band_name = "borderline_confirm";
        res.nudge = 2;
        res.reason = lex_reason;
        res.nudge_text = Some(WI_CONFIRM_TEXT);
    } else {
        res.band = WI_BAND_IGNORE;
        res.band_name = "ignore";
        res.nudge = 0;
        res.reason = if is_question {
            "question"
        } else {
            "no_write_intent"
        };
        res.nudge_text = None;
    }
    res
}

// =========================================================================
// Guarded Compound-Prompt Sentence/Clause Span Extraction (v1.0.0)
// =========================================================================

pub const COMPOUND_MIN_BYTES: usize = 32;
pub const COMPOUND_MAX_BYTES: usize = 600;
pub const COMPOUND_TRIGGER_MIN_P_CLEAR: f32 = 0.09;
pub const COMPOUND_TRIGGER_MAX_P_NUDGE: f32 = 0.40;
pub const COMPOUND_RESCUE_MIN_P_CLEAR: f32 = 0.78;
pub const COMPOUND_RESCUE_MAX_P_NUDGE: f32 = 0.18;
pub const COMPOUND_RESCUE_MIN_GAIN: f32 = 0.12;
pub const COMPOUND_RESCUE_COMP_MIN_P_IGN: f32 = 0.55;
pub const COMPOUND_RESCUE_COMP_MAX_P_CLEAR: f32 = 0.30;
pub const COMPOUND_STRIP_MIN_P_CLEAR: f32 = 0.72;
pub const COMPOUND_MAX_SPAN_CANDIDATES: usize = 3; // +1 complement check = <=4 extra encodes max

#[derive(Debug, Clone)]
pub struct CompoundWiDecision {
    pub rescued: bool,
    pub span_text: String,
    pub span_score: f32,
    pub span_p_clear: f32,
    pub encodes_used: usize,
}

fn is_log_or_code_text(low: &str) -> bool {
    let nl_cnt = low.bytes().filter(|&b| b == b'\n').count();
    nl_cnt >= 3
        || low.contains("traceback (most recent")
        || low.contains("exception in thread")
        || low.contains("```")
        || low.contains("error[e0")
        || low.contains("panic: runtime")
        || low.contains("segmentation fault")
}

/// Whole-prompt and span-level context-framing veto.
/// If ANY sarcasm, hypothetical, quoted/third-party attribution, rejected proposal,
/// tentative hedge, high-risk policy, or trailing question appears, compound span
/// extraction is strictly forbidden so context can never be stripped out.
pub fn compound_context_veto(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || ends_with_qmark(trimmed) {
        return true;
    }
    let low = lowercase_unicode_norm(trimmed);
    is_log_or_code_text(&low)
        || is_high_risk_policy(&low)
        || speech_guard_reason(&low, false).is_some()
        || is_oneoff_url_inspection(&low)
        || borderline_cue(&low)
}

/// Prefix/complement-specific veto preventing attribution colons, quotation wrappers,
/// or policy-opinion questions from being stripped off a trailing statement.
pub fn compound_prefix_veto(prefix: &str) -> bool {
    let p = prefix.trim();
    if p.is_empty() {
        return true;
    }
    if p.ends_with(':') || p.ends_with('\u{FF1A}') {
        return true;
    }
    if p.contains('"')
        || p.contains('\u{00AB}')
        || p.contains('\u{00BB}')
        || p.contains('\u{300C}')
        || p.contains('\u{300D}')
        || p.contains('\u{201C}')
        || p.contains('\u{201D}')
    {
        return true;
    }
    let low = lowercase_unicode_norm(p);
    if ends_with_qmark(p) {
        // Never strip a question asking whether to adopt/evaluate a rule.
        const POLICY_Q: &[&str] = &[
            "what do you think",
            "should we",
            "would you recommend",
            "what if",
            "do you agree",
            "is it a good idea",
            "adopt this",
            "this rule",
            "this policy",
        ];
        if POLICY_Q.iter().any(|q| low.contains(q)) {
            return true;
        }
    }
    false
}

fn clean_isolated_span(raw: &str) -> String {
    let mut s = raw.trim();
    const FILLERS: &[&str] = &[
        "also, ",
        "also ",
        "by the way, ",
        "by the way ",
        "btw, ",
        "btw ",
        "oh and ",
        "oh, ",
        "and also ",
    ];
    let mut changed = true;
    while changed && !s.is_empty() {
        changed = false;
        for &f in FILLERS {
            if starts_with_ci(s, f) {
                s = s[f.len()..].trim_start();
                changed = true;
                break;
            }
        }
    }
    let mut out = s.to_string();
    if let Some(first) = out.as_bytes().first().copied() {
        if first.is_ascii_lowercase() {
            // Safe because first byte is single-byte ASCII.
            unsafe {
                out.as_bytes_mut()[0] = first.to_ascii_uppercase();
            }
        }
    }
    out
}

fn split_sentences_multilingual(text: &str) -> Vec<String> {
    let s = text.trim();
    if s.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut iter = s.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let next_idx = idx + ch.len_utf8();
        let is_cjk_or_indic_end = matches!(ch, '\u{3002}' | '\u{FF01}' | '\u{FF1F}' | '\u{0964}');
        let is_ascii_end = matches!(ch, '.' | '!' | '?')
            && iter
                .peek()
                .map(|&(_, nc)| nc.is_whitespace())
                .unwrap_or(false);

        let mut split_here = is_cjk_or_indic_end || is_ascii_end;
        if split_here && ch == '.' {
            // Avoid splitting abbreviations like `e.g.`, `i.e.`, `vs.`, `etc.`, `v1.`
            let seg = s[start..idx].trim_end();
            let last_tok = seg.rsplit(|c: char| c.is_whitespace()).next().unwrap_or("");
            let lt_low = last_tok.to_ascii_lowercase();
            if lt_low.len() <= 1
                || matches!(
                    lt_low.as_str(),
                    "e.g" | "i.e" | "vs" | "etc" | "mr" | "ms" | "dr" | "no"
                )
            {
                split_here = false;
            }
        }

        if split_here {
            let piece = s[start..next_idx].trim();
            if !piece.is_empty() {
                out.push(piece.to_string());
            }
            while let Some(&(_, nc)) = iter.peek() {
                if nc.is_whitespace() {
                    iter.next();
                } else {
                    break;
                }
            }
            start = iter.peek().map(|&(ni, _)| ni).unwrap_or(s.len());
        }
    }
    if start < s.len() {
        let tail = s[start..].trim();
        if !tail.is_empty() {
            out.push(tail.to_string());
        }
    }
    out
}

fn find_clause_split_in_sentence(sent: &str) -> Option<(String, String)> {
    let low = sent.to_ascii_lowercase();

    // 1. Explicit transitional separators: `, also `, `, and also `, ` — `, ` -- `
    for sep in [", and also ", ", also ", " \u{2014} ", " -- "] {
        if let Some(pos) = low.find(sep) {
            let head = sent[..pos].trim_matches(|c: char| {
                c.is_whitespace() || matches!(c, ',' | ';' | '-' | '\u{2014}')
            });
            let tail = clean_isolated_span(&sent[pos + sep.len()..]);
            if head.len() >= 8 && tail.len() >= 14 {
                return Some((head.to_string(), tail));
            }
        }
    }

    // 2. Coordinating ` and ` followed immediately by a directive/rule starter
    const DIRECTIVE_STARTERS: &[&str] = &[
        "stop ",
        "don't ",
        "do not ",
        "never ",
        "always ",
        "remember ",
        "from now on",
        "going forward",
        "make sure ",
        "please never ",
        "please always ",
        "no longer ",
        "we never ",
        "we always ",
        "we don't ",
        "keep all ",
    ];
    let mut search_from = 0usize;
    while let Some(rel) = low[search_from..].find(" and ") {
        let pos = search_from + rel;
        let after_pos = pos + 5;
        let rest_low = &low[after_pos..];
        if DIRECTIVE_STARTERS.iter().any(|st| rest_low.starts_with(st)) {
            let head = sent[..pos].trim_matches(|c: char| {
                c.is_whitespace() || matches!(c, ',' | ';' | '-' | '\u{2014}')
            });
            let tail = clean_isolated_span(&sent[after_pos..]);
            if head.len() >= 8 && tail.len() >= 12 {
                return Some((head.to_string(), tail));
            }
        }
        search_from = after_pos;
    }
    None
}

/// Extract up to `COMPOUND_MAX_SPAN_CANDIDATES` (3) contiguous `(candidate_span, complement)`
/// pairs ordered longest-first so multi-sentence trailing rules stay intact.
pub fn extract_compound_candidates(prompt: &str) -> Vec<(String, String)> {
    let trimmed = prompt.trim();
    if !(COMPOUND_MIN_BYTES..=COMPOUND_MAX_BYTES).contains(&trimmed.len()) {
        return Vec::new();
    }
    let sents = split_sentences_multilingual(trimmed);
    let mut cands: Vec<(String, String)> = Vec::new();

    // 1. Mid-sentence directive clause split inside sentence 0 + remaining sentences
    if let Some(s0) = sents.first() {
        if let Some((head, tail0)) = find_clause_split_in_sentence(s0) {
            let tail = if sents.len() > 1 {
                let mut parts = Vec::with_capacity(sents.len());
                parts.push(tail0);
                parts.extend(sents[1..].iter().cloned());
                parts.join(" ")
            } else {
                tail0
            };
            if head.len() >= 8 && tail.len() >= 14 {
                cands.push((tail, head));
            }
        }
    }

    // 2. Trailing suffix starting at sentence 1..end (task-first, rule-second)
    if sents.len() >= 2 {
        let head = sents[0].trim().to_string();
        let tail = clean_isolated_span(&sents[1..].join(" "));
        if head.len() >= 8 && tail.len() >= 14 {
            cands.push((tail, head));
        }
    }

    // 3. Leading sentence 0 alone (rule-first, task-second)
    if sents.len() >= 2 {
        let head = sents[0].trim().to_string();
        let tail = sents[1..].join(" ");
        if head.len() >= 14 && tail.len() >= 8 {
            cands.push((head, tail));
        }
    }

    // 4. Last sentence alone (fallback when >= 3 sentences)
    if sents.len() >= 3 {
        let tail = clean_isolated_span(sents.last().unwrap());
        let head = sents[..sents.len() - 1].join(" ");
        if head.len() >= 8 && tail.len() >= 14 {
            cands.push((tail, head));
        }
    }

    let max_len = (trimmed.len() * 94) / 100;
    let mut out = Vec::with_capacity(COMPOUND_MAX_SPAN_CANDIDATES);
    for (sp, cp) in cands {
        if sp.len() < 14 || sp.len() >= max_len {
            continue;
        }
        if out.iter().any(|(existing, _): &(String, String)| existing == &sp) {
            continue;
        }
        out.push((sp, cp));
        if out.len() >= COMPOUND_MAX_SPAN_CANDIDATES {
            break;
        }
    }
    out
}

/// Guarded compound-prompt Write-Intent evaluator (strictly <= 4 extra encodes max,
/// 0 extra encodes on normal single-sentence or clearly-ignore prompts).
///
/// Operates in two modes:
/// - **Mode A (Dilution Rescue)**: whole prompt is below `0.62` (`p_clear` in `[0.09, 0.62)` and
///   `p_nudge < 0.40`). Rescues a clean standing-rule span only if `span_p_clear >= 0.78`,
///   `span_p_nudge < 0.18`, gain `>= 0.12`, and the stripped complement is clearly ignore
///   (`comp_p_ign >= 0.55 && comp_p_clear < 0.30`).
/// - **Mode B (Prefix De-Pollution)**: whole prompt ALREADY crossed `p_clear >= 0.62`. Strips a
///   clearly-ignore one-off task prefix so `blocks.jsonl` stores only the clean standing rule.
pub fn evaluate_compound_wi<F>(
    full_prompt: &str,
    full_probs: (f32, f32, f32),
    head: &WriteIntentHead,
    mut encode_fn: F,
) -> Option<CompoundWiDecision>
where
    F: FnMut(&str) -> Option<[f32; WI_DIM]>,
{
    if !head.enabled || !head.is_3class {
        return None;
    }
    let trimmed = full_prompt.trim();
    if !(COMPOUND_MIN_BYTES..=COMPOUND_MAX_BYTES).contains(&trimmed.len()) {
        return None;
    }

    let (_, full_p1, full_p2) = full_probs;
    let already_clear = full_p2 >= 0.62;
    if !already_clear
        && (full_p2 < COMPOUND_TRIGGER_MIN_P_CLEAR || full_p1 >= COMPOUND_TRIGGER_MAX_P_NUDGE)
    {
        return None;
    }

    // Whole-prompt context, security, and risk guards MUST pass BEFORE any span is extracted.
    let (full_sr, _) = sanitize_text(trimmed);
    if full_sr.blocked || compound_context_veto(trimmed) {
        return None;
    }

    let cands = extract_compound_candidates(trimmed);
    if cands.is_empty() {
        return None;
    }

    let mut encodes_used = 0usize;
    let mut best_cand: Option<(String, String, f32)> = None;

    for (sp, cp) in cands {
        if encodes_used >= COMPOUND_MAX_SPAN_CANDIDATES {
            break;
        }
        if compound_prefix_veto(&cp) || compound_context_veto(&sp) {
            continue;
        }
        let (sp_sr, sp_clean) = sanitize_text(&sp);
        if sp_sr.blocked || sp_clean.len() < 14 {
            continue;
        }
        if is_likely_oneoff_coding_task(&lowercase_unicode_norm(&sp_clean)) {
            continue;
        }
        if sanitize_bundle(&[trimmed, sp_clean.as_str()]).blocked {
            continue;
        }

        let Some(sp_vec) = encode_fn(&sp_clean) else {
            continue;
        };
        encodes_used += 1;
        let (_, sp_p1, sp_p2) = head.probs_3class(&sp_vec);

        if already_clear {
            // Mode B: strip one-off prefix while keeping a strongly clear rule span
            let cp_low = lowercase_unicode_norm(&cp);
            let sp_low = lowercase_unicode_norm(&sp_clean);
            let clear_oneoff_head = !has_standing_durability_cue(&cp_low)
                && is_likely_oneoff_coding_task(&cp_low)
                && has_standing_durability_cue(&sp_low);
            if (sp_p2 >= COMPOUND_STRIP_MIN_P_CLEAR && sp_p1 < 0.20)
                || (clear_oneoff_head
                    && (sp_p1 + sp_p2 >= 0.42
                        || is_explicit_unambiguous_standing_directive(&sp_low, sp_p1 + sp_p2)))
            {
                best_cand = Some((sp_clean, cp, sp_p2.max(0.80)));
                break;
            }
        } else {
            // Mode A: strict rescue threshold with genuine dilution gain
            if sp_p2 >= COMPOUND_RESCUE_MIN_P_CLEAR
                && sp_p1 < COMPOUND_RESCUE_MAX_P_NUDGE
                && (sp_p2 - full_p2) >= COMPOUND_RESCUE_MIN_GAIN
            {
                best_cand = Some((sp_clean, cp, sp_p2));
                break;
            }
        }
    }

    let (win_span, win_comp, win_p2) = best_cand?;

    // Verify the stripped complement (1 encode; total <= 4 extra encodes guaranteed!)
    let comp_vec = encode_fn(&win_comp)?;
    encodes_used += 1;
    let (comp_p0, _, comp_p2) = head.probs_3class(&comp_vec);

    let comp_is_ignore = if already_clear {
        let comp_low = lowercase_unicode_norm(&win_comp);
        let explicit_oneoff_comp =
            !has_standing_durability_cue(&comp_low) && is_likely_oneoff_coding_task(&comp_low);
        explicit_oneoff_comp
            || (comp_p0 >= COMPOUND_RESCUE_COMP_MIN_P_IGN
                && comp_p2 < COMPOUND_RESCUE_COMP_MAX_P_CLEAR)
            || (comp_p0 >= 0.40 && (win_p2 - comp_p2) >= 0.35)
    } else {
        comp_p0 >= COMPOUND_RESCUE_COMP_MIN_P_IGN && comp_p2 < COMPOUND_RESCUE_COMP_MAX_P_CLEAR
    };
    if !comp_is_ignore {
        return None;
    }

    let span_score = (0.80 + 0.19 * ((win_p2 - 0.62) / 0.38)).min(0.99);
    Some(CompoundWiDecision {
        rescued: !already_clear,
        span_text: win_span,
        span_score,
        span_p_clear: win_p2,
        encodes_used,
    })
}

/// Pure-lexical fallback for Mode B prefix de-pollution when no neural model is loaded
/// (e.g. `--no-model` offline mode) and the whole prompt already crossed `clear_auto`.
pub fn strip_oneoff_prefix_lexical(full_prompt: &str) -> Option<String> {
    let trimmed = full_prompt.trim();
    if !(COMPOUND_MIN_BYTES..=COMPOUND_MAX_BYTES).contains(&trimmed.len()) {
        return None;
    }
    let (sr, _) = sanitize_text(trimmed);
    if sr.blocked || compound_context_veto(trimmed) {
        return None;
    }
    for (sp, cp) in extract_compound_candidates(trimmed) {
        if compound_prefix_veto(&cp) || compound_context_veto(&sp) {
            continue;
        }
        let cp_low = lowercase_unicode_norm(&cp);
        let sp_low = lowercase_unicode_norm(&sp);
        if !has_standing_durability_cue(&cp_low)
            && is_likely_oneoff_coding_task(&cp_low)
            && has_standing_durability_cue(&sp_low)
        {
            let (sp_sr, sp_clean) = sanitize_text(&sp);
            if !sp_sr.blocked
                && sp_clean.len() >= 14
                && !sanitize_bundle(&[trimmed, sp_clean.as_str()]).blocked
            {
                return Some(sp_clean);
            }
        }
    }
    None
}
