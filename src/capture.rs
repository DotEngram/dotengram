//! Passive Chat-Correction Auto-Capture Detector & Prose Cue Extractor
//! (100% parity with `engram_capture.h` + `engram_import_detect_prose_cues`).

use crate::norm::norm_extract;
use crate::security::sanitize_text;
use crate::supersede::extract_subject_tokens;
use crate::temporal::{normalize_scope_tags, parse_time_utc, scope_char_ok};

#[derive(Debug, Clone)]
pub struct CaptureDecision {
    pub should_capture: bool,
    pub blocked_sec: bool,
    pub reason: &'static str,
    pub matched_cue: &'static str,
    pub derived_key: String,
    pub clean_text: String,
}

impl Default for CaptureDecision {
    fn default() -> Self {
        Self {
            should_capture: false,
            blocked_sec: false,
            reason: "not_a_standing_rule",
            matched_cue: "",
            derived_key: String::new(),
            clean_text: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProseCues {
    pub is_superseding: bool,
    pub is_deprecated: bool,
    pub target_ref: String,
    pub valid_from_epoch: i64,
    pub valid_until_epoch: i64,
    pub scope_tags: String,
}

#[inline]
pub fn lowercase_unicode_norm(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        for lc in ch.to_lowercase() {
            match lc {
                'ţ' => out.push('ț'),
                'ş' => out.push('ș'),
                other => out.push(other),
            }
        }
    }
    out
}

pub fn strip_prefix_ci<'a>(s: &'a str, pfx: &str) -> Option<&'a str> {
    if s.is_ascii() && pfx.is_ascii() {
        let sb = s.as_bytes();
        let pb = pfx.as_bytes();
        if pb.len() > sb.len() {
            return None;
        }
        for i in 0..pb.len() {
            if !sb[i].eq_ignore_ascii_case(&pb[i]) {
                return None;
            }
        }
        return Some(&s[pb.len()..]);
    }
    let mut s_it = s.char_indices();
    let mut p_it = pfx.chars();
    let mut end_byte = 0usize;
    loop {
        let Some(pc) = p_it.next() else {
            return Some(&s[end_byte..]);
        };
        let (si, sc) = s_it.next()?;
        let mut sc_low = sc.to_lowercase();
        let sc1 = sc_low.next()?;
        if sc_low.next().is_some() {
            return None;
        }
        let sc_norm = match sc1 {
            'ţ' => 'ț',
            'ş' => 'ș',
            c => c,
        };
        let mut pc_low = pc.to_lowercase();
        let pc1 = pc_low.next()?;
        if pc_low.next().is_some() {
            return None;
        }
        let pc_norm = match pc1 {
            'ţ' => 'ț',
            'ş' => 'ș',
            c => c,
        };
        if sc_norm != pc_norm {
            return None;
        }
        end_byte = si + sc.len_utf8();
    }
}

#[inline]
pub fn starts_with_ci(s: &str, pfx: &str) -> bool {
    strip_prefix_ci(s, pfx).is_some()
}

/// Strip soft conversational lead-ins ("Hey just so you know, ", "Oh also ", "By the way, ", etc.)
/// so standing-rule prefix detectors and preamble strippers look past harmless chat openers.
pub fn strip_conversational_opener(s: &str) -> &str {
    const OPENERS: &[&str] = &[
        "hey just so you know,",
        "hey, just so you know,",
        "just so you know,",
        "oh also,",
        "oh also ",
        "oh, also,",
        "oh, also ",
        "oh btw,",
        "oh btw ",
        "oh, btw,",
        "by the way,",
        "by the way ",
        "btw,",
        "btw ",
        "fyi,",
        "hey,",
    ];
    let mut cur = s.trim_start();
    let mut changed = true;
    while changed && !cur.is_empty() {
        changed = false;
        for &op in OPENERS {
            if let Some(rest) = strip_prefix_ci(cur, op) {
                let next = rest.trim_start();
                if next.len() >= 12 {
                    cur = next;
                    changed = true;
                    break;
                }
            }
        }
    }
    cur
}

#[inline]
fn cap_is_word_ch(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'/'
}

pub fn has_word_ci(low: &str, lit: &str) -> bool {
    let hb = low.as_bytes();
    let lb = lit.as_bytes();
    if lb.is_empty() || lb.len() > hb.len() {
        return false;
    }
    let need_left = cap_is_word_ch(lb[0]);
    let need_right = cap_is_word_ch(lb[lb.len() - 1]);
    let mut off = 0;
    while off + lb.len() <= hb.len() {
        if let Some(rel) = hb[off..].windows(lb.len()).position(|w| w == lb) {
            let pos = off + rel;
            let left_ok = !need_left || pos == 0 || !cap_is_word_ch(hb[pos - 1]);
            let right_ok =
                !need_right || pos + lb.len() >= hb.len() || !cap_is_word_ch(hb[pos + lb.len()]);
            if left_ok && right_ok {
                return true;
            }
            off = pos + 1;
        } else {
            break;
        }
    }
    false
}

fn has_standalone_slash_s(low: &str) -> bool {
    let b = low.as_bytes();
    if b.len() < 2 {
        return false;
    }
    for i in 0..=b.len() - 2 {
        if b[i] == b'/' && b[i + 1] == b's' {
            let left_ok = i == 0
                || b[i - 1].is_ascii_whitespace()
                || b[i - 1] == b'('
                || b[i - 1] == b'[';
            let right_ok = i + 2 == b.len()
                || b[i + 2].is_ascii_whitespace()
                || matches!(b[i + 2], b'.' | b'!' | b',' | b')' | b']');
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

pub fn speech_guard_reason(low: &str, has_explicit_prefix: bool) -> Option<&'static str> {
    if has_standalone_slash_s(low) {
        return Some("sarcasm_or_joke");
    }
    const SARCASM_WORDS: &[&str] = &[
        "lol",
        "lmao",
        "lmfao",
        "rofl",
        "haha",
        "hehe",
        "jk",
        "yeah sure",
        "yeah right",
        "sure buddy",
        "totally bro",
        "just kidding",
        "only joking",
        "obviously kidding",
        "haha no",
        "lol no",
        "sure, let's just",
        "great idea lol",
        "brilliant idea",
        "love this for us",
        "as a joke",
        "totally always",
        "\u{1F644}", // 🙄
        "开玩笑",
        "冗談",
        "broma",
        "scherz",
        "blague",
    ];
    if SARCASM_WORDS.iter().any(|w| has_word_ci(low, w)) {
        return Some("sarcasm_or_joke");
    }
    if has_explicit_prefix {
        return None;
    }

    const HYPOTHETICAL: &[&str] = &[
        "what if",
        "suppose",
        "supposing",
        "assuming we",
        "assuming they",
        "hypothetically",
        "imagine if",
        "would have to",
        "might have to",
        "in theory",
        "let's say we",
        "if we ever",
        "if we switched",
        "if we migrated",
        "if we used",
        "if we set",
        "if you ever",
        "if they ever",
        "if i were",
        "were we to",
        "could theoretically",
        "if someone",
        "what would happen if",
        "just wondering if",
        "if we had to",
        "thought experiment",
        "for the sake of argument",
        "sake of argument",
        "pretend ",
        "假设",
        "假如",
        "hipotéticamente",
        "supongamos",
        "hypothetisch",
        "angenommen",
        "hypothétiquement",
        "supposons",
        "仮に",
        "ipotetic",
        "ce-ar fi dacă",
        "ce ar fi daca",
        "să presupunem",
        "sa presupunem",
    ];
    if HYPOTHETICAL.iter().any(|w| has_word_ci(low, w)) {
        return Some("hypothetical");
    }
    if starts_with_ci(low, "if we ")
        || starts_with_ci(low, "if you ")
        || starts_with_ci(low, "if i ")
        || starts_with_ci(low, "if it ")
    {
        return Some("hypothetical");
    }

    const ATTRIB: &[&str] = &[
        "wrote",
        "told me",
        "mentioned that",
        "claimed",
        "used to say",
        "used to recommend",
        "old readme",
        "old docs",
        "old doc",
        "legacy doc",
        "legacy docs",
        "legacy rfc",
        "doc said",
        "docs said",
        "according to",
        "blog post says",
        "blog post",
        "article says",
        "wiki says",
        "someone said",
        "they said",
        "he said",
        "she said",
        "alice said",
        "bob said",
        "the author wrote",
        "docs used to",
        "previously said",
        "quoted",
        "quote from",
        "in that thread",
        "stackoverflow says",
        "someone on stackoverflow",
        "the post says",
        "comment says",
        "comment saying",
        "reviewer left a comment",
        "reviewer noted",
        "reviewer said",
        "reviewer wrote",
        "review comment",
        "previous company",
        "previous job",
        "last company",
        "retired repo",
        "textbook gives",
        "a citat",
        "blogul",
        "旧文档",
        "以前写过",
    ];
    if ATTRIB.iter().any(|w| has_word_ci(low, w)) {
        return Some("quoted_attribution");
    }

    const REJECTED_OR_EXAMPLE: &[&str] = &[
        "we rejected",
        "rejected this",
        "decided not to",
        "voted down",
        "ruled out",
        "we scrapped",
        "scrapped that",
        "bad example",
        "anti-pattern",
        "antipattern",
        "counterexample",
        "for example,",
        "for instance,",
        "as an example",
        "do not follow this",
        "don't follow this",
        "do not follow the old",
        "don't follow the old",
        "举例",
        "比如",
        "por ejemplo",
        "rechazamos",
        "zum beispiel",
        "abgelehnt",
        "par exemple",
        "rejeté",
        "例えば",
        "却下",
    ];
    if REJECTED_OR_EXAMPLE.iter().any(|w| has_word_ci(low, w)) {
        return Some("rejected_or_example");
    }
    None
}

pub fn is_terse_correction(low: &str) -> bool {
    let llen = low.len();
    if !(10..=240).contains(&llen) {
        return false;
    }
    if low.contains(", not ")
        || low.contains(" not ")
        || low.contains(" -> ")
        || low.contains(" — not ")
        || low.contains(" - not ")
    {
        const STARTS: &[&str] = &[
            "actually",
            "no,",
            "no ",
            "nope",
            "use ",
            "it's ",
            "its ",
            "switch to ",
            "change ",
            "set ",
            "port ",
            "buffer ",
            "timeout ",
            "threshold ",
            "spread ",
            "cap ",
            "rate ",
            "not ",
        ];
        if STARTS.iter().any(|p| starts_with_ci(low, p)) {
            return true;
        }
    }
    if starts_with_ci(low, "wrong ")
        && (low.contains(':') || low.contains('—') || low.contains("use "))
    {
        return true;
    }
    if (starts_with_ci(low, "not ")
        && (low.contains(" — ") || low.contains(" -> ") || low.contains(", use ")))
        || (starts_with_ci(low, "actually ") && (low.contains(" is ") || low.contains(':')))
    {
        return true;
    }
    false
}

pub fn is_personal_preference(key: &str, text: &str) -> bool {
    if !key.is_empty()
        && (starts_with_ci(key, "pref_")
            || starts_with_ci(key, "me_")
            || starts_with_ci(key, "personal_"))
    {
        return true;
    }
    if text.is_empty() {
        return false;
    }
    let low = lowercase_unicode_norm(&text[..text.floor_char_boundary(text.len().min(1023))]);
    const PERS_CUES: &[&str] = &[
        "my preference",
        "i prefer ",
        "i always prefer ",
        "i like my ",
        "always reply ",
        "always address me as ",
        "address me as ",
        "keep replies ",
        "concise markdown",
        "bullet points",
        "bullet-point",
        "dark-mode",
        "dark mode",
        "call me ",
        "my timezone",
        "my editor",
        "i use vim",
        "i use neovim",
        "my coding style",
        "format responses",
        "never use emojis",
        "without emojis",
        "no emojis",
        "fără emoji",
        "fara emoji",
        "save this preference",
        "personal preference",
        "scope:personal",
        "respond in ",
        "explain like ",
        "my default theme",
        "regulă personală:",
        "regula personala:",
        "preferința mea",
        "preferinta mea",
        "răspunde-mi mereu",
        "raspunde-mi mereu",
        "răspunde mereu",
        "ma préférence",
        "meine präferenz",
        "mi preferencia",
    ];
    PERS_CUES.iter().any(|c| low.contains(c))
}

/// Strip redundant conversational lead-in wrappers ("Remember that ", "Remember: ", etc.)
/// on auto-captured rules so stored memories read cleanly while preserving temporal/supersede
/// framing ("From now on...", "Always...", "My preference is...").
pub fn strip_capture_preamble(text: &str) -> String {
    let mut s = strip_conversational_opener(text.trim());
    const PREAMBLES: &[&str] = &[
        "please remember that ",
        "please remember: ",
        "remember that ",
        "remember: ",
        "don't forget: ",
        "do not forget: ",
        "note to self: ",
        "ține minte că ",
        "ține minte ca ",
        "tine minte că ",
        "tine minte ca ",
        "ține minte: ",
        "tine minte: ",
        "nu uita că ",
        "nu uita ca ",
        "nu uita: ",
        "recuerda que ",
        "recuerda: ",
        "souviens-toi que ",
        "merk dir: ",
    ];
    let mut changed = true;
    while changed && !s.is_empty() {
        changed = false;
        for &p in PREAMBLES {
            if let Some(rest) = strip_prefix_ci(s, p) {
                let rest = rest.trim_start();
                if rest.len() > 10 {
                    s = rest;
                    changed = true;
                    break;
                }
            }
        }
    }
    if let Some(first_ch) = s.chars().next() {
        if first_ch.is_lowercase() {
            let mut out = String::with_capacity(s.len() + 2);
            for uc in first_ch.to_uppercase() {
                out.push(uc);
            }
            out.push_str(&s[first_ch.len_utf8()..]);
            return out;
        }
    }
    s.to_string()
}

pub fn derive_key(text: &str) -> String {
    const LEAD_CUES: &[&str] = &[
        "standing rule:",
        "from now on,",
        "from now on ",
        "going forward,",
        "going forward ",
        "correction:",
        "correction -",
        "correction —",
        "do not forget:",
        "don't forget:",
        "important:",
        "reminder:",
        "please remember that ",
        "remember that ",
        "remember to ",
        "remember:",
        "policy:",
        "rule:",
        "regulă personală:",
        "regula personala:",
        "regulă:",
        "regula:",
        "de acum înainte,",
        "de acum înainte ",
        "de acum inainte,",
        "de acum inainte ",
        "ține minte că ",
        "ține minte ca ",
        "tine minte că ",
        "tine minte ca ",
        "ține minte:",
        "tine minte:",
        "nu uita că ",
        "nu uita ca ",
        "nu uita:",
        "règle:",
        "regel:",
        "regla:",
        "in this repo,",
        "in this repo ",
        "in this project,",
        "in this project ",
        "in this codebase,",
        "in this codebase ",
        "in this cv,",
        "in this cv ",
        "for this cv,",
        "for this cv ",
        "for this repo,",
        "for this repo ",
        "în acest cv,",
        "în acest cv ",
        "in acest cv,",
        "in acest cv ",
        "în acest proiect,",
        "în acest proiect ",
        "in acest proiect,",
        "in acest proiect ",
        "we always ",
        "we never ",
        "always ",
        "never ",
        "actually,",
        "actually ",
        "no, never ",
        "no, always ",
        "no, we ",
        "no, use ",
        "no, don't ",
        "no, do not ",
        "no,",
        "no ",
        "please always ",
        "please never ",
        "please ",
    ];
    let mut body = strip_conversational_opener(text);
    let mut stripped = true;
    while stripped && !body.is_empty() {
        stripped = false;
        body = body.trim_start_matches([' ', '\t', ',', ':', '-']);
        for &cue in LEAD_CUES {
            if let Some(rest) = strip_prefix_ci(body, cue) {
                body = rest;
                stripped = true;
                break;
            }
        }
    }
    if body.len() < 3 {
        body = text;
    }

    // Prefer first compound identifier (underscore or mixed letters+digits, len >= 4)
    let bb = body.as_bytes();
    let mut i = 0;
    while i < bb.len() {
        while i < bb.len() && !(bb[i].is_ascii_alphanumeric() || bb[i] == b'_') {
            i += 1;
        }
        let s = i;
        while i < bb.len() && (bb[i].is_ascii_alphanumeric() || bb[i] == b'_') {
            i += 1;
        }
        let wl = i - s;
        if (4..48).contains(&wl) {
            let mut ha = false;
            let mut hd = false;
            let mut hu = false;
            for k in 0..wl {
                let c = bb[s + k];
                if c.is_ascii_alphabetic() {
                    ha = true;
                } else if c.is_ascii_digit() {
                    hd = true;
                } else if c == b'_' && k > 0 && k + 1 < wl {
                    hu = true;
                }
            }
            if (hu && (ha || hd)) || (ha && hd) {
                let mut out = String::from("cap_");
                for &c in &bb[s..s + wl] {
                    if out.len() >= 95 {
                        break;
                    }
                    out.push(c.to_ascii_lowercase() as char);
                }
                return out;
            }
        }
    }

    let mut h: u64 = 14_695_981_039_346_656_037;
    for &c in bb {
        let ch = c.to_ascii_lowercase();
        if ch.is_ascii_alphanumeric() || ch == b' ' {
            h ^= ch as u64;
            h = h.wrapping_mul(1_099_511_628_211);
        }
    }
    let h4 = (h & 0xFFFF) as u32;
    const KEY_FILLERS: &[&str] = &[
        "in", "we", "if", "to", "of", "at", "by", "as", "is", "it", "be", "do", "so", "an",
        "my", "our", "you", "your", "they", "here", "there", "that", "this", "cv", "project",
        "codebase", "workspace", "repository", "alway", "acest", "acesta", "aceasta", "regul",
        "regula", "mereu", "intotdeauna", "totdeauna", "niciodata", "folosim", "punem", "pentru",
        "fara", "inainte", "din", "care", "este", "sunt", "cet", "cette",
    ];
    let subj: Vec<String> = extract_subject_tokens(body)
        .into_iter()
        .filter(|t| t.len() >= 3 && !KEY_FILLERS.contains(&t.as_str()))
        .collect();
    if subj.len() >= 2 {
        let s0 = &subj[0][..subj[0].len().min(22)];
        let s1 = &subj[1][..subj[1].len().min(22)];
        format!("cap_{s0}_{s1}_{h4:04x}")
    } else if subj.len() == 1 {
        let s0 = &subj[0][..subj[0].len().min(42)];
        format!("cap_{s0}_{h4:04x}")
    } else {
        format!("cap_{:08x}", (h & 0xFFFF_FFFF) as u32)
    }
}

pub fn evaluate_sanitized_ex(clean_msg: &str, neural_confirmed: bool) -> CaptureDecision {
    let mut d = CaptureDecision::default();
    if clean_msg.len() < 10 {
        d.reason = "too_short";
        return d;
    }
    if clean_msg.len() > 1200 {
        d.reason = "too_long_paste";
        return d;
    }
    let cut = clean_msg.floor_char_boundary(clean_msg.len().min(2047));
    d.clean_text = clean_msg[..cut].to_string();

    let nl_cnt = d.clean_text.bytes().filter(|&b| b == b'\n').count();
    let low = lowercase_unicode_norm(&d.clean_text);

    if nl_cnt >= 3
        || low.contains("traceback (most recent")
        || low.contains("exception in thread")
        || low.contains("```")
        || low.contains("error[e0")
        || low.contains("panic: runtime")
        || low.contains("at object.<anonymous>")
        || low.contains("segmentation fault")
    {
        d.reason = "log_or_code_paste";
        return d;
    }

    let has_explicit_prefix = starts_with_ci(&low, "correction:")
        || starts_with_ci(&low, "correction -")
        || starts_with_ci(&low, "correction —")
        || starts_with_ci(&low, "rule:")
        || starts_with_ci(&low, "policy:")
        || starts_with_ci(&low, "remember:")
        || starts_with_ci(&low, "reminder:")
        || starts_with_ci(&low, "important:")
        || starts_with_ci(&low, "standing rule:")
        || starts_with_ci(&low, "from now on")
        || starts_with_ci(&low, "going forward")
        || starts_with_ci(&low, "regulă:")
        || starts_with_ci(&low, "regula:")
        || starts_with_ci(&low, "regulă personală:")
        || starts_with_ci(&low, "regula personala:")
        || starts_with_ci(&low, "de acum înainte")
        || starts_with_ci(&low, "de acum inainte")
        || starts_with_ci(&low, "ține minte")
        || starts_with_ci(&low, "tine minte");

    if let Some(sg) = speech_guard_reason(&low, has_explicit_prefix) {
        d.reason = sg;
        return d;
    }
    if !has_explicit_prefix && crate::wi::is_oneoff_url_inspection(&low) {
        d.reason = "oneoff_url_inspection";
        return d;
    }

    if !has_explicit_prefix {
        if low.ends_with('?') {
            d.reason = "question";
            return d;
        }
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
            d.reason = "interrogative_question";
            return d;
        }
    }

    const STRONG_CUES: &[&str] = &[
        "correction:",
        "correction -",
        "correction —",
        "remember:",
        "reminder:",
        "important:",
        "standing rule",
        "policy:",
        "rule:",
        "no, never ",
        "no, always ",
        "no, use ",
        "no, we ",
        "no, don't ",
        "no, do not ",
        "no - ",
        "no — ",
        "actually, we ",
        "actually, never ",
        "actually, always ",
        "actually, use ",
        "actually, don't ",
        "actually, do not ",
        "wrong —",
        "wrong,",
        "from now on",
        "going forward",
        "we switched to ",
        "we switched from ",
        "we migrated from ",
        "we migrated to ",
        "we moved from ",
        "we moved to ",
        "we replaced ",
        "we deprecated ",
        "no longer use ",
        "stopped using ",
        "don't use ",
        "do not use ",
        "never use ",
        "never commit ",
        "never log ",
        "never store ",
        "never run ",
        "never exceed ",
        "never skip ",
        "never disable ",
        "never send ",
        "always use ",
        "always set ",
        "always keep ",
        "always store ",
        "always run ",
        "always log ",
        "always record ",
        "always check ",
        "always verify ",
        "always include ",
        "always prefer ",
        "always pin ",
        "always apply ",
        "always lead ",
        "always put ",
        "always address me as ",
        "must always ",
        "must never ",
        "please always ",
        "please never ",
        "make sure to always ",
        "make sure never to ",
        "make sure we always ",
        "my preference is ",
        "i prefer ",
        "i always prefer ",
        "our standard is ",
        "our policy is ",
        "save this ",
        "save that ",
        "remember this",
        "regulă:",
        "regula:",
        "regulă personală:",
        "regula personala:",
        "de acum înainte",
        "de acum inainte",
        "ține minte că ",
        "ține minte ca ",
        "tine minte că ",
        "tine minte ca ",
        "ține minte:",
        "tine minte:",
        "remember that ",
        "bookmark this",
        "store this ",
        "keep this for ",
        "keep this in ",
        "instead of ",
        "supersedes ",
        "replaces section",
        "updated threshold",
        "new threshold",
        "effective 202",
        "valid until 202",
        "do not forget:",
        "don't forget:",
        "de acum înainte",
        "de acum inainte",
        "ține minte că",
        "tine minte ca",
        "regulă:",
        "regula:",
        "regulă personală:",
        "regula personala:",
        "preferința mea",
        "preferinta mea",
        "règle:",
        "désormais",
        "ab sofort",
        "regel:",
        "a partir de ahora",
        "regla:",
        "recuerda que ",
    ];

    let mut hit_cue = STRONG_CUES.iter().copied().find(|&c| low.contains(c));
    if hit_cue.is_none()
        && low.len() >= 18
        && (starts_with_ci(&low, "always ") || starts_with_ci(&low, "never "))
    {
        const CASUAL_AN: &[&str] = &[
            "always happy",
            "always great",
            "always good",
            "always nice",
            "always fine",
            "always works",
            "always appreciate",
            "always welcome",
            "always love",
            "always fun",
            "always cool",
            "always thanks",
            "always a pleasure",
            "always glad",
            "never mind",
            "never heard",
            "never knew",
            "never saw",
            "never seen",
            "never tried",
            "never worked",
            "never had",
            "never got",
            "never been",
            "never fails",
        ];
        if !CASUAL_AN.iter().any(|c| starts_with_ci(&low, c)) {
            hit_cue = Some(if starts_with_ci(&low, "always ") {
                "leading_always_imperative"
            } else {
                "leading_never_imperative"
            });
        }
    }
    if hit_cue.is_none() && is_terse_correction(&low) {
        hit_cue = Some("terse_correction");
    }
    if hit_cue.is_none() && neural_confirmed {
        hit_cue = Some("neural_confirmed");
    }
    let Some(cue) = hit_cue else {
        d.reason = "no_standing_rule_cue";
        return d;
    };

    if (starts_with_ci(&low, "thanks")
        || starts_with_ci(&low, "great,")
        || starts_with_ci(&low, "awesome"))
        && !has_explicit_prefix
        && !low.contains("from now on")
        && !low.contains("always ")
        && !low.contains("never ")
    {
        d.reason = "casual_ack";
        return d;
    }

    d.should_capture = true;
    d.reason = if neural_confirmed && cue == "neural_confirmed" {
        "captured_neural_intent"
    } else {
        "captured_standing_rule"
    };
    d.matched_cue = cue;
    d.derived_key = derive_key(&d.clean_text);
    d
}

pub fn evaluate_ex(raw_msg: &str, neural_confirmed: bool) -> CaptureDecision {
    let mut d = CaptureDecision::default();
    let trimmed = raw_msg.trim();
    if trimmed.is_empty() {
        d.reason = "empty";
        return d;
    }
    if trimmed.len() < 10 {
        d.reason = "too_short";
        return d;
    }
    if trimmed.len() > 1200 {
        d.reason = "too_long_paste";
        return d;
    }
    let (sr, clean) = sanitize_text(trimmed);
    if sr.blocked {
        d.blocked_sec = true;
        d.reason = sr.reason;
        return d;
    }
    evaluate_sanitized_ex(&clean, neural_confirmed)
}

fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    for i in 0..=hb.len() - nb.len() {
        if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
    }
    None
}

fn find_ymd_near(s: &str, day_mode: i32) -> Option<i64> {
    let b = s.as_bytes();
    let lim = b.len().min(40);
    if lim < 10 {
        return None;
    }
    for i in 0..=lim - 10 {
        if b[i].is_ascii_digit()
            && b[i + 1].is_ascii_digit()
            && b[i + 2].is_ascii_digit()
            && b[i + 3].is_ascii_digit()
            && b[i + 4] == b'-'
            && b[i + 5].is_ascii_digit()
            && b[i + 6].is_ascii_digit()
            && b[i + 7] == b'-'
            && b[i + 8].is_ascii_digit()
            && b[i + 9].is_ascii_digit()
        {
            if let Ok(sub) = std::str::from_utf8(&b[i..i + 10]) {
                if let Some(ep) = parse_time_utc(sub, day_mode) {
                    return Some(ep);
                }
            }
        }
    }
    None
}

pub fn append_scope(dst: &mut String, add: &str) {
    let (add_norm, _) = normalize_scope_tags(add);
    if add_norm.is_empty() {
        return;
    }
    if dst.is_empty() {
        *dst = add_norm;
        return;
    }
    let add_parts: Vec<&str> = add_norm.split(',').collect();
    let mut merged = Vec::new();
    for existing in dst.split(',') {
        let overridden = if let Some(colon) = existing.find(':') {
            let pfx = &existing[..=colon];
            add_parts.iter().any(|ap| ap.starts_with(pfx))
        } else {
            false
        };
        if !overridden && !existing.is_empty() {
            merged.push(existing);
        }
    }
    merged.extend(add_parts);
    let joined = merged.join(",");
    let (norm, _) = normalize_scope_tags(&joined);
    *dst = norm;
}

pub fn detect_prose_cues(text: &str) -> ProseCues {
    let mut out = ProseCues::default();
    if text.is_empty() {
        return out;
    }
    if (find_ci(text, "deprecated").is_some()
        || find_ci(text, "obsolete").is_some()
        || find_ci(text, "retracted").is_some()
        || find_ci(text, "superseded by").is_some()
        || find_ci(text, "replaced by").is_some())
        && find_ci(text, "replaces deprecated").is_none()
        && find_ci(text, "supersedes deprecated").is_none()
    {
        out.is_deprecated = true;
    }

    const VERBS: &[&str] = &[
        "supersedes",
        "replaces",
        "corrects",
        "amends",
        "overrides",
        "revokes",
        "updates",
    ];
    for &v in VERBS {
        if let Some(pos) = find_ci(text, v) {
            let off = pos + v.len();
            if off == text.len() || !text.as_bytes()[off].is_ascii_alphanumeric() {
                out.is_superseding = true;
                let after = &text[off..text.floor_char_boundary((off + 96).min(text.len()))];
                let toks = norm_extract(after);
                if let Some(t) = toks.iter().find(|t| {
                    t.tok.starts_with("sec_")
                        || t.tok.starts_with("cov_")
                        || t.tok.starts_with("clause_")
                        || t.tok.starts_with("theorem_")
                        || t.tok.starts_with("lemma_")
                        || t.tok.starts_with("table_")
                        || t.tok.starts_with("eq_")
                        || t.tok.starts_with("side_letter_")
                }) {
                    out.target_ref = t.tok.clone();
                } else {
                    let ab = after.as_bytes();
                    for i in 0..ab.len().saturating_sub(1) {
                        if matches!(ab[i], b'v' | b'V')
                            && ab[i + 1].is_ascii_digit()
                            && (i == 0 || !ab[i - 1].is_ascii_alphanumeric())
                        {
                            let mut vb = String::from("v");
                            let mut p = i + 1;
                            while p < ab.len()
                                && (ab[p].is_ascii_digit() || ab[p] == b'.')
                                && vb.len() < 23
                            {
                                vb.push(if ab[p] == b'.' { '_' } else { ab[p] as char });
                                p += 1;
                            }
                            out.target_ref = vb;
                            break;
                        }
                    }
                }
                break;
            }
        }
    }

    const FROM_CUES: &[&str] = &[
        "effective ",
        "effective:",
        "effective date",
        "valid from",
        "valid_from",
        "starting ",
        "in effect from",
    ];
    for &c in FROM_CUES {
        if let Some(pos) = find_ci(text, c) {
            if let Some(ep) = find_ymd_near(&text[pos + c.len()..], 0) {
                out.valid_from_epoch = ep;
                break;
            }
        }
    }

    const UNTIL_CUES: &[&str] = &[
        "valid until",
        "valid_until",
        "valid through",
        "expires ",
        "expires:",
        "expiry:",
        "expiry ",
        "expiration:",
        "expiration ",
        "expired ",
        "ends ",
        "until ",
    ];
    for &c in UNTIL_CUES {
        if let Some(pos) = find_ci(text, c) {
            if let Some(ep) = find_ymd_near(&text[pos + c.len()..], 1) {
                out.valid_until_epoch = ep;
                break;
            }
        }
    }

    if let Some((pos, kwl)) = find_ci(text, "scope_tags:")
        .map(|p| (p, 11))
        .or_else(|| find_ci(text, "scope:").map(|p| (p, 6)))
    {
        let rest = text[pos + kwl..].trim_start_matches([' ', '\t', '[']);
        let end = rest
            .find([']', '\n', ';', '|'])
            .unwrap_or(rest.len());
        if end > 0 {
            append_scope(&mut out.scope_tags, &rest[..end]);
        }
    }
    if let Some(pos) = find_ci(text, "jurisdiction:") {
        let rest = text[pos + 13..].trim_start_matches(' ');
        let end = rest
            .bytes()
            .take_while(|&b| scope_char_ok(b))
            .count();
        if end > 0 && end < 32 {
            append_scope(&mut out.scope_tags, &format!("jurisdiction:{}", &rest[..end]));
        }
    }
    if let Some(pos) = find_ci(text, "bsl-") {
        if pos + 4 < text.len() && matches!(text.as_bytes()[pos + 4], b'1'..=b'4') {
            append_scope(
                &mut out.scope_tags,
                &format!("bsl:{}", text.as_bytes()[pos + 4] as char),
            );
        }
    }
    out
}
