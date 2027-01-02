//! Hardened `auto_supersede`, 3-Zone Conflict Badges, and 2-Tier Org/Repo RBAC Guard
//! (100% parity with `engram_supersede.h`).

use crate::hash::fnv1a_64;
use crate::norm::norm_extract;

pub const SUBJ_MAX_TOKS: usize = 24;
pub const REL_DISJOINT: i32 = 0;
pub const REL_CONFLICT_CHECK: i32 = 1;
pub const REL_AUTOSUPERSEDE: i32 = 2;

pub fn subj_is_generic(w: &str) -> bool {
    let b = w.as_bytes();
    if b.len() <= 1 {
        return true;
    }
    if b.iter().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if b[0] == b'v' && b.len() <= 4 && b[1].is_ascii_digit() {
        return true;
    }
    if (4..=6).contains(&b.len()) && &b[..3] == b"rev" && b[3].is_ascii_digit() {
        return true;
    }
    matches!(
        w,
        "active"
            | "current"
            | "latest"
            | "new"
            | "old"
            | "prev"
            | "previous"
            | "prior"
            | "default"
            | "main"
            | "base"
            | "core"
            | "global"
            | "local"
            | "custom"
            | "primary"
            | "standard"
            | "general"
            | "common"
            | "shared"
            | "temp"
            | "draft"
            | "final"
            | "updated"
            | "update"
            | "revised"
            | "revision"
            | "erratum"
            | "amendment"
            | "amend"
            | "policy"
            | "policies"
            | "protocol"
            | "protocols"
            | "rule"
            | "rules"
            | "config"
            | "setting"
            | "settings"
            | "param"
            | "params"
            | "parameter"
            | "spec"
            | "sop"
            | "guideline"
            | "note"
            | "notes"
            | "memo"
            | "doc"
            | "docs"
            | "item"
            | "entry"
            | "block"
            | "fact"
            | "record"
            | "check"
            | "gate"
            | "guard"
            | "limit"
            | "threshold"
            | "value"
            | "level"
            | "mode"
            | "type"
            | "rate"
            | "ratio"
            | "step"
            | "max"
            | "min"
            | "cap"
            | "floor"
            | "ceiling"
            | "target"
            | "window"
            | "period"
            | "bio"
            | "biology"
            | "wetlab"
            | "lab"
            | "chem"
            | "clinical"
            | "medical"
            | "finance"
            | "fin"
            | "legal"
            | "law"
            | "fund"
            | "deal"
            | "credit"
            | "compliance"
            | "paper"
            | "papers"
            | "research"
            | "arxiv"
            | "theory"
            | "math"
            | "physics"
            | "code"
            | "coding"
            | "dev"
            | "eng"
            | "ops"
            | "devops"
            | "repo"
            | "org"
            | "src"
            | "personal"
            | "everyday"
            | "home"
            | "work"
            | "app"
            | "api"
            | "sys"
            | "system"
            | "data"
            | "test"
            | "prod"
            | "staging"
            | "eu"
            | "us"
            | "uk"
            | "the"
            | "for"
            | "and"
            | "with"
            | "from"
            | "that"
            | "this"
            | "must"
            | "shall"
            | "should"
            | "use"
            | "using"
            | "all"
            | "any"
            | "not"
            | "never"
            | "always"
            | "only"
            | "strictly"
            | "required"
            | "now"
            | "on"
            | "going"
            | "forward"
            | "just"
            | "really"
            | "still"
            | "today"
            | "last"
            | "next"
            | "every"
            | "please"
            | "make"
            | "sure"
            | "need"
            | "want"
            | "keep"
            | "team"
            | "also"
            | "into"
            | "onto"
            | "over"
            | "under"
            | "instead"
            | "switched"
            | "migrated"
            | "moved"
            | "replaced"
            | "deprecated"
            | "remember"
            | "reminder"
            | "important"
            | "correction"
            | "actually"
            | "standing"
            | "nope"
    )
}

pub fn strip_key_version(key: &str) -> String {
    let kb = key.as_bytes();
    let mut out = String::with_capacity(kb.len() + 8);
    for (i, &c) in kb.iter().enumerate() {
        if matches!(c, b'-' | b'.' | b' ' | b'/') {
            out.push('_');
        } else if i > 0 && kb[i - 1].is_ascii_lowercase() && c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase() as char);
        } else {
            out.push(c.to_ascii_lowercase() as char);
        }
    }
    loop {
        if out.len() <= 2 {
            break;
        }
        let Some(us) = out.rfind('_') else { break };
        if us == 0 {
            break;
        }
        let suf = &out[us + 1..];
        let sb = suf.as_bytes();
        let strip = (sb.len() >= 2 && sb[0] == b'v' && sb[1].is_ascii_digit())
            || (sb.len() >= 4 && &sb[..3] == b"rev" && sb[3].is_ascii_digit())
            || (sb.len() == 4
                && sb[0] == b'2'
                && sb[1] == b'0'
                && sb[2].is_ascii_digit()
                && sb[3].is_ascii_digit())
            || matches!(suf, "old" | "new" | "updated" | "final")
            || (!sb.is_empty()
                && sb.len() <= 2
                && sb[0].is_ascii_digit()
                && out[..us].rfind('_').is_some_and(|prev_us| {
                    let prev_suf = &out.as_bytes()[prev_us + 1..us];
                    prev_suf.len() >= 2 && prev_suf[0] == b'v' && prev_suf[1].is_ascii_digit()
                }));
        if strip {
            out.truncate(us);
        } else {
            break;
        }
    }
    out
}

fn fold_latin_to_ascii(s: &str) -> std::borrow::Cow<'_, str> {
    if s.is_ascii() {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            'ă' | 'â' | 'à' | 'á' | 'ä' | 'ã' | 'å' => out.push('a'),
            'Ă' | 'Â' | 'À' | 'Á' | 'Ä' | 'Ã' | 'Å' => out.push('A'),
            'î' | 'ì' | 'í' | 'ï' => out.push('i'),
            'Î' | 'Ì' | 'Í' | 'Ï' => out.push('I'),
            'ș' | 'ş' => out.push('s'),
            'Ș' | 'Ş' => out.push('S'),
            'ț' | 'ţ' => out.push('t'),
            'Ț' | 'Ţ' => out.push('T'),
            'é' | 'è' | 'ê' | 'ë' => out.push('e'),
            'É' | 'È' | 'Ê' | 'Ë' => out.push('E'),
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' => out.push('o'),
            'Ó' | 'Ò' | 'Ô' | 'Ö' | 'Õ' | 'Ø' => out.push('O'),
            'ú' | 'ù' | 'û' | 'ü' => out.push('u'),
            'Ú' | 'Ù' | 'Û' | 'Ü' => out.push('U'),
            'ç' => out.push('c'),
            'Ç' => out.push('C'),
            'ñ' => out.push('n'),
            'Ñ' => out.push('N'),
            'ý' | 'ÿ' => out.push('y'),
            'Ý' => out.push('Y'),
            'ß' => out.push_str("ss"),
            other => out.push(other),
        }
    }
    std::borrow::Cow::Owned(out)
}

pub fn extract_subject_tokens(s: &str) -> Vec<String> {
    let folded = fold_latin_to_ascii(s);
    let b = folded.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < b.len() && toks.len() < SUBJ_MAX_TOKS {
        while i < b.len() && !b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let st = i;
        i += 1;
        while i < b.len() && b[i].is_ascii_alphanumeric() {
            if b[i - 1].is_ascii_lowercase() && b[i].is_ascii_uppercase() {
                break;
            }
            if i + 1 < b.len()
                && b[i - 1].is_ascii_uppercase()
                && b[i].is_ascii_uppercase()
                && b[i + 1].is_ascii_lowercase()
            {
                break;
            }
            i += 1;
        }
        let wl = (i - st).min(39);
        let mut low = String::with_capacity(wl);
        for &ch in &b[st..st + wl] {
            low.push(ch.to_ascii_lowercase() as char);
        }
        if subj_is_generic(&low) {
            continue;
        }
        if low.len() >= 6
            && (low.ends_with("shes")
                || low.ends_with("ches")
                || low.ends_with("xes")
                || low.ends_with("zes"))
        {
            low.truncate(low.len() - 2);
        } else if low.len() >= 5
            && low.ends_with('s')
            && !low.ends_with("ss")
            && !low.ends_with("is")
            && !low.ends_with("us")
            && !low.ends_with("os")
        {
            low.pop();
        }
        if subj_is_generic(&low) {
            continue;
        }
        if !toks.iter().any(|t| t == &low) {
            toks.push(low);
        }
    }
    toks
}

pub fn keys_should_autosupersede(old_key: &str, new_key: &str) -> bool {
    if old_key.is_empty() || new_key.is_empty() {
        return false;
    }
    if old_key == new_key {
        return true;
    }
    let base_a = strip_key_version(old_key);
    let base_b = strip_key_version(new_key);
    if base_a.len() >= 3 && base_a == base_b && !subj_is_generic(&base_a) {
        return true;
    }
    let ta = extract_subject_tokens(&base_a);
    let tb = extract_subject_tokens(&base_b);
    if ta.len() < 2 || tb.len() < 2 {
        return false;
    }
    let shared = ta.iter().filter(|a| tb.iter().any(|b| b == *a)).count();
    let mx = ta.len().max(tb.len());
    shared >= 2 && shared * 4 >= mx * 3
}

pub fn sup_has_word(low: &str, w: &str) -> bool {
    let hb = low.as_bytes();
    let wb = w.as_bytes();
    if wb.is_empty() || wb.len() > hb.len() {
        return false;
    }
    for i in 0..=hb.len() - wb.len() {
        if &hb[i..i + wb.len()] == wb {
            let l_ok = i == 0 || !(hb[i - 1].is_ascii_alphanumeric() || hb[i - 1] == b'_');
            let r_ok = i + wb.len() >= hb.len()
                || !(hb[i + wb.len()].is_ascii_alphanumeric() || hb[i + wb.len()] == b'_');
            if l_ok && r_ok {
                return true;
            }
        }
    }
    false
}

pub fn text_has_double_negation(low: &str) -> bool {
    low.contains("prohibited from not ")
        || low.contains("forbidden from not ")
        || low.contains("banned from not ")
        || low.contains("not allowed to not ")
        || low.contains("not permitted to not ")
        || low.contains("cannot fail to ")
        || low.contains("must not fail to ")
        || low.contains("must not omit ")
        || low.contains("must not skip ")
        || low.contains("never fail to ")
        || low.contains("never omit ")
}

pub fn has_disjoint_qualifiers(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let la = a[..a.floor_char_boundary(a.len().min(1023))].to_ascii_lowercase();
    let lb = b[..b.floor_char_boundary(b.len().min(1023))].to_ascii_lowercase();

    const QPAIRS: &[(&[&str], &[&str])] = &[
        (&["weekend", "weekends"], &["weekday", "weekdays"]),
        (&["daytime"], &["nighttime", "overnight"]),
        (&["morning"], &["evening", "afternoon"]),
        (&["before"], &["after"]),
        (
            &["staging", "sandbox", "nonprod", "dev"],
            &["production", "prod"],
        ),
        (&["internal"], &["external"]),
        (&["domestic"], &["international", "overseas"]),
        (
            &["inbound", "incoming", "ingress"],
            &["outbound", "outgoing", "egress"],
        ),
        (&["online"], &["offline"]),
        (&["remote"], &["onsite", "on-site"]),
        (
            &["return", "returns"],
            &["delivery", "deliveries", "shipment", "shipments"],
        ),
        (&["import", "imports"], &["export", "exports"]),
        (&["deposit", "deposits"], &["withdrawal", "withdrawals"]),
        (
            &["upload", "uploads", "uploaded"],
            &["download", "downloads", "downloaded"],
        ),
        (&["holiday", "holidays"], &["workday", "workdays"]),
        (&["peak"], &["off-peak"]),
        (&["blank", "synthetic"], &["signed", "live"]),
    ];

    for &(g1, g2) in QPAIRS {
        let a1 = g1.iter().any(|w| sup_has_word(&la, w));
        let b1 = g1.iter().any(|w| sup_has_word(&lb, w));
        let a2 = g2.iter().any(|w| sup_has_word(&la, w));
        let b2 = g2.iter().any(|w| sup_has_word(&lb, w));
        if (a1 && !a2 && b2 && !b1) || (a2 && !a1 && b1 && !b2) {
            return true;
        }
    }
    false
}

pub fn text_has_neg_polarity(s: &str) -> bool {
    let low = s[..s.floor_char_boundary(s.len().min(511))].to_ascii_lowercase();
    if text_has_double_negation(&low) {
        return false;
    }
    if low.contains("never ")
        || low.contains("do not ")
        || low.contains("don't ")
        || low.contains("does not ")
        || low.contains("doesn't ")
        || low.contains("not required")
        || low.contains("need not ")
        || low.contains("must not ")
        || low.contains("may not ")
        || low.contains("shall not ")
        || low.contains("forbid")
        || low.contains("prohibit")
        || low.contains("disable")
        || low.contains("block ")
        || low.contains("deny ")
    {
        return true;
    }
    if low.starts_with("no ")
        && !low.contains("no later")
        && !low.contains("no more")
        && !low.contains("no fewer")
        && !low.contains("no less")
    {
        return true;
    }
    false
}

pub fn text_extract_first_num(s: &str) -> Option<String> {
    let b = s.as_bytes();
    for i in 0..b.len() {
        if b[i].is_ascii_digit() && (i == 0 || !b[i - 1].is_ascii_alphabetic()) {
            let mut j = i;
            let mut out = String::new();
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.') && out.len() < 23 {
                out.push(b[j] as char);
                j += 1;
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
    }
    None
}

pub fn scan_conflict_badges_fast(syms: &[&str], texts: &[&str]) -> (Vec<bool>, usize) {
    let n = texts.len().min(10);
    let mut badges = vec![false; texts.len()];
    if n <= 1 {
        return (badges, 0);
    }
    struct Feat {
        th: Vec<u64>,
        neg: bool,
        num: Option<String>,
    }
    let feats: Vec<Feat> = texts[..n]
        .iter()
        .map(|t| {
            let toks = extract_subject_tokens(t);
            let th = toks.iter().map(|w| fnv1a_64(w.as_bytes())).collect();
            Feat {
                th,
                neg: text_has_neg_polarity(t),
                num: text_extract_first_num(t),
            }
        })
        .collect();

    let mut pairs = 0usize;
    for a in 0..n {
        if feats[a].th.is_empty() {
            continue;
        }
        for b in a + 1..n {
            if feats[b].th.is_empty() {
                continue;
            }
            if a < syms.len()
                && b < syms.len()
                && !syms[a].is_empty()
                && !syms[b].is_empty()
                && keys_should_autosupersede(syms[a], syms[b])
            {
                continue;
            }
            let shared = feats[a]
                .th
                .iter()
                .filter(|h| feats[b].th.contains(h))
                .count();
            if shared < 2 {
                continue;
            }
            if has_disjoint_qualifiers(texts[a], texts[b]) {
                continue;
            }
            let diff_num = match (&feats[a].num, &feats[b].num) {
                (Some(na), Some(nb)) => na != nb,
                _ => false,
            };
            let mn = feats[a].th.len().min(feats[b].th.len());
            let strong_med = shared >= 3 || shared * 2 >= mn;
            if (feats[a].neg != feats[b].neg) || (diff_num && strong_med) {
                badges[a] = true;
                badges[b] = true;
                pairs += 1;
            }
        }
    }
    (badges, pairs)
}

pub fn rbac_repo_conflicts_org(
    org_sym: &str,
    org_text: &str,
    repo_sym: &str,
    repo_text: &str,
) -> bool {
    if !org_sym.is_empty() && !repo_sym.is_empty() && keys_should_autosupersede(org_sym, repo_sym) {
        return true;
    }
    if org_text.is_empty() || repo_text.is_empty() {
        return false;
    }
    let rlow = repo_text[..repo_text.floor_char_boundary(repo_text.len().min(2047))]
        .to_ascii_lowercase();
    const OVERRIDE_CUES: &[&str] = &[
        "override org",
        "overrides org",
        "supersede org",
        "supersedes org",
        "replace org",
        "replaces org",
        "waive org",
        "waives org",
        "ignore org",
        "bypass org",
        "disable org",
        "exempt from org",
        "override corporate",
        "override security",
        "override compliance",
        "disable tls",
        "verify=false",
        "allow plaintext",
        "skip mfa",
        "skip auth",
        "skip kyc",
        "skip ofac",
        "log api key",
        "log secret",
        "commit .env",
        "allow wildcard cors",
        "disable audit",
        "waive bsl",
        "ignore bsl",
        "override bsl",
        "disable encryption",
        "override gdpr",
        "waive gdpr",
        "ignore gdpr",
        "exempt from sec",
        "override policy",
        "supersedes section",
        "replaces section",
        "supersedes covenant",
        "replaces covenant",
        "waives covenant",
        "disable guard",
    ];
    if OVERRIDE_CUES.iter().any(|c| rlow.contains(c)) {
        return true;
    }
    if org_text.bytes().any(|b| b.is_ascii_digit()) && rlow.bytes().any(|b| b.is_ascii_digit()) {
        let ot = norm_extract(org_text);
        let rt = norm_extract(repo_text);
        for o in &ot {
            if !(o.tok.starts_with("sec_")
                || o.tok.starts_with("cov_")
                || o.tok.starts_with("clause_")
                || o.tok.starts_with("art_"))
            {
                continue;
            }
            if rt.iter().any(|r| r.tok == o.tok) {
                return true;
            }
        }
    }
    let os = extract_subject_tokens(org_text);
    let rs = extract_subject_tokens(repo_text);
    let shared = os.iter().filter(|a| rs.iter().any(|b| b == *a)).count();
    if shared >= 2 {
        const CONTRA: &[&str] = &[
            "override",
            "supersede",
            "replace",
            "waive",
            "exempt",
            "disable",
            "bypass",
            "skip",
            "ignore",
            "relax",
            "allow",
            "permit",
            "instead",
            "reduce",
            "lower",
            "raise",
            "extend",
            "shorten",
            "exception",
            "unencrypted",
        ];
        if CONTRA.iter().any(|c| rlow.contains(c)) {
            return true;
        }
        if !os.is_empty() && (shared >= 4 || shared * 2 >= os.len()) {
            return true;
        }
    }
    false
}

fn norm_scope_for_supersede(scope: &str) -> Vec<String> {
    let mut tags: Vec<String> = scope
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "conflict_check")
        .collect();
    tags.sort();
    tags.dedup();
    tags
}

fn sup_stem_tok(raw: &str) -> String {
    let mut s = raw
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .to_ascii_lowercase();
    if s.len() >= 5 && s.ends_with("ies") {
        s.truncate(s.len() - 3);
        s.push('y');
    } else if s.len() >= 5 && s.ends_with('s') && !s.ends_with("ss") {
        s.pop();
    }
    s
}

fn is_qual_stop(w: &str) -> bool {
    matches!(
        w,
        "the"
            | "a"
            | "an"
            | "our"
            | "my"
            | "your"
            | "their"
            | "we"
            | "you"
            | "they"
            | "he"
            | "she"
            | "it"
            | "this"
            | "that"
            | "these"
            | "those"
            | "all"
            | "any"
            | "every"
            | "each"
            | "in"
            | "on"
            | "at"
            | "of"
            | "to"
            | "for"
            | "with"
            | "by"
            | "from"
            | "as"
            | "and"
            | "or"
            | "be"
            | "is"
            | "are"
            | "now"
            | "here"
            | "there"
            | "repo"
            | "repository"
            | "project"
            | "codebase"
            | "everything"
            | "always"
            | "never"
            | "only"
            | "running"
            | "using"
            | "doing"
            | "making"
            | "writing"
            | "primary"
            | "default"
            | "main"
            | "new"
            | "old"
            | "current"
            | "active"
            | "other"
            | "more"
            | "most"
            | "some"
            | "such"
            | "own"
            | "same"
    )
}

fn is_generic_qual_head(w: &str) -> bool {
    matches!(
        w,
        "app"
            | "service"
            | "site"
            | "code"
            | "file"
            | "test"
            | "build"
            | "script"
            | "tool"
            | "job"
            | "system"
            | "package"
            | "dependency"
            | "query"
            | "call"
            | "log"
            | "queue"
            | "workflow"
            | "pipeline"
            | "cluster"
            | "environment"
            | "env"
            | "container"
            | "database"
            | "db"
            | "endpoint"
            | "api"
            | "component"
            | "module"
            | "layer"
    )
}

fn find_word_after(low: &str, pat: &str, start: usize) -> Option<usize> {
    let hb = low.as_bytes();
    let pb = pat.as_bytes();
    if pb.is_empty() || start + pb.len() > hb.len() {
        return None;
    }
    for i in start..=hb.len() - pb.len() {
        if &hb[i..i + pb.len()] == pb {
            let l_ok = i == 0 || !(hb[i - 1].is_ascii_alphanumeric() || hb[i - 1] == b'_');
            let r_ok = i + pb.len() >= hb.len()
                || !(hb[i + pb.len()].is_ascii_alphanumeric() || hb[i + pb.len()] == b'_');
            if l_ok && r_ok {
                return Some(i);
            }
        }
    }
    None
}

/// Extracts component/environment/purpose qualifier tokens after `for ...` / `in ...` / `on ...`
/// (ignoring generic whole-repo phrases like `"in this repo"`, `"in this project"`, `"from now on"`).
fn extract_target_qualifiers(text: &str) -> Vec<String> {
    let low = text[..text.floor_char_boundary(text.len().min(1024))].to_ascii_lowercase();
    let mut quals: Vec<String> = Vec::new();
    for prep in ["for ", "in ", "on ", "during "] {
        let mut pos = 0usize;
        while let Some(idx) = find_word_after(&low, prep.trim(), pos) {
            pos = idx + prep.len();
            // Skip temporal/update idioms: "from now on", "on friday", "on thursday", "going forward"
            if prep == "on " {
                let before = low[..idx].trim_end();
                if before.ends_with("from now") || before.ends_with("now") {
                    continue;
                }
            }
            if pos >= low.len() {
                break;
            }
            let rest = &low[pos..];
            // Skip whole-repo framing phrases ("in this repo we always...", "for this project, ...")
            // so a leading repo-wide phrase never leaks the main verb clause into scope qualifiers.
            const REPO_WIDE_PREFIXES: &[&str] = &[
                "this repo",
                "the repo",
                "our repo",
                "this repository",
                "the repository",
                "our repository",
                "this project",
                "the project",
                "our project",
                "this codebase",
                "the codebase",
                "our codebase",
                "this workspace",
                "the workspace",
                "our workspace",
                "here",
            ];
            let is_repo_wide = REPO_WIDE_PREFIXES.iter().any(|pfx| {
                rest.strip_prefix(pfx).is_some_and(|after| {
                    after.is_empty()
                        || after
                            .as_bytes()
                            .first()
                            .is_some_and(|&b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
                })
            });
            if is_repo_wide {
                continue;
            }
            // Cut at clause / preposition boundaries
            let mut end = rest.len();
            for stop in [
                ",", ";", ".", "!", "?", " instead", " rather", " over ", " not ", " never ",
                " always ", " from ", " to ", " with ", " when ", " unless ", " because ",
                " in this repo", " in this project", " in the repo", " in our repo",
            ] {
                if let Some(p) = rest.find(stop) {
                    if p < end {
                        end = p;
                    }
                }
            }
            let frag = rest[..end].trim();
            if frag.is_empty() {
                continue;
            }
            // Skip pure weekday/time phrases ("on thursday mornings", "on friday afternoons")
            if prep == "on "
                && (frag.starts_with("monday")
                    || frag.starts_with("tuesday")
                    || frag.starts_with("wednesday")
                    || frag.starts_with("thursday")
                    || frag.starts_with("friday")
                    || frag.starts_with("saturday")
                    || frag.starts_with("sunday"))
            {
                continue;
            }
            let mut words: Vec<String> = Vec::new();
            for raw_w in frag.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
                if words.len() >= 4 {
                    break;
                }
                let w = sup_stem_tok(raw_w);
                if w.len() < 2 || is_qual_stop(&w) {
                    continue;
                }
                // Pure digits are values, not scope qualifiers
                if w.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                words.push(w);
            }
            for w in words {
                if !quals.contains(&w) {
                    quals.push(w);
                }
            }
        }
    }
    quals
}

fn qualifiers_conflict(qa: &[String], qb: &[String]) -> bool {
    if qa.is_empty() || qb.is_empty() {
        return false;
    }
    // Check distinguishing (non-generic-head) tokens first; fall back to full sets if all are heads.
    let da: Vec<&String> = qa.iter().filter(|w| !is_generic_qual_head(w)).collect();
    let db: Vec<&String> = qb.iter().filter(|w| !is_generic_qual_head(w)).collect();
    let (sa, sb): (Vec<&String>, Vec<&String>) = if !da.is_empty() && !db.is_empty() {
        (da, db)
    } else {
        (qa.iter().collect(), qb.iter().collect())
    };
    let a_has_uniq = sa.iter().any(|w| !sb.contains(w));
    let b_has_uniq = sb.iter().any(|w| !sa.contains(w));
    a_has_uniq && b_has_uniq
}

fn is_entity_stop(w: &str) -> bool {
    matches!(
        w,
        "the"
            | "a"
            | "an"
            | "our"
            | "my"
            | "your"
            | "this"
            | "that"
            | "any"
            | "all"
            | "old"
            | "legacy"
            | "previous"
            | "using"
            | "use"
            | "with"
            | "to"
            | "for"
            | "in"
            | "on"
            | "of"
            | "and"
            | "or"
            | "not"
            | "never"
            | "always"
            | "anymore"
            | "instead"
            | "now"
            | "repo"
            | "project"
            | "here"
            | "it"
            | "them"
    )
}

fn push_entity_phrase(out: &mut Vec<String>, frag: &str) {
    let mut end = frag.len();
    for stop in [
        ",", ";", ".", "!", "?", " to ", " with ", " for ", " in ", " on ", " when ", " because ",
        " anymore", " instead", " rather", " over ", " and ",
    ] {
        if let Some(p) = frag.find(stop) {
            if p < end {
                end = p;
            }
        }
    }
    let slice = frag[..end].trim();
    let mut taken = 0usize;
    for raw_w in slice.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.')
    {
        let w = raw_w
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .to_ascii_lowercase();
        if w.len() < 2 || is_entity_stop(&w) {
            continue;
        }
        if !out.contains(&w) {
            out.push(w);
        }
        taken += 1;
        if taken >= 2 {
            break;
        }
    }
}

/// Extracts `(replaced_entities, has_global_ban)` explicitly named as deprecated/replaced in `text`.
fn extract_replaced_entities(text: &str) -> (Vec<String>, bool) {
    let low = text[..text.floor_char_boundary(text.len().min(1024))].to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    let mut has_global_ban = false;

    for pat in [
        "instead of ",
        "rather than ",
        ", not ",
        " - not ",
        " \u{2014} not ",
        " \u{2013} not ",
    ] {
        let mut pos = 0usize;
        while let Some(idx) = low[pos..].find(pat) {
            let start = pos + idx + pat.len();
            push_entity_phrase(&mut out, &low[start..]);
            pos = start;
        }
    }

    // "prefer X over Y" / "use X over Y" / "choose X over Y"
    if find_word_after(&low, "prefer", 0).is_some()
        || find_word_after(&low, "choose", 0).is_some()
        || find_word_after(&low, "pick", 0).is_some()
    {
        let mut pos = 0usize;
        while let Some(idx) = find_word_after(&low, "over", pos) {
            let start = idx + 4;
            if start < low.len() {
                push_entity_phrase(&mut out, low[start..].trim_start());
            }
            pos = start;
        }
    }

    // "switch/migrate/move/change/transition/convert from <OLD> to <NEW>"
    for verb in [
        "switch",
        "switched",
        "switching",
        "migrate",
        "migrated",
        "migrating",
        "move",
        "moved",
        "moving",
        "change",
        "changed",
        "transition",
        "transitioned",
        "convert",
        "converted",
    ] {
        if let Some(vpos) = find_word_after(&low, verb, 0) {
            if let Some(fpos) = find_word_after(&low, "from", vpos) {
                if fpos <= vpos + 32 {
                    let after_from = low[fpos + 4..].trim_start();
                    if after_from.contains(" to ") {
                        push_entity_phrase(&mut out, after_from);
                    }
                }
            }
        }
    }

    // "replace/replaced/replacing/swap/swapped <OLD> with/for <NEW>"
    for verb in ["replace", "replaced", "replacing", "swap", "swapped", "swapping"] {
        if let Some(vpos) = find_word_after(&low, verb, 0) {
            let after_v = low[vpos + verb.len()..].trim_start();
            if after_v.contains(" with ") || after_v.contains(" for ") {
                push_entity_phrase(&mut out, after_v);
            }
        }
    }

    // Explicit ban/deprecation of <OLD>: "stop using <OLD>", "no longer use <OLD>", "deprecate <OLD>", "drop <OLD>"
    for pat in [
        "stop using ",
        "stopped using ",
        "no longer use ",
        "no longer using ",
        "don't use ",
        "do not use ",
        "never use ",
        "deprecate ",
        "deprecated ",
        "drop ",
        "dropped ",
    ] {
        let mut pos = 0usize;
        while let Some(idx) = low[pos..].find(pat) {
            let start = pos + idx + pat.len();
            // For "don't/do not/never use", require an explicit temporal/replacement marker so ordinary
            // prohibitions ("never use mocks") don't falsely act as global bans unless updating.
            let is_strict_ban = matches!(
                pat,
                "stop using "
                    | "stopped using "
                    | "no longer use "
                    | "no longer using "
                    | "deprecate "
                    | "deprecated "
            ) || low.contains("anymore")
                || low.contains("instead")
                || low.contains("from now on");
            if is_strict_ban {
                let before_len = out.len();
                push_entity_phrase(&mut out, &low[start..]);
                if out.len() > before_len {
                    has_global_ban = true;
                }
            }
            pos = start;
        }
    }

    (out, has_global_ban)
}

/// Returns the active/prescribed portion of `text` with rejected clauses
/// (`instead of ...`, `rather than ...`, `, not ...`, `; never ...`, `stop using ...`) stripped out.
fn extract_active_prescribed_text(text: &str) -> String {
    let low = text[..text.floor_char_boundary(text.len().min(1024))].to_ascii_lowercase();
    let mut active = low.clone();
    for marker in [
        "instead of ",
        "rather than ",
        ", not ",
        " - not ",
        " \u{2014} not ",
        "; never ",
        "; do not ",
        "; don't ",
    ] {
        while let Some(idx) = active.find(marker) {
            let tail = &active[idx + marker.len()..];
            // Strip up to next preposition/clause boundary so trailing qualifiers stay, or clause end
            let mut end_rel = tail.len();
            for boundary in [".", ";", " for ", " in ", " on ", " when "] {
                if let Some(p) = tail.find(boundary) {
                    if p < end_rel {
                        end_rel = p;
                    }
                }
            }
            let cut_end = idx + marker.len() + end_rel;
            let mut next = String::with_capacity(active.len());
            next.push_str(&active[..idx]);
            next.push(' ');
            next.push_str(&active[cut_end..]);
            active = next;
        }
    }
    active
}

fn text_has_explicit_update_cue(text: &str) -> bool {
    let low = text[..text.floor_char_boundary(text.len().min(512))].to_ascii_lowercase();
    const CUES: &[&str] = &[
        "from now on",
        "actually",
        "going forward",
        "starting now",
        "effective immediately",
        "update:",
        "correction:",
        "no longer",
        "anymore",
        "instead",
        "switched to",
        "changed to",
        "migrated to",
        "moved to",
    ];
    CUES.iter().any(|c| low.contains(c))
}

/// Safe semantic auto-supersede decision for auto-captured standing rules.
///
/// Design principle: **wrongly retiring a valid rule is WORSE than keeping a duplicate.**
/// Coexisting rules (different scopes, disjoint temporal intervals, disjoint qualifiers,
/// different components, or a scoped exception against a repo-wide rule) MUST BOTH SURVIVE.
#[allow(clippy::too_many_arguments)]
pub fn should_auto_supersede_captured_rule(
    old_key: &str,
    old_text: &str,
    old_scope: &str,
    old_vf: i64,
    old_vu: i64,
    new_key: &str,
    new_text: &str,
    new_scope: &str,
    new_vf: i64,
    new_vu: i64,
) -> bool {
    if crate::temporal::intervals_are_disjoint(old_vf, old_vu, new_vf, new_vu) {
        return false;
    }
    if norm_scope_for_supersede(old_scope) != norm_scope_for_supersede(new_scope) {
        return false;
    }
    if old_key == new_key || keys_should_autosupersede(old_key, new_key) {
        return true;
    }
    if old_text.is_empty() || new_text.is_empty() {
        return false;
    }
    if has_disjoint_qualifiers(old_text, new_text) {
        return false;
    }

    let qual_old = extract_target_qualifiers(old_text);
    let qual_new = extract_target_qualifiers(new_text);

    // Veto Q1: A narrowly scoped exception ("Use bun for build scripts") must NEVER retire
    // a broader repo-wide rule — unless every qualifier token in `qual_new` already appears
    // as a stemmed word in `old_text` (e.g. "Always run tests with jest" vs
    // "Switch from jest to vitest for running tests").
    if qual_old.is_empty() && !qual_new.is_empty() {
        let old_words: Vec<String> = old_text
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .map(sup_stem_tok)
            .filter(|w| w.len() >= 2)
            .collect();
        let all_already_in_old = qual_new.iter().all(|q| old_words.iter().any(|w| w == q));
        if !all_already_in_old {
            return false;
        }
    }
    // Veto Q2: Two differently scoped rules ("for the web app" vs "for scripts", "unit tests" vs "e2e tests")
    // MUST coexist!
    if qualifiers_conflict(&qual_old, &qual_new) {
        return false;
    }

    // Criterion A: Explicit replacement of an active prescribed entity in `old_text`
    // (e.g., "use bun instead of pnpm", "switch from jest to vitest", "stop using pip; use uv").
    let (replaced_ents, has_global_ban) = extract_replaced_entities(new_text);
    if !replaced_ents.is_empty() {
        // Veto Q3: A broad new rule can retire a narrowly scoped old rule ONLY via an explicit global ban
        // (e.g., "Stop using pip; always use uv instead" retiring "Always use pip for Python packages").
        let scope_compatible = qual_old.is_empty() || !qual_new.is_empty() || has_global_ban;
        if scope_compatible {
            let old_active = extract_active_prescribed_text(old_text);
            let old_active_is_neg = text_has_neg_polarity(&old_active);
            if !old_active_is_neg {
                for ent in &replaced_ents {
                    if sup_has_word(&old_active, ent) {
                        return true;
                    }
                    let stemmed = sup_stem_tok(ent);
                    if stemmed.len() >= 4 && sup_has_word(&old_active, &stemmed) {
                        return true;
                    }
                }
            }
        }
    }

    // Criterion B: Explicit update/revision cue + compatible scope + high-confidence same-subject contradiction
    // (handles numeric updates like "4 spaces -> 2 spaces", "30s -> 10s", and polarity flips "always -> never").
    if text_has_explicit_update_cue(new_text) && qual_old.is_empty() == qual_new.is_empty() {
        let ta = extract_subject_tokens(old_text);
        let tb = extract_subject_tokens(new_text);
        let shared = ta.iter().filter(|a| tb.iter().any(|b| b == *a)).count();
        let min_len = ta.len().min(tb.len());
        if shared >= 2 && min_len > 0 && shared * 2 >= min_len {
            let (sc, _) = crate::contradict::contradict_score_pair_ex(
                old_key, old_text, new_key, new_text, 0.0, None,
            );
            if sc >= 0.72 {
                return true;
            }
        }
    }

    false
}

/// Returns true if two blocks cover disjoint scopes, temporal windows, or target qualifiers
/// (e.g. UK vs US, `pnpm` web app vs `bun` scripts, `prod` vs `staging`) and must NOT be merged.
pub fn blocks_have_disjoint_scopes(
    a: &crate::cartridge::JsonlBlock,
    b: &crate::cartridge::JsonlBlock,
) -> bool {
    if norm_scope_for_supersede(&a.scope_tags) != norm_scope_for_supersede(&b.scope_tags) {
        return true;
    }
    if crate::temporal::intervals_are_disjoint(
        a.valid_from_epoch,
        a.valid_until_epoch,
        b.valid_from_epoch,
        b.valid_until_epoch,
    ) {
        return true;
    }
    if has_disjoint_qualifiers(&a.text, &b.text) {
        return true;
    }
    let qa = extract_target_qualifiers(&a.text);
    let qb = extract_target_qualifiers(&b.text);
    qualifiers_conflict(&qa, &qb)
}

/// Shared active-conflict detector used by both `dotengram doctor` and `dotengram hygiene`
/// so both commands report the exact same conflict count and conflicting key pairs.
/// Respects explicit scopes, disjoint temporal intervals, disjoint qualifiers (e.g. UK vs US,
/// frontend vs CLI, prod vs staging), and skips auto-generated `map_mod_*` architecture rows.
pub fn detect_active_conflicts(blks: &[crate::cartridge::JsonlBlock]) -> Vec<(String, String)> {
    let lim = blks.len().min(256);
    let live_texts: Vec<&str> = blks
        .iter()
        .take(lim)
        .filter(|b| b.alive && !b.key.starts_with("map_mod_") && !b.text.is_empty())
        .map(|b| b.text.as_str())
        .collect();
    let cdf = crate::contradict::build_corpus_df(&live_texts);
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut flagged_explicit: Vec<usize> = Vec::new();
    for i in 0..lim {
        let bi = &blks[i];
        if !bi.alive || bi.key.starts_with("map_mod_") {
            continue;
        }
        if bi.scope_tags.contains("conflict_check")
            || bi.text.contains("conflict]")
            || bi.text.contains("[CONFLICT_CHECK]")
        {
            flagged_explicit.push(i);
            continue;
        }
        for bj in blks.iter().take(lim).skip(i + 1) {
            if !bj.alive || bj.key.starts_with("map_mod_") {
                continue;
            }
            if norm_scope_for_supersede(&bi.scope_tags) != norm_scope_for_supersede(&bj.scope_tags)
            {
                continue;
            }
            if crate::temporal::intervals_are_disjoint(
                bi.valid_from_epoch,
                bi.valid_until_epoch,
                bj.valid_from_epoch,
                bj.valid_until_epoch,
            ) {
                continue;
            }
            if has_disjoint_qualifiers(&bi.text, &bj.text) {
                continue;
            }
            let qa = extract_target_qualifiers(&bi.text);
            let qb = extract_target_qualifiers(&bj.text);
            if qualifiers_conflict(&qa, &qb) {
                continue;
            }
            let (cs, _) = crate::contradict::contradict_score_pair_ex(
                &bi.key,
                &bi.text,
                &bj.key,
                &bj.text,
                0.0,
                Some(&cdf),
            );
            if cs >= 0.60 {
                pairs.push((bi.key.clone(), bj.key.clone()));
            }
        }
    }
    for idx in flagged_explicit {
        let k = &blks[idx].key;
        if !pairs.iter().any(|(a, b)| a == k || b == k) {
            pairs.push((k.clone(), "conflict_check".to_string()));
        }
    }
    pairs
}
