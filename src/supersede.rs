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

pub fn extract_subject_tokens(s: &str) -> Vec<String> {
    let b = s.as_bytes();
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
        if low.len() >= 5 && low.ends_with('s') && !low.ends_with("ss") {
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
