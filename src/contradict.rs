//! Corpus-Adaptive IDF-Calibrated Write-Time Contradiction Engine
//! (100% parity with `engram_contradict.h`).

use crate::hash::fnv1a_64;
use crate::supersede::{
    has_disjoint_qualifiers, keys_should_autosupersede, subj_is_generic, text_has_double_negation,
};
use std::collections::HashMap;

pub const CONFLICT_MAX_HITS: usize = 5;
pub const CONFLICT_BADGE_UTF8: &str = "[\u{26A0}\u{FE0F} conflict]";

#[derive(Debug, Clone)]
pub struct ContradictHit {
    pub existing_idx: usize,
    pub score: f32,
    pub reason: &'static str,
}

#[derive(Debug, Default)]
pub struct CorpusDf {
    pub live_docs: usize,
    pub df: HashMap<u64, u16>,
}

impl CorpusDf {
    pub fn add_stem(&mut self, h: u64) {
        if h == 0 {
            return;
        }
        let e = self.df.entry(h).or_insert(0);
        *e = e.saturating_add(1);
    }

    pub fn is_boilerplate(&self, h: u64) -> bool {
        if self.live_docs < 8 {
            return false;
        }
        let d = self.df.get(&h).copied().unwrap_or(0) as usize;
        d * 4 > self.live_docs
    }
}

/// Deterministic fast text-to-dim projection matching `engram_kvec_encode_text_det`.
pub fn kvec_encode_text_det(text: &str, dim: usize) -> Vec<f32> {
    let mut out = vec![0.0f32; dim];
    let b = text.as_bytes();
    if b.is_empty() || dim == 0 {
        return out;
    }
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && !(b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        let s = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        let wl = i - s;
        if wl < 2 {
            continue;
        }
        let mut h1: u64 = 14_695_981_039_346_656_037;
        let mut h2: u64 = 0x9E37_79B9_7F4A_7C15;
        for k in 0..wl {
            let c = b[s + k].to_ascii_lowercase();
            h1 ^= c as u64;
            h1 = h1.wrapping_mul(1_099_511_628_211);
            h2 ^= c.wrapping_add(k as u8) as u64;
            h2 = h2.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        }
        let w = if wl >= 6 { 1.5f32 } else { 1.0f32 };
        let idx1 = (h1 % (dim as u64)) as usize;
        let idx2 = (h2 % (dim as u64)) as usize;
        out[idx1] += if ((h1 >> 32) & 1) != 0 { w } else { -w };
        out[idx2] += if ((h2 >> 32) & 1) != 0 {
            0.7 * w
        } else {
            -0.7 * w
        };
    }
    let norm2: f32 = out.iter().map(|v| v * v).sum();
    if norm2 > 1e-12 {
        let inv = 1.0 / norm2.sqrt();
        for v in &mut out {
            *v *= inv;
        }
    }
    out
}

fn concept_family(w: &str) -> Option<(&'static str, bool)> {
    match w {
        "postgresql" | "postgres" | "clickhouse" | "sqlite" | "mysql" | "mongodb" => {
            Some(("c_db", true))
        }
        "database" | "oltp" | "replica" => Some(("c_db_t", false)),
        "serial" | "uuidv7" | "uuid" | "autoincrement" => Some(("c_pk", true)),
        "primary" => Some(("c_pk_t", false)),
        "memcached" | "redis" => Some(("c_cache", true)),
        "counter" | "limiting" => Some(("c_ratelimit", false)),
        "cookie" | "samesite" | "login" | "session" | "httponly" => Some(("c_session", false)),
        "lax" | "strict" => Some(("c_samesite", true)),
        "mfa" | "passcode" => Some(("c_mfa_t", false)),
        "webauthn" | "sms" => Some(("c_mfa", true)),
        "vpn" | "mesh" => Some(("c_vpn_t", false)),
        "openvpn" | "tailscale" | "wireguard" => Some(("c_vpn", true)),
        "ubuntu" | "fedora" => Some(("c_ci_os", true)),
        "runner" | "integration" => Some(("c_ci_t", false)),
        "poetry" | "uv" | "pip" => Some(("c_pypkg", true)),
        "dependency" | "lockfile" => Some(("c_pypkg_t", false)),
        "webpack" | "vite" | "rollup" => Some(("c_jsbuild", true)),
        "bundle" | "frontend" => Some(("c_jsbuild_t", false)),
        "splunk" | "loki" => Some(("c_logs", true)),
        "vector" | "container" | "log" => Some(("c_logs_t", false)),
        "confluence" | "markdown" | "wiki" => Some(("c_docs", true)),
        "runbook" => Some(("c_docs_t", false)),
        "opsgenie" | "pagerduty" => Some(("c_oncall", true)),
        "escalation" | "oncall" | "p0" => Some(("c_oncall_t", false)),
        "release" | "deployment" | "deploy" => Some(("c_deploy_t", false)),
        "friday" | "thursday" => Some(("c_deploy", true)),
        "webhook" => Some(("c_webhook_t", false)),
        "soap" | "xml" | "json" => Some(("c_wirefmt", true)),
        "gpt" | "openai" | "claude" | "haiku" => Some(("c_llm", true)),
        "draft" | "drafting" => Some(("c_support", false)),
        "branch" | "repository" | "repositorie" => Some(("c_git_t", false)),
        "master" | "main" => Some(("c_git", true)),
        "png" | "webp" | "svg" => Some(("c_img", true)),
        "banner" | "hero" => Some(("c_banner", false)),
        "zoom" | "slack" => Some(("c_standup", true)),
        "standup" => Some(("c_standup_t", false)),
        "synchronous" | "async" => Some(("c_standup_m", true)),
        "lysis" => Some(("c_lysis", false)),
        "benchtop" | "coldroom" | "chilled" => Some(("c_temp", true)),
        "temperature" => Some(("c_temp_t", false)),
        "polymerase" | "genomic" | "pcr" | "amplify" => Some(("c_pcr_t", false)),
        "taq" | "q5" => Some(("c_pcr", true)),
        "ampicillin" | "kanamycin" => Some(("c_abx", true)),
        "coli" | "agar" | "colonie" => Some(("c_ecoli", false)),
        "hek" => Some(("c_hek", false)),
        "centrifuge" | "pellet" | "spin" | "spinning" | "rpm" => Some(("c_spin_t", false)),
        "dmem" | "serum" | "culture" => Some(("c_media_t", false)),
        "fbs" | "bovine" | "knockout" => Some(("c_media", true)),
        "microplate" | "plate" | "well" => Some(("c_plate", false)),
        "screen" | "screening" | "drug" => Some(("c_screen", false)),
        "invoice" | "billed" | "settle" | "emea" => Some(("c_billing", false)),
        "eur" | "euro" | "gbp" | "chf" => Some(("c_ccy", true)),
        "contract" | "agreement" | "payment" | "settlement" | "net" => Some(("c_terms", false)),
        "flight" | "travel" | "economy" | "cabin" | "seating" | "air" => Some(("c_travel", false)),
        "receipt" | "expense" | "reimbursable" | "expensify" => Some(("c_expense", false)),
        "carry" | "waterfall" | "gp" => Some(("c_carry_t", false)),
        "european" | "american" => Some(("c_carry", true)),
        "mark" | "nav" | "valued" | "portfolio" | "illiquid" => Some(("c_val_t", false)),
        "quarterly" | "quarter" | "december" => Some(("c_val", true)),
        "encrypted" | "encryption" | "unencrypted" | "plaintext" | "cleartext" => {
            Some(("c_crypto", true))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumAttr {
    None,
    Time,
    Clock,
    Port,
    Mem,
    Money,
    Net,
    Temp,
    Spin,
    Plate,
    Vol,
    Conn,
    Count,
    Rotate,
    Review,
}

#[derive(Debug, Clone)]
struct NumTok {
    val: String,
    attr: NumAttr,
    sub_attr_h: u64,
}

#[derive(Debug, Default)]
struct DocFeat {
    stem_h: Vec<u64>,
    fams: Vec<(u64, u64, bool)>,
    cap_ent_h: Vec<u64>,
    lead_ent_h: u64,
    lead_head_h: u64,
    nums: Vec<NumTok>,
    has_neg_pol: bool,
    has_swap_cue: bool,
}

fn econ_has_word(low: &str, w: &str) -> bool {
    crate::supersede::sup_has_word(low, w)
}

fn classify_unit_word(w: &str) -> (NumAttr, u64) {
    let attr = match w {
        "s" | "sec" | "secs" | "second" | "seconds" | "ms" | "us" | "min" | "mins" | "minute"
        | "minutes" | "hr" | "hrs" | "hour" | "hours" | "day" | "days" | "week" | "weeks"
        | "month" | "months" | "year" | "years" | "ttl" | "timeout" | "interval" | "duration"
        | "retention" | "retain" | "retained" | "archive" | "archived" | "keepalive" => {
            NumAttr::Time
        }
        "review" | "reviewed" | "audit" | "audited" | "inspect" | "inspected" => NumAttr::Review,
        "rotate" | "rotates" | "rotation" => NumAttr::Rotate,
        "am" | "pm" | "utc" | "gmt" | "est" | "pst" => NumAttr::Clock,
        "port" | "tcp" | "udp" => NumAttr::Port,
        "kb" | "kib" | "mb" | "mib" | "gb" | "gib" | "tb" | "byte" | "bytes" | "vram" | "ram"
        | "memory" | "payload" | "chunk" | "attachment" => NumAttr::Mem,
        "usd" | "eur" | "gbp" | "chf" | "dollar" | "dollars" | "expense" | "expenses"
        | "receipt" => NumAttr::Money,
        "net" => NumAttr::Net,
        "c" | "f" | "celsius" | "fahrenheit" | "temperature" | "annealing" => NumAttr::Temp,
        "rpm" | "g" | "rcf" | "spin" | "centrifuge" => NumAttr::Spin,
        "well" | "wells" | "plate" | "microplate" => NumAttr::Plate,
        "ul" | "ml" | "l" | "liter" | "liters" | "volume" => NumAttr::Vol,
        "conn" | "connection" | "connections" | "pool" => NumAttr::Conn,
        "replica" | "replicas" | "core" | "cores" | "cpu" | "cpus" | "thread" | "threads"
        | "worker" | "workers" | "partition" | "partitions" | "shard" | "shards" | "probe"
        | "probes" | "approval" | "approvals" | "approver" | "approvers" | "signer" | "signers"
        | "signature" | "signatures" | "reviewer" | "reviewers" | "manager" | "managers"
        | "officer" | "officers" | "director" | "directors" | "owner" | "owners" | "witness"
        | "witnesses" | "copy" | "copies" | "backup" | "backups" | "attempt" | "attempts"
        | "hop" | "hops" | "step" | "steps" | "node" | "nodes" | "region" | "regions"
        | "requests" | "req" | "seed" | "co2" | "retry" | "retries" | "space" | "spaces"
        | "tab" | "tabs" | "char" | "chars" | "character" | "characters" | "col" | "cols"
        | "column" | "columns" | "line" | "lines" => NumAttr::Count,
        _ => NumAttr::None,
    };
    let sub_h = if attr == NumAttr::Count {
        let b = w.as_bytes();
        let sl = if b.len() >= 5 && b.ends_with(b"ies") {
            b.len() - 3
        } else if b.len() >= 5 && b.ends_with(b"es") && matches!(b[b.len() - 3], b's' | b'x') {
            b.len() - 2
        } else if b.len() >= 4 && b[b.len() - 1] == b's' && b[b.len() - 2] != b's' {
            b.len() - 1
        } else {
            b.len()
        };
        fnv1a_64(&b[..sl])
    } else {
        0
    };
    (attr, sub_h)
}

fn word_to_small_num(w: &str) -> Option<&'static str> {
    match w {
        "zero" => Some("0"),
        "single" | "one" => Some("1"),
        "two" | "dual" | "double" => Some("2"),
        "three" | "triple" => Some("3"),
        "four" => Some("4"),
        "five" => Some("5"),
        "six" => Some("6"),
        "seven" => Some("7"),
        "eight" => Some("8"),
        "nine" => Some("9"),
        "ten" => Some("10"),
        "eleven" => Some("11"),
        "twelve" => Some("12"),
        "fifteen" => Some("15"),
        "twenty" => Some("20"),
        _ => None,
    }
}

fn is_generic_starter(w: &str) -> bool {
    matches!(
        w,
        "the"
            | "a"
            | "an"
            | "all"
            | "any"
            | "every"
            | "each"
            | "no"
            | "none"
            | "never"
            | "always"
            | "if"
            | "when"
            | "where"
            | "while"
            | "before"
            | "after"
            | "for"
            | "from"
            | "with"
            | "without"
            | "in"
            | "on"
            | "at"
            | "by"
            | "to"
            | "do"
            | "does"
            | "must"
            | "shall"
            | "should"
            | "may"
            | "can"
            | "use"
            | "using"
            | "keep"
            | "ensure"
            | "store"
            | "log"
            | "logs"
            | "run"
            | "set"
            | "enable"
            | "disable"
            | "only"
            | "avoid"
            | "prefer"
            | "require"
            | "requires"
            | "new"
            | "old"
            | "both"
            | "either"
            | "neither"
            | "note"
            | "rule"
            | "policy"
            | "standard"
            | "default"
            | "global"
            | "local"
            | "internal"
            | "external"
            | "production"
            | "staging"
            | "weekend"
            | "weekday"
            | "weekends"
            | "weekdays"
            | "domestic"
            | "international"
            | "inbound"
            | "outbound"
            | "remote"
            | "onsite"
            | "online"
            | "offline"
            | "daily"
            | "weekly"
            | "monthly"
            | "quarterly"
            | "annual"
    )
}

fn probe_num_attr(txt: &[u8], ns: usize, ne: usize) -> (NumAttr, u64) {
    let len = txt.len();
    if ns > 0 && txt[ns - 1] == b'$' {
        return (NumAttr::Money, 0);
    }
    if ns >= 3 && txt[ns - 3] == 0xE2 && txt[ns - 2] == 0x82 && txt[ns - 1] == 0xAC {
        return (NumAttr::Money, 0);
    }
    if ns >= 2 && txt[ns - 2] == 0xC2 && (txt[ns - 1] == 0xA3 || txt[ns - 1] == 0xA5) {
        return (NumAttr::Money, 0);
    }
    if ne < len && txt[ne] == b':' && ne + 2 < len && txt[ne + 1].is_ascii_digit() {
        return (NumAttr::Clock, 0);
    }
    // Up to 5 words BEFORE number for specific predicate overrides
    let mut p = ns;
    for _ in 0..5 {
        while p > 0 && !txt[p - 1].is_ascii_alphabetic() {
            if matches!(txt[p - 1], b',' | b';' | b'\n') {
                p = 0;
                break;
            }
            p -= 1;
        }
        if p == 0 {
            break;
        }
        let we = p;
        while p > 0 && txt[p - 1].is_ascii_alphabetic() {
            p -= 1;
        }
        if we - p > 0 && we - p < 24 {
            let uw = String::from_utf8_lossy(&txt[p..we]).to_ascii_lowercase();
            let (a, sh) = classify_unit_word(&uw);
            if matches!(
                a,
                NumAttr::Rotate | NumAttr::Review | NumAttr::Port | NumAttr::Net
            ) {
                return (a, sh);
            }
        }
    }
    // Inline unit suffix attached directly to digits
    if ne < len && txt[ne].is_ascii_alphabetic() {
        let mut p2 = ne;
        while p2 < len && txt[p2].is_ascii_alphabetic() && p2 - ne < 23 {
            p2 += 1;
        }
        let uw = String::from_utf8_lossy(&txt[ne..p2]).to_ascii_lowercase();
        let (a, sh) = classify_unit_word(&uw);
        if a != NumAttr::None {
            return (a, sh);
        }
    }
    // Up to 3 words AFTER number
    let mut p3 = ne;
    for _ in 0..3 {
        while p3 < len && !txt[p3].is_ascii_alphabetic() {
            if matches!(txt[p3], b',' | b';' | b'.' | b'\n') {
                p3 = len;
                break;
            }
            p3 += 1;
        }
        if p3 >= len {
            break;
        }
        let ws = p3;
        while p3 < len && txt[p3].is_ascii_alphabetic() && p3 - ws < 23 {
            p3 += 1;
        }
        let uw = String::from_utf8_lossy(&txt[ws..p3]).to_ascii_lowercase();
        if uw == "x" {
            continue;
        }
        let (a, sh) = classify_unit_word(&uw);
        if a != NumAttr::None {
            return (a, sh);
        }
    }
    // Up to 4 words BEFORE number
    let mut p4 = ns;
    for _ in 0..4 {
        while p4 > 0 && !txt[p4 - 1].is_ascii_alphabetic() {
            if matches!(txt[p4 - 1], b',' | b';' | b'\n') {
                p4 = 0;
                break;
            }
            p4 -= 1;
        }
        if p4 == 0 {
            break;
        }
        let we = p4;
        while p4 > 0 && txt[p4 - 1].is_ascii_alphabetic() {
            p4 -= 1;
        }
        if we - p4 > 0 && we - p4 < 24 {
            let uw = String::from_utf8_lossy(&txt[p4..we]).to_ascii_lowercase();
            let (a, sh) = classify_unit_word(&uw);
            if a != NumAttr::None {
                return (a, sh);
            }
        }
    }
    (NumAttr::None, 0)
}

fn is_non_threshold_number(txt: &[u8], s: usize, wl: usize) -> bool {
    if wl >= 7
        && txt[s].is_ascii_digit()
        && txt[s + 1].is_ascii_digit()
        && txt[s + 2].is_ascii_digit()
        && txt[s + 3].is_ascii_digit()
        && txt[s + 4] == b'-'
    {
        return true;
    }
    if wl == 4
        && (txt[s] == b'1' || txt[s] == b'2')
        && txt[s + 1].is_ascii_digit()
        && txt[s + 2].is_ascii_digit()
        && txt[s + 3].is_ascii_digit()
    {
        let yr = (txt[s] - b'0') as i32 * 1000
            + (txt[s + 1] - b'0') as i32 * 100
            + (txt[s + 2] - b'0') as i32 * 10
            + (txt[s + 3] - b'0') as i32;
        if (1900..=2199).contains(&yr) {
            return true;
        }
    }
    if s > 0
        && matches!(txt[s - 1], b'v' | b'V')
        && (s < 2 || !txt[s - 2].is_ascii_alphabetic())
    {
        return true;
    }
    if txt[s..s + wl].iter().filter(|&&c| c == b'.').count() >= 2 {
        return true;
    }
    if s + wl < txt.len() && txt[s + wl] == b'%' {
        return true;
    }
    false
}

fn extract_feat(raw_txt: &str) -> DocFeat {
    let mut f = DocFeat::default();
    if raw_txt.is_empty() {
        return f;
    }
    // Strip provenance prefix `CLAUDE.md | Rules | ...`
    let mut txt = raw_txt.as_bytes();
    let scan_lim = txt.len().min(120);
    let mut first_pipe = 0usize;
    for k in 1..scan_lim.saturating_sub(2) {
        if &txt[k..k + 3] == b" | " {
            first_pipe = k;
            break;
        }
    }
    if first_pipe >= 3 {
        let mut looks_like_src = false;
        for k in 0..first_pipe {
            if txt[k] == b'/'
                || (txt[k] == b'.' && k + 2 <= first_pipe && txt[k + 1].is_ascii_alphabetic())
            {
                looks_like_src = true;
                break;
            }
        }
        if looks_like_src {
            let mut skip = first_pipe + 3;
            for k in skip + 1..scan_lim.saturating_sub(2) {
                if &txt[k..k + 3] == b" | " {
                    skip = k + 3;
                    break;
                }
            }
            if skip < txt.len() && txt.len() - skip >= 4 {
                txt = &txt[skip..];
            }
        }
    }

    let len = txt.len();
    let low_len = len.min(1023);
    let low = String::from_utf8_lossy(&txt[..low_len]).to_ascii_lowercase();

    if !text_has_double_negation(&low) {
        if econ_has_word(&low, "never")
            || econ_has_word(&low, "disabled")
            || econ_has_word(&low, "freeze")
            || econ_has_word(&low, "forbid")
            || econ_has_word(&low, "forbidden")
            || econ_has_word(&low, "prohibited")
            || econ_has_word(&low, "ban")
            || econ_has_word(&low, "banned")
            || econ_has_word(&low, "avoid")
            || econ_has_word(&low, "deprecated")
            || econ_has_word(&low, "disallowed")
            || econ_has_word(&low, "exempt")
            || econ_has_word(&low, "waived")
            || econ_has_word(&low, "cannot")
            || low.contains("can't")
            || low.contains("serum-free")
            || low.contains("do not")
            || low.contains("don't")
            || low.contains("does not")
            || low.contains("doesn't")
            || low.contains("did not")
            || low.contains("not required")
            || low.contains("not allowed")
            || low.contains("not permitted")
            || low.contains("need not")
            || low.contains("must not")
            || low.contains("may not")
            || low.contains("shall not")
            || low.contains("no longer")
            || low.contains("is optional")
            || low.contains("are optional")
            || low.contains("without approval")
            || low.contains("without review")
            || low.contains("without sign-off")
            || low.contains("without signing")
            || low.contains("without authentication")
            || low.contains("without authorization")
            || low.contains("without encryption")
            || low.contains("without mfa")
        {
            f.has_neg_pol = true;
        }
        if !f.has_neg_pol
            && low.starts_with("no ")
            && !low.contains("no more")
            && !low.contains("no less")
            && !low.contains("no fewer")
            && !low.contains("no later")
            && !low.contains("no one")
        {
            f.has_neg_pol = true;
        }
    }
    if econ_has_word(&low, "instead")
        || econ_has_word(&low, "exclusively")
        || econ_has_word(&low, "switched")
        || econ_has_word(&low, "moved")
        || econ_has_word(&low, "transitioned")
        || econ_has_word(&low, "replaces")
        || econ_has_word(&low, "supersedes")
    {
        f.has_swap_cue = true;
    }

    let mut word_ord = 0usize;
    let mut i = 0;
    while i < len {
        while i < len && !txt[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let s = i;
        while i < len && (txt[i].is_ascii_alphanumeric() || txt[i] == b'-' || txt[i] == b'.') {
            if (txt[i] == b'.' || txt[i] == b'-')
                && (i + 1 >= len || !txt[i + 1].is_ascii_alphanumeric())
            {
                break;
            }
            i += 1;
        }
        let wl = i - s;
        if wl == 0 {
            continue;
        }
        if txt[s].is_ascii_digit() && !is_non_threshold_number(txt, s, wl) && f.nums.len() < 6 {
            let mut ne = s;
            while ne < s + wl && (txt[ne].is_ascii_digit() || txt[ne] == b'.') {
                ne += 1;
            }
            if ne > s && ne - s < 19 {
                let (attr, sub_h) = probe_num_attr(txt, s, ne);
                if attr != NumAttr::None {
                    f.nums.push(NumTok {
                        val: String::from_utf8_lossy(&txt[s..ne]).into_owned(),
                        attr,
                        sub_attr_h: sub_h,
                    });
                }
            }
        }

        let mut p = s;
        while p < s + wl {
            while p < s + wl && !txt[p].is_ascii_alphanumeric() {
                p += 1;
            }
            let ws = p;
            while p < s + wl && txt[p].is_ascii_alphanumeric() {
                p += 1;
            }
            let sl = p - ws;
            if sl == 0 || sl >= 36 {
                continue;
            }
            if txt[ws].is_ascii_digit()
                && ws > s
                && f.nums.len() < 6
                && !is_non_threshold_number(txt, s, wl)
            {
                let (attr, sub_h) = probe_num_attr(txt, ws, p);
                if attr != NumAttr::None {
                    let nl = sl.min(19);
                    f.nums.push(NumTok {
                        val: String::from_utf8_lossy(&txt[ws..ws + nl]).into_owned(),
                        attr,
                        sub_attr_h: sub_h,
                    });
                }
            }
            if sl < 2 {
                continue;
            }
            let starts_cap = ws > 0 && txt[ws].is_ascii_uppercase();
            let mut has_inner_cap = false;
            let mut has_dig = false;
            let mut has_alpha = false;
            let mut lw = String::with_capacity(sl);
            for k in 0..sl {
                let ch = txt[ws + k];
                if ch.is_ascii_alphabetic() {
                    has_alpha = true;
                    if k > 0 && ch.is_ascii_uppercase() {
                        has_inner_cap = true;
                    }
                } else if ch.is_ascii_digit() {
                    has_dig = true;
                }
                lw.push(ch.to_ascii_lowercase() as char);
            }
            if !has_alpha {
                continue;
            }
            word_ord += 1;

            if word_ord == 1
                && txt[ws].is_ascii_uppercase()
                && sl >= 2
                && !is_generic_starter(&lw)
                && !subj_is_generic(&lw)
                && concept_family(&lw).is_none()
            {
                f.lead_ent_h = fnv1a_64(lw.as_bytes());
            } else if word_ord == 2 && f.lead_ent_h != 0 && f.lead_head_h == 0 && sl >= 3 {
                let hl = if sl >= 5 && lw.ends_with('s') && !lw.ends_with("ss") {
                    sl - 1
                } else {
                    sl
                };
                f.lead_head_h = fnv1a_64(&lw.as_bytes()[..hl]);
            }

            if f.nums.len() < 6 {
                if let Some(wv) = word_to_small_num(&lw) {
                    let mut np = p;
                    while np < len && matches!(txt[np], b' ' | b'-' | b'\t') {
                        np += 1;
                    }
                    if np < len && txt[np].is_ascii_alphabetic() {
                        let ns2 = np;
                        while np < len && txt[np].is_ascii_alphabetic() && np - ns2 < 23 {
                            np += 1;
                        }
                        let nw = String::from_utf8_lossy(&txt[ns2..np]).to_ascii_lowercase();
                        if nw != "of" {
                            let (mut attr, sub_h) = classify_unit_word(&nw);
                            if attr != NumAttr::None {
                                if attr == NumAttr::Time {
                                    let (pa, _) = probe_num_attr(txt, ws, p);
                                    if matches!(pa, NumAttr::Review | NumAttr::Rotate) {
                                        attr = pa;
                                    }
                                }
                                f.nums.push(NumTok {
                                    val: wv.to_string(),
                                    attr,
                                    sub_attr_h: sub_h,
                                });
                            }
                        }
                    }
                }
            }

            if (starts_cap || has_inner_cap || (has_alpha && has_dig)) && f.cap_ent_h.len() < 16 {
                let chv = fnv1a_64(lw.as_bytes());
                if !f.cap_ent_h.contains(&chv) {
                    f.cap_ent_h.push(chv);
                }
            }

            let mut st_l = sl;
            if st_l >= 6 && lw.ends_with("ing") {
                st_l -= 3;
            } else if st_l >= 5
                && lw.ends_with("ed")
                && !matches!(lw.as_str(), "redis" | "billed" | "valued" | "chilled")
            {
                st_l -= 2;
            } else if st_l >= 5 && lw.ends_with('s') && !lw.ends_with("ss") {
                st_l -= 1;
            }

            let fam = concept_family(&lw).or_else(|| {
                if st_l != sl {
                    concept_family(&lw[..st_l])
                } else {
                    None
                }
            });
            if let Some((fam_name, is_excl)) = fam {
                if f.fams.len() < 16 {
                    let fh = fnv1a_64(fam_name.as_bytes());
                    let th = fnv1a_64(lw.as_bytes());
                    if !f.fams.iter().any(|&(a, b, _)| a == fh && b == th) {
                        f.fams.push((fh, th, is_excl));
                    }
                }
            }

            if subj_is_generic(&lw[..st_l]) {
                continue;
            }
            if f.stem_h.len() < 32 {
                let sh = fnv1a_64(&lw.as_bytes()[..st_l]);
                if !f.stem_h.contains(&sh) {
                    f.stem_h.push(sh);
                }
            }
        }
    }
    f
}

pub fn contradict_score_pair_ex(
    old_key: &str,
    old_text: &str,
    new_key: &str,
    new_text: &str,
    opt_kvec_cos: f32,
    cdf: Option<&CorpusDf>,
) -> (f32, &'static str) {
    if old_text.is_empty() || new_text.is_empty() {
        return (0.0, "disjoint");
    }
    if !old_key.is_empty() && !new_key.is_empty() && keys_should_autosupersede(old_key, new_key) {
        return (0.0, "exact_key_supersede");
    }
    if old_key.starts_with("map_") || new_key.starts_with("map_") {
        return (0.0, "structural_map_blocks");
    }
    if has_disjoint_qualifiers(old_text, new_text) {
        return (0.0, "disjoint_qualifiers");
    }

    let fa = extract_feat(old_text);
    let fb = extract_feat(new_text);

    if fa.lead_ent_h != 0
        && fb.lead_ent_h != 0
        && fa.lead_ent_h != fb.lead_ent_h
        && fa.lead_head_h != 0
        && fa.lead_head_h == fb.lead_head_h
    {
        let a_in_b = fb.stem_h.contains(&fa.lead_ent_h) || fb.cap_ent_h.contains(&fa.lead_ent_h);
        let b_in_a = fa.stem_h.contains(&fb.lead_ent_h) || fa.cap_ent_h.contains(&fb.lead_ent_h);
        if !a_in_b && !b_in_a {
            return (0.0, "distinct_parallel_subjects");
        }
    }

    let shared_stems = fa
        .stem_h
        .iter()
        .filter(|&&h| !cdf.is_some_and(|c| c.is_boilerplate(h)) && fb.stem_h.contains(&h))
        .count();

    let mut counted_fam: Vec<u64> = Vec::new();
    let mut diff_fam_tok = false;
    for &(fh, th, is_excl) in &fa.fams {
        let mut matched = false;
        let mut any_same = false;
        let mut any_diff = false;
        for &(fh2, th2, _) in &fb.fams {
            if fh == fh2 {
                matched = true;
                if th == th2 {
                    any_same = true;
                } else {
                    any_diff = true;
                }
            }
        }
        if matched && !counted_fam.contains(&fh) {
            counted_fam.push(fh);
        }
        if is_excl && any_diff && !any_same {
            diff_fam_tok = true;
        }
    }
    let shared_fams = counted_fam.len();

    let mut same_attr_diff_num = false;
    'num: for na in &fa.nums {
        if na.attr == NumAttr::None {
            continue;
        }
        for nb in &fb.nums {
            if na.attr != nb.attr {
                continue;
            }
            if na.attr == NumAttr::Count && na.sub_attr_h != nb.sub_attr_h {
                continue;
            }
            if na.val != nb.val {
                same_attr_diff_num = true;
                break 'num;
            }
        }
    }

    let opp_pol = fa.has_neg_pol != fb.has_neg_pol;
    let swap_cue = fa.has_swap_cue || fb.has_swap_cue;

    if shared_fams >= 2 && (diff_fam_tok || same_attr_diff_num || opp_pol || swap_cue) {
        let rsn = if same_attr_diff_num {
            "concept_numeric_conflict"
        } else {
            "concept_entity_swap"
        };
        return (0.84, rsn);
    }
    if shared_fams >= 1
        && shared_stems >= 1
        && (diff_fam_tok || same_attr_diff_num || opp_pol || swap_cue)
    {
        let rsn = if same_attr_diff_num {
            "stem_concept_numeric_conflict"
        } else if opp_pol {
            "stem_concept_polarity_conflict"
        } else {
            "stem_concept_entity_swap"
        };
        return (0.80, rsn);
    }
    if shared_fams >= 1 && same_attr_diff_num {
        return (0.76, "concept_threshold_shift");
    }
    if shared_fams >= 1
        && (diff_fam_tok || opp_pol)
        && (shared_stems >= 1 || (fa.fams.len() <= 2 && fb.fams.len() <= 2))
    {
        let wire_h = fnv1a_64(b"c_wirefmt");
        let only_wire = shared_fams == 1 && counted_fam[0] == wire_h && shared_stems == 0;
        if !only_wire {
            let rsn = if opp_pol {
                "single_domain_polarity_conflict"
            } else {
                "single_domain_tech_swap"
            };
            return (0.72, rsn);
        }
    }
    if shared_stems >= 2 && (same_attr_diff_num || opp_pol || swap_cue) {
        let rsn = if same_attr_diff_num {
            "high_idf_threshold_conflict"
        } else if opp_pol {
            "high_idf_polarity_conflict"
        } else {
            "high_idf_entity_swap"
        };
        return (0.74, rsn);
    }
    if opt_kvec_cos > 0.72
        && (shared_stems >= 1 || shared_fams >= 1)
        && (same_attr_diff_num || diff_fam_tok || opp_pol)
    {
        return (opt_kvec_cos, "kvec_semantic_conflict");
    }
    (0.0, "disjoint")
}

pub fn build_corpus_df(texts: &[&str]) -> CorpusDf {
    let mut cdf = CorpusDf::default();
    for &text in texts.iter().take(256) {
        if text.is_empty() {
            continue;
        }
        let df_f = extract_feat(text);
        for h in df_f.stem_h {
            cdf.add_stem(h);
        }
        cdf.live_docs += 1;
    }
    cdf
}

pub fn contradict_score_pair(
    old_key: &str,
    old_text: &str,
    new_key: &str,
    new_text: &str,
    opt_kvec_cos: f32,
) -> (f32, &'static str) {
    contradict_score_pair_ex(old_key, old_text, new_key, new_text, opt_kvec_cos, None)
}

pub fn find_potential_conflicts(
    items: &[(bool, &str, &str)],
    new_key: &str,
    new_text: &str,
    max_hits: usize,
) -> Vec<ContradictHit> {
    if items.is_empty() || new_text.is_empty() || max_hits == 0 {
        return Vec::new();
    }
    let mut cdf = CorpusDf::default();
    let mut scanned = 0usize;
    for &(alive, _, text) in items.iter().rev() {
        if scanned >= 256 {
            break;
        }
        if !alive || text.is_empty() {
            continue;
        }
        let df_f = extract_feat(text);
        for h in df_f.stem_h {
            cdf.add_stem(h);
        }
        cdf.live_docs += 1;
        scanned += 1;
    }

    let qv = kvec_encode_text_det(new_text, 256);
    let mut hits: Vec<ContradictHit> = Vec::new();
    let mut checked = 0usize;
    for (idx, &(alive, key, text)) in items.iter().enumerate().rev() {
        if checked >= 256 {
            break;
        }
        if !alive {
            continue;
        }
        checked += 1;
        if text.is_empty() {
            continue;
        }
        let ov = kvec_encode_text_det(text, 256);
        let cos_sim: f32 = qv.iter().zip(ov.iter()).map(|(a, b)| a * b).sum();
        let (sc, rsn) = contradict_score_pair_ex(key, text, new_key, new_text, cos_sim, Some(&cdf));
        if sc >= 0.55 {
            hits.push(ContradictHit {
                existing_idx: idx,
                score: sc,
                reason: rsn,
            });
        }
    }
    hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    hits.truncate(max_hits);
    hits
}
