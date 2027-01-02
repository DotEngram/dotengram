use std::path::Path;

use crate::audit::{ed25519_read_hex_file, ed25519_verify};
use crate::cartridge::{compile_jsonl_preserving_model, Cartridge};
use crate::egb::BertModel;
use crate::egb1::format_egb1_query;
use crate::hash::fnv1a_64;
use crate::hygiene::{derive_usage_path, usage_record_hit, usage_rule_hash};
use crate::model_mgr::{
    find_matching_installed_model, find_sibling_wi_head, resolve_personal_me,
};
use crate::norm::{
    clean_sloppy_prompt, extract_explicit_ids, norm_extract, prompt_extract_windows,
    prompt_strip_wrappers, text_matches_explicit_id, utf8_fold, PromptTfMap, FOCUS_LONG_THRESHOLD,
    WIN_KIND_HEAD, WIN_KIND_QUESTION, WIN_KIND_TAIL,
};
use crate::os::{is_regular_nosymlink, now_epoch, now_ms, FileLock};
use crate::security::{sanitize_bundle, sanitize_text};
use crate::supersede::{rbac_repo_conflicts_org, scan_conflict_badges_fast};
use crate::temporal::QueryFilter;
use crate::wi::{
    write_intent_eval, WriteIntentHead, WriteIntentResult, WI_BAND_CLEAR, WI_BAND_CONFIRM, WI_DIM,
};

pub const MAX_HOPS_HARD: usize = 10;
pub const MAX_TOKENS_HARD: usize = 600;
pub const ADAPTIVE_MAX_K: usize = 8;
pub const MULTIHOP_MAX_OUT: usize = 10;
pub const DEFAULT_ELBOW_RAT: f32 = 0.42;

#[derive(Debug, Clone, Copy, Default)]
pub struct CandScore {
    pub idx: i32,
    pub score: f32,
    pub cal_s1: f32,
    pub cov: f32,
    pub has_cid_hit: bool,
    pub hit_cnt: i32,
    pub exact_hit_cnt: i32,
    pub max_exact_len: u16,
}

#[derive(Debug, Clone)]
pub struct EgbSearchRes {
    pub ids: [i32; 8],
    pub scores: [f32; 8],
    pub cos_vals: [f32; 8],
    pub n: usize,
    pub used_neural: bool,
    pub model_mismatch: bool,
    pub abstained: bool,
    pub has_qvec: bool,
    pub qvec_is_egb2: bool,
    pub qvec: [f32; WI_DIM],
    pub cos_bg_mean: f32,
    pub cos_bg_std: f32,
    pub mode_name: &'static str,
    pub stop_reason: &'static str,
}

impl Default for EgbSearchRes {
    fn default() -> Self {
        Self {
            ids: [-1; 8],
            scores: [0.0; 8],
            cos_vals: [0.0; 8],
            n: 0,
            used_neural: false,
            model_mismatch: false,
            abstained: false,
            has_qvec: false,
            qvec_is_egb2: false,
            qvec: [0.0; WI_DIM],
            cos_bg_mean: 0.0,
            cos_bg_std: 0.0,
            mode_name: "fastpath",
            stop_reason: "ok",
        }
    }
}

#[inline]
pub fn adaptive_df_sharp_mult(df: u32, n_slots: u32, idf: f32, max_idf: f32) -> f32 {
    if n_slots < 16 || df == 0 {
        return 1.0;
    }
    let r = df as f32 / n_slots as f32;
    if r > 0.50 {
        return 0.04;
    }
    if r > 0.28 {
        let t = (0.50 - r) / 0.22;
        return 0.04 + 0.96 * t * t;
    }
    let idf_norm = if max_idf > 1e-4 {
        (idf / max_idf).min(1.0)
    } else {
        1.0
    };
    1.0 + 0.25 * idf_norm * idf_norm
}

pub fn select_elbow_k(scores: &[f32], noise_floor: f32, elbow_ratio: f32, max_k: usize) -> usize {
    if scores.is_empty() || max_k == 0 {
        return 0;
    }
    let max_k = max_k.min(ADAPTIVE_MAX_K);
    let elbow_ratio = if elbow_ratio <= 0.05 || elbow_ratio >= 0.98 {
        DEFAULT_ELBOW_RAT
    } else {
        elbow_ratio
    };
    let top1 = scores[0];
    let eff_floor = if noise_floor > 0.5 { noise_floor } else { 1.35 };
    if top1 < eff_floor {
        return 0;
    }
    let mut keep = 1usize;
    let lim = scores.len().min(max_k);
    for k in 1..lim {
        let sc = scores[k];
        if sc < eff_floor || sc < top1 * elbow_ratio || sc < scores[k - 1] * 0.45 {
            break;
        }
        keep += 1;
    }
    keep
}

pub fn select_neural_elbow_k(exc: &[f32], elbow_ratio: f32, max_k: usize) -> usize {
    if exc.is_empty() || max_k == 0 {
        return 0;
    }
    let max_k = max_k.min(ADAPTIVE_MAX_K);
    let mut eff_rat = if elbow_ratio > 0.05 && elbow_ratio < 0.98 {
        elbow_ratio
    } else {
        DEFAULT_ELBOW_RAT
    };
    if eff_rat < 0.76 {
        eff_rat = 0.76;
    }
    let top1 = exc[0];
    if top1 <= 0.01 {
        return 0;
    }
    let mut keep = 1usize;
    let mut lim = exc.len().min(max_k);
    if lim > 3 && exc.len() >= 4 && exc[3] >= top1 * 0.88 && top1 < 0.42 {
        lim = 3;
    }
    for k in 1..lim {
        let sc = exc[k];
        if sc <= 0.06 || sc < top1 * eff_rat || sc < exc[k - 1] * 0.65 {
            break;
        }
        keep += 1;
    }
    keep
}

/// Calibrated neural elbow selector that guards secondary hits (`k >= 1`) against
/// tangential background bleed while preserving genuine multi-rule recall.
pub fn select_neural_hits_k(
    hres: &EgbSearchRes,
    n_slots: usize,
    elbow_ratio: f32,
    max_k: usize,
) -> usize {
    if hres.n == 0 || max_k == 0 {
        return 0;
    }
    let bg_base = if n_slots < 8 {
        (0.78 * hres.cos_bg_mean).min(0.28)
    } else {
        0.78 * hres.cos_bg_mean
    };
    let exc: Vec<f32> = hres.scores[..hres.n]
        .iter()
        .map(|&s| (s - bg_base).max(0.0))
        .collect();
    let base_k = select_neural_elbow_k(&exc, elbow_ratio, max_k);
    if base_k <= 1 || n_slots < 16 {
        return base_k;
    }

    let is_egb2 = hres.mode_name == "egb2_hybrid" || hres.qvec_is_egb2;
    let abs_c_floor = if is_egb2 { 0.480f32 } else { 0.360f32 };
    let mu = hres.cos_bg_mean;
    let sd = hres.cos_bg_std.max(0.030);
    let cos_exc_0 = (hres.cos_vals[0] - mu).max(0.01);
    let top_exc = exc[0];
    let homog_mu_floor = if is_egb2 { 0.440f32 } else { 0.310f32 };
    let homog_c_floor = if is_egb2 { 0.590f32 } else { 0.465f32 };
    let homog_exc_floor = if is_egb2 { 0.105f32 } else { 0.115f32 };

    let mut keep = 1usize;
    for k in 1..base_k {
        let ck = hres.cos_vals[k];
        let cos_exc_k = ck - mu;
        let z_k = cos_exc_k / sd;
        let strong_fused_synergy = exc[k] >= 0.22;
        let coherent_homog_sec = n_slots < 1000
            && mu >= homog_mu_floor
            && ck >= homog_c_floor
            && cos_exc_k >= homog_exc_floor
            && z_k >= 1.65
            && cos_exc_k >= cos_exc_0 * 0.72;

        // Prune secondary hits sitting below the absolute neural floor unless they are strong
        // statistical outliers (`z_k >= 3.0`, e.g. 2-char abbreviations) or have strong fused synergy.
        if ck < abs_c_floor && z_k < 3.0 && !strong_fused_synergy {
            break;
        }
        // On non-tiny cartridges, prune secondary hits sitting inside the background noise tail
        // unless they are genuine homogeneous-project peers or strong fused matches.
        if n_slots >= 32 && z_k < 2.15 && !coherent_homog_sec && !strong_fused_synergy {
            break;
        }
        // Prevent a weak-cosine tangential block from riding in behind a sharp top-1 neural hit.
        if cos_exc_0 >= 0.16 && cos_exc_k < cos_exc_0 * 0.60 && z_k < 2.80 && !strong_fused_synergy
        {
            break;
        }
        // When top-1 itself barely cleared background, require tighter secondary dominance.
        if top_exc < 0.16 && z_k < 2.35 && !coherent_homog_sec && exc[k] < top_exc * 0.86 {
            break;
        }
        keep += 1;
    }
    keep
}

/// Returns `true` when a short, non-question prompt consists exclusively of conversational
/// acknowledgments, confirmations, generic option selections, and function words (zero
/// domain/topic query terms), so retrieval stays cleanly silent.
pub fn is_conversational_ack_or_selection(prompt: &str) -> bool {
    let trimmed = prompt.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return false;
    }
    if has_question_mark(trimmed)
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('`')
        || trimmed.contains('=')
        || trimmed.contains('_')
        || trimmed.contains('@')
        || trimmed.contains("--")
    {
        return false;
    }
    let low = crate::capture::lowercase_unicode_norm(trimmed);
    let mut tok_cnt = 0usize;
    for raw_tok in low.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '.' | ',' | '!' | ';' | ':' | '-' | '\u{2014}' | '\u{2013}' | '"' | '(' | ')'
                    | '[' | ']' | '{' | '}' | '#' | '\u{201C}' | '\u{201D}'
            )
    }) {
        let tok = raw_tok.trim_matches(['\'', '\u{2018}', '\u{2019}']);
        if tok.is_empty() {
            continue;
        }
        tok_cnt += 1;
        if tok_cnt > 10 {
            return false;
        }
        // Single ASCII letter (e.g. "option A", "choice B") or single digit (e.g. "option 2", "#1")
        if tok.len() == 1 {
            let b = tok.as_bytes()[0];
            if b.is_ascii_alphabetic() || (b'1'..=b'9').contains(&b) {
                continue;
            }
            return false;
        }
        let is_non_substantive = matches!(
            tok,
            // Function words / pronouns / modals (explicitly EXCLUDING interrogatives)
            "a" | "an" | "the" | "and" | "or" | "but" | "so" | "to" | "of" | "in" | "on" | "at"
                | "for" | "with" | "by" | "from" | "as" | "is" | "are" | "am" | "was" | "were"
                | "be" | "been" | "it" | "its" | "it's" | "this" | "that" | "that's" | "these"
                | "those" | "i" | "i'm" | "i'll" | "i'd" | "me" | "my" | "we" | "we'll"
                | "we're" | "us" | "our" | "you" | "your" | "they" | "them" | "do" | "does"
                | "did" | "let" | "lets" | "let's" | "can" | "could" | "will" | "would"
                | "should" | "just" | "now" | "then" | "here" | "there" | "up" | "out" | "all"
                | "both" | "very" | "really" | "too" | "also" | "still" | "same" | "next"
                | "other" | "more" | "much" | "bit" | "one" | "ones"
            // Conversational acknowledgments, confirmations, greetings, and politeness
                | "yes" | "yeah" | "yep" | "yup" | "ya" | "yah" | "yea" | "no" | "nope" | "nah"
                | "ok" | "okay" | "kk" | "sure" | "alright" | "fine" | "good" | "great" | "cool"
                | "nice" | "awesome" | "perfect" | "wonderful" | "excellent" | "fantastic"
                | "sweet" | "solid" | "fair" | "agreed" | "agree" | "correct" | "right"
                | "exact" | "exactly" | "definitely" | "absolutely" | "totally" | "certainly"
                | "indeed" | "confirmed" | "confirm" | "approved" | "approve" | "lgtm"
                | "thanks" | "thank" | "thx" | "ty" | "please" | "pls" | "plz" | "got"
                | "gotcha" | "understood" | "makes" | "sense" | "sounds" | "looks" | "seems"
                | "works" | "bet" | "deal" | "done" | "ready" | "hey" | "hi" | "hello" | "yo"
                | "um" | "uh" | "hmm" | "hm" | "oh" | "ah" | "well" | "actually" | "anyway"
                | "btw" | "thing"
            // Generic turn-continuation and option-selection words
                | "go" | "ahead" | "proceed" | "continue" | "carry" | "keep" | "going" | "move"
                | "forward" | "start" | "begin" | "run" | "execute" | "apply" | "try" | "pick"
                | "choose" | "select" | "take" | "use" | "stick" | "follow" | "ship" | "make"
                | "get" | "set" | "give" | "option" | "options" | "choice" | "choices"
                | "variant" | "alternative" | "approach" | "path" | "plan" | "route" | "way"
                | "item" | "step" | "number" | "num" | "two" | "three" | "four" | "five"
                | "six" | "seven" | "eight" | "nine" | "ten" | "first" | "second" | "third"
                | "fourth" | "fifth" | "1st" | "2nd" | "3rd" | "4th" | "5th"
            // Common multilingual pure acknowledgments
                | "oui" | "merci" | "d'accord" | "parfait" | "super" | "bien" | "ja" | "danke"
                | "gut" | "klar" | "genau" | "alles" | "sí" | "si" | "gracias" | "vale"
                | "claro" | "genial" | "bueno" | "da" | "bine" | "mersi" | "mulțumesc"
                | "multumesc" | "sigur" | "はい" | "了解" | "ありがとう" | "好的" | "明白"
                | "谢谢" | "نعم" | "شكراً" | "شكرا" | "ठीक" | "हाँ" | "धन्यवाद"
        );
        if !is_non_substantive {
            return false;
        }
    }
    tok_cnt > 0
}

pub fn est_tokens(s: &str) -> usize {
    let mut words = 0usize;
    let mut in_w = false;
    for b in s.bytes() {
        if b.is_ascii_whitespace() {
            in_w = false;
        } else if !in_w {
            in_w = true;
            words += 1;
        }
    }
    (words * 4).div_ceil(3).max(1)
}

pub fn is_cid_token(s: &[u8]) -> bool {
    if s.len() < 4 {
        return false;
    }
    let mut has_alpha = false;
    let mut has_digit = false;
    let mut has_u = false;
    for (i, &c) in s.iter().enumerate() {
        if c.is_ascii_alphabetic() {
            has_alpha = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else if c == b'_' && i > 0 && i + 1 < s.len() {
            has_u = true;
        }
    }
    (has_u && (has_alpha || has_digit)) || (has_alpha && has_digit)
}

fn damerau_leq1(a: &[u8], b: &[u8]) -> bool {
    let la = a.len();
    let lb = b.len();
    if la > lb + 1 || lb > la + 1 {
        return false;
    }
    if la == lb {
        let mut d = [0usize; 3];
        let mut nd = 0usize;
        for i in 0..la {
            if a[i] != b[i] {
                if a[i].is_ascii_digit() || b[i].is_ascii_digit() {
                    return false;
                }
                if nd < 3 {
                    d[nd] = i;
                }
                nd += 1;
                if nd > 2 {
                    return false;
                }
            }
        }
        if nd <= 1 {
            return true;
        }
        return d[1] == d[0] + 1 && a[d[0]] == b[d[1]] && a[d[1]] == b[d[0]];
    }
    let (s, t) = if la < lb { (a, b) } else { (b, a) };
    let (mut i, mut j) = (0usize, 0usize);
    let mut skip = false;
    while i < s.len() && j < t.len() {
        if s[i] == t[j] {
            i += 1;
            j += 1;
        } else {
            if t[j].is_ascii_digit() || skip {
                return false;
            }
            skip = true;
            j += 1;
        }
    }
    !(j < t.len() && t[j].is_ascii_digit())
}

fn is_stopword(w: &[u8]) -> bool {
    const SW: &[&[u8]] = &[
        b"a", b"an", b"the", b"and", b"or", b"of", b"to", b"in", b"on", b"at", b"for", b"with",
        b"by", b"from", b"as", b"is", b"are", b"was", b"were", b"be", b"been", b"being", b"it",
        b"its", b"this", b"that", b"these", b"those", b"we", b"our", b"you", b"your", b"they",
        b"their", b"what", b"which", b"who", b"when", b"where", b"why", b"how", b"does", b"do",
        b"did", b"can", b"could", b"should", b"would", b"will", b"if", b"else", b"not", b"no",
        b"all", b"any", b"some", b"into", b"out", b"up", b"down", b"over", b"under", b"about",
        b"than", b"then", b"there", b"here", b"has", b"have", b"had", b"using", b"used", b"use",
        b"make", b"get", b"set", b"new", b"file", b"code", b"line", b"yeah", b"yes", b"yep",
        b"yup", b"ok", b"okay", b"sure", b"alright", b"thanks", b"thank", b"please", b"just",
        b"also", b"um", b"uh", b"hey", b"hi", b"hello", b"nope", b"nah",
    ];
    SW.contains(&w)
}

fn stem_word(inp: &[u8]) -> Vec<u8> {
    let mut m = inp.len().min(47);
    let out = &inp[..m];
    if m >= 6 && &out[m - 3..m] == b"ing" {
        m -= 3;
    } else if m >= 5 && (&out[m - 2..m] == b"ed" || &out[m - 2..m] == b"es") {
        m -= 2;
    } else if m >= 4 && out[m - 1] == b's' && out[m - 2] != b's' {
        m -= 1;
    }
    inp[..m].to_vec()
}

struct QFeat {
    tok: Vec<u8>,
    w: f32,
    is_single: bool,
}

fn add_qfeat(arr: &mut Vec<QFeat>, s: &[u8], w: f32, is_single: bool) {
    if s.is_empty() || s.len() >= 63 || is_stopword(s) {
        return;
    }
    for f in arr.iter_mut() {
        if f.tok.as_slice() == s {
            f.w += w;
            return;
        }
    }
    if arr.len() < 256 {
        arr.push(QFeat {
            tok: s.to_vec(),
            w,
            is_single,
        });
    }
}

fn extract_query_features(q_raw: &str) -> Vec<QFeat> {
    let mut feats: Vec<QFeat> = Vec::with_capacity(64);
    let raw_cap = if q_raw.len() > 4095 {
        let mut e = 4095;
        while e > 0 && !q_raw.is_char_boundary(e) {
            e -= 1;
        }
        &q_raw[..e]
    } else {
        q_raw
    };
    let q_fold = utf8_fold(raw_cap);
    let q = q_fold.as_bytes();
    let mut stems: Vec<Vec<u8>> = Vec::with_capacity(64);

    let mut i = 0usize;
    while i < q.len() {
        while i < q.len()
            && !(q[i].is_ascii_alphanumeric() || q[i] == b'_' || q[i] == b'-' || q[i] == b'.')
        {
            i += 1;
        }
        let mut s = i;
        while i < q.len()
            && (q[i].is_ascii_alphanumeric() || q[i] == b'_' || q[i] == b'-' || q[i] == b'.')
        {
            i += 1;
        }
        let mut e = i;
        while s < e && matches!(q[s], b'.' | b'_' | b'-') {
            s += 1;
        }
        while e > s && matches!(q[e - 1], b'.' | b'_' | b'-') {
            e -= 1;
        }
        if e <= s {
            continue;
        }
        let ll = (e - s).min(63);
        let mut low = Vec::with_capacity(ll);
        let mut comp = Vec::with_capacity(ll);
        for &ch in &q[s..s + ll] {
            let lc = ch.to_ascii_lowercase();
            low.push(lc);
            if !matches!(lc, b'_' | b'-' | b'.') {
                comp.push(lc);
            }
        }
        let has_u = low.contains(&b'_');
        let has_dash = low.contains(&b'-');
        add_qfeat(&mut feats, &low, 1.0, !has_u);
        if has_dash && (4..63).contains(&ll) {
            let und: Vec<u8> = low
                .iter()
                .map(|&c| if c == b'-' { b'_' } else { c })
                .collect();
            add_qfeat(&mut feats, &und, 1.0, false);
        }
        if comp.len() != ll && comp.len() >= 4 {
            add_qfeat(&mut feats, &comp, 1.0, true);
        }

        let mut sub_s = s;
        for p in s..=e {
            let brk = p == e
                || matches!(q[p], b'_' | b'-' | b'.')
                || (p > sub_s && q[p - 1].is_ascii_lowercase() && q[p].is_ascii_uppercase())
                || (p > sub_s + 1
                    && q[p - 1].is_ascii_uppercase()
                    && q[p].is_ascii_uppercase()
                    && p + 1 < e
                    && q[p + 1].is_ascii_lowercase());
            if brk && p > sub_s {
                let pl = (p - sub_s).min(47);
                let sub: Vec<u8> = q[sub_s..sub_s + pl]
                    .iter()
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                add_qfeat(&mut feats, &sub, 1.0, true);
                let st = stem_word(&sub);
                if !st.is_empty() && !is_stopword(&st) {
                    add_qfeat(&mut feats, &st, 1.0, true);
                    if stems.len() < 128 && stems.last().is_none_or(|prev| prev != &st) {
                        stems.push(st);
                    }
                }
                sub_s = if p < e && matches!(q[p], b'_' | b'-' | b'.') {
                    p + 1
                } else {
                    p
                };
            } else if p < e && matches!(q[p], b'_' | b'-' | b'.') {
                sub_s = p + 1;
            }
        }
    }

    for k in 0..stems.len().saturating_sub(1) {
        if stems[k] == stems[k + 1] {
            continue;
        }
        if stems[k].len() + 1 + stems[k + 1].len() < 63 {
            let mut bi = Vec::with_capacity(stems[k].len() + 1 + stems[k + 1].len());
            bi.extend_from_slice(&stems[k]);
            bi.push(b'_');
            bi.extend_from_slice(&stems[k + 1]);
            add_qfeat(&mut feats, &bi, 0.85, false);
        }
        if stems[k].len() >= 2 && stems[k + 1].len() >= 2 && stems[k].len() + stems[k + 1].len() < 63
        {
            let mut co = Vec::with_capacity(stems[k].len() + stems[k + 1].len());
            co.extend_from_slice(&stems[k]);
            co.extend_from_slice(&stems[k + 1]);
            add_qfeat(&mut feats, &co, 0.70, true);
        }
    }

    for nt in norm_extract(raw_cap) {
        add_qfeat(&mut feats, nt.tok.as_bytes(), nt.weight, false);
    }
    if q_fold != raw_cap {
        for nt in norm_extract(&q_fold) {
            add_qfeat(&mut feats, nt.tok.as_bytes(), nt.weight, false);
        }
    }
    feats
}

pub fn cart_score_lexical_ex(
    c: &Cartridge,
    query: &str,
    dir_hash: u64,
    branch_hash: u64,
    qf: Option<&QueryFilter>,
    prompt_tf: Option<&PromptTfMap>,
    top_k: usize,
) -> Vec<CandScore> {
    let m_slots = c.n_slots();
    if m_slots == 0 || top_k == 0 {
        return Vec::new();
    }
    let mut qfeats = extract_query_features(query);
    let orig_nf = qfeats.len();

    let mut has_exact_cid_hit = false;
    for f in &qfeats[..orig_nf] {
        if f.is_single && is_cid_token(&f.tok) && c.find_term(&f.tok).is_some() {
            has_exact_cid_hit = true;
            break;
        }
    }

    let mut typo_replaced = vec![false; 256];
    if !has_exact_cid_hit {
        for i in 0..orig_nf {
            if !qfeats[i].is_single || qfeats[i].tok.len() < 4 {
                continue;
            }
            if c.find_term(&qfeats[i].tok).is_some() {
                continue;
            }
            let tok_clone = qfeats[i].tok.clone();
            let tok_w = qfeats[i].w;
            let tlen = tok_clone.len();

            let mut best_idf = -1.0f32;
            let mut best_word: Option<Vec<u8>> = None;
            for v in 0..c.hdr.n_vocab {
                let tv = c.term(v);
                if tv.is_single == 0 || tv.is_concept != 0 {
                    continue;
                }
                let vl = tv.str_len as usize;
                if vl + 1 < tlen || tlen + 1 < vl || vl < 4 {
                    continue;
                }
                let vs = c.term_bytes(&tv);
                if vs.len() != vl {
                    continue;
                }
                if vs[0] != tok_clone[0] && vs[vl - 1] != tok_clone[tlen - 1] {
                    continue;
                }
                if damerau_leq1(&tok_clone, vs) && tv.idf > best_idf {
                    best_idf = tv.idf;
                    best_word = Some(vs.to_vec());
                }
            }
            if let Some(bw) = best_word {
                typo_replaced[i] = true;
                add_qfeat(&mut qfeats, &bw, 0.55 * tok_w, true);
            } else if (6..=48).contains(&tlen) {
                let mut best_pair: Option<(Vec<u8>, Vec<u8>)> = None;
                let mut best_pair_idf = -1.0f32;
                for sp in 2..=tlen - 2 {
                    let ll = sp;
                    let rl = tlen - sp;
                    if ll < 4 && rl < 4 {
                        continue;
                    }
                    let Some(tl) = c.find_term(&tok_clone[..ll]) else {
                        continue;
                    };
                    let mut tr = c.find_term(&tok_clone[sp..]);
                    if rl >= 3 && rl + 1 < 60 {
                        let mut rbuf = Vec::with_capacity(rl + 1);
                        rbuf.extend_from_slice(&tok_clone[sp..]);
                        rbuf.push(b's');
                        if let Some(tr_pl) = c.find_term(&rbuf) {
                            if tr.is_none_or(|cur| tr_pl.idf > cur.idf) {
                                tr = Some(tr_pl);
                            }
                        }
                    }
                    if tr.is_none() && rl >= 4 && tok_clone[tlen - 1] == b's' {
                        tr = c.find_term(&tok_clone[sp..tlen - 1]);
                    }
                    if let Some(tr_t) = tr {
                        let pidf = tl.idf + tr_t.idf;
                        if pidf > best_pair_idf {
                            best_pair_idf = pidf;
                            best_pair = Some((
                                c.term_bytes(&tl).to_vec(),
                                c.term_bytes(&tr_t).to_vec(),
                            ));
                        }
                    }
                }
                if let Some((lw, rw)) = best_pair {
                    typo_replaced[i] = true;
                    add_qfeat(&mut qfeats, &lw, 0.85 * tok_w, true);
                    add_qfeat(&mut qfeats, &rw, 0.85 * tok_w, true);
                }
            }
        }
    }

    let mut q_norm2 = 0.0f32;
    let mut tot_q_idf = 0.0f32;
    let mut content_q_idf = 0.0f32;

    let mut s_lex = vec![0.0f32; m_slots];
    let mut s_conc = vec![0.0f32; m_slots];
    let mut dot_oov = vec![0.0f32; m_slots];
    let mut hit_idf = vec![0.0f32; m_slots];
    let mut seen_touch = vec![0u8; m_slots];
    let mut slot_cid = vec![0u8; m_slots];
    let mut slot_hcnt = vec![0u8; m_slots];
    let mut slot_ehcnt = vec![0u8; m_slots];
    let mut slot_melen = vec![0u8; m_slots];
    let mut touched: Vec<usize> = Vec::with_capacity(m_slots.min(256));

    let avg_dl = c.hdr.avg_dl.max(1.0);

    for (i, feat) in qfeats.iter().enumerate() {
        let h = fnv1a_64(&feat.tok);
        let lo = c.lower_bound_term_hash(h);
        let mut found_lex = false;
        let mut lex_idf = c.hdr.oov_idf;
        let is_exact_feat = i < orig_nf;
        let ptf_w = match prompt_tf {
            Some(ptf) if ptf.active => ptf.feat_weight(&feat.tok),
            _ => 1.0,
        };
        let mut is_cid = is_exact_feat && is_cid_token(&feat.tok);
        if prompt_tf.is_some_and(|p| p.active) && ptf_w < 0.60 {
            is_cid = false;
        }
        let q_is_stop = is_stopword(&feat.tok);
        let mut qw_cap = if is_cid {
            feat.w.max(2.5)
        } else {
            feat.w.min(2.0)
        };
        if prompt_tf.is_some_and(|p| p.active) {
            qw_cap *= ptf_w;
        }

        let mut idx_t = lo;
        while idx_t < c.hdr.n_vocab {
            let tm = c.term(idx_t);
            if tm.hash != h {
                break;
            }
            idx_t += 1;
            if tm.str_len as usize != feat.tok.len() || c.term_bytes(&tm) != feat.tok.as_slice() {
                continue;
            }
            if tm.is_concept == 0 {
                found_lex = true;
                lex_idf = tm.idf;
            }
            if has_exact_cid_hit
                && m_slots >= 64
                && !is_cid
                && (tm.post_cnt as u64) * 100 > (m_slots as u64) * 85
            {
                continue;
            }
            let df_mult =
                adaptive_df_sharp_mult(tm.post_cnt, c.hdr.n_slots, tm.idf, c.hdr.oov_idf);
            for pi in 0..tm.post_cnt {
                let po = c.posting(tm.post_off + pi);
                let si = po.slot_idx as usize;
                if si >= m_slots {
                    continue;
                }
                if seen_touch[si] == 0 {
                    if !c.slot_is_eligible(si, dir_hash, branch_hash, qf) {
                        seen_touch[si] = 2;
                        continue;
                    }
                    seen_touch[si] = 1;
                    touched.push(si);
                } else if seen_touch[si] == 2 {
                    continue;
                }
                let sm_dl = c.slot_meta(si).dl;
                let denom = 1.2 * (0.25 + 0.75 * sm_dl / avg_dl);
                let contrib = tm.idf * df_mult * (po.tf * 2.2) / (po.tf + denom) * qw_cap;
                if tm.is_concept != 0 {
                    s_conc[si] += contrib;
                } else {
                    s_lex[si] += contrib;
                    if is_cid {
                        slot_cid[si] = 1;
                    }
                    if feat.is_single || is_cid {
                        dot_oov[si] += (qw_cap * tm.idf) * (po.tf * tm.idf);
                        let is_compound_part = !is_exact_feat && feat.w >= 0.80;
                        let idf_cov_scale = if is_exact_feat {
                            ptf_w
                        } else if is_compound_part {
                            0.85
                        } else {
                            0.45
                        };
                        hit_idf[si] += tm.idf * idf_cov_scale;
                        if !q_is_stop && slot_hcnt[si] < 255 {
                            slot_hcnt[si] += 1;
                        }
                        if (is_exact_feat || is_compound_part)
                            && !q_is_stop
                            && (is_cid || ptf_w >= 0.60)
                        {
                            slot_ehcnt[si] = slot_ehcnt[si].saturating_add(1);
                            let tl8 = feat.tok.len().min(255) as u8;
                            if tl8 > slot_melen[si] {
                                slot_melen[si] = tl8;
                            }
                        }
                    }
                }
            }
        }
        if feat.is_single || (is_cid && found_lex) {
            let idf_use = if found_lex { lex_idf } else { c.hdr.oov_idf };
            let wi = (if is_cid { qw_cap } else { feat.w }) * idf_use;
            q_norm2 += wi * wi;
            tot_q_idf += idf_use;
            if !typo_replaced[i] && (found_lex || !q_is_stop) {
                content_q_idf += idf_use;
            }
        }
    }

    let q_norm = q_norm2.sqrt() + 1e-8;
    tot_q_idf += 1e-8;
    content_q_idf += 1e-8;

    let mut out: Vec<CandScore> = Vec::with_capacity(top_k);
    for &si in &touched {
        let sym = c.slot_sym_bytes(si);
        if sym.len() >= 4 {
            for feat in &qfeats[..orig_nf] {
                if is_cid_token(&feat.tok)
                    && sym.len() == feat.tok.len()
                    && prompt_tf
                        .is_none_or(|p| !p.active || p.feat_weight(&feat.tok) >= 0.60)
                    && sym
                        .iter()
                        .zip(feat.tok.iter())
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
                {
                    s_lex[si] += 4.0;
                    slot_cid[si] = 1;
                    if slot_ehcnt[si] == 0 {
                        slot_ehcnt[si] = 1;
                    }
                    break;
                }
            }
        }
        let st = s_lex[si] + 0.85 * s_conc[si];
        if st <= 0.0 {
            continue;
        }
        let better = out.len() < top_k
            || st > out.last().unwrap().score
            || (st == out.last().unwrap().score && (si as i32) < out.last().unwrap().idx);
        if better {
            let lex_norm = c.slot_meta(si).single_lex_norm;
            let cos_oov = dot_oov[si] / (q_norm * lex_norm);
            let cov_v = (hit_idf[si] / content_q_idf).min(1.0);
            let cal_s1 = s_lex[si] * cos_oov * (0.20 + hit_idf[si] / tot_q_idf);
            let cs = CandScore {
                idx: si as i32,
                score: st,
                cal_s1,
                cov: cov_v,
                has_cid_hit: slot_cid[si] != 0,
                hit_cnt: slot_hcnt[si] as i32,
                exact_hit_cnt: slot_ehcnt[si] as i32,
                max_exact_len: slot_melen[si] as u16,
            };
            if out.len() < top_k {
                out.push(cs);
            } else {
                *out.last_mut().unwrap() = cs;
            }
            let mut pos = out.len() - 1;
            while pos > 0
                && (out[pos].score > out[pos - 1].score
                    || (out[pos].score == out[pos - 1].score && out[pos].idx < out[pos - 1].idx))
            {
                out.swap(pos, pos - 1);
                pos -= 1;
            }
        }
    }
    out
}

pub fn cart_score_lexical(
    c: &Cartridge,
    query: &str,
    dir_hash: u64,
    branch_hash: u64,
    qf: Option<&QueryFilter>,
    top_k: usize,
) -> Vec<CandScore> {
    cart_score_lexical_ex(c, query, dir_hash, branch_hash, qf, None, top_k)
}

fn cart_doc_parent_same(cart: &Cartridge, idx_a: i32, idx_b: i32) -> bool {
    if idx_a == idx_b {
        return true;
    }
    if idx_a < 0 || idx_b < 0 || (idx_a as usize) >= cart.n_slots() || (idx_b as usize) >= cart.n_slots()
    {
        return false;
    }
    let sa = cart.slot_sym_bytes(idx_a as usize);
    let sb = cart.slot_sym_bytes(idx_b as usize);
    sa.len() >= 5 && sa.len() == sb.len() && sa.starts_with(b"doc:") && sa == sb
}

#[allow(clippy::too_many_arguments)]
fn topk_insert_maxsim(
    cart: &Cartridge,
    top_ids: &mut [i32; 8],
    top_sc: &mut [f32; 8],
    mut top_cos: Option<&mut [f32; 8]>,
    mut top_cov: Option<&mut [f32; 8]>,
    mut top_cid: Option<&mut [bool; 8]>,
    n_top: &mut usize,
    max_k: usize,
    cand_idx: i32,
    cand_sc: f32,
    cand_cos: f32,
    cand_cov: f32,
    cand_cid: bool,
) {
    let nt = *n_top;
    for i in 0..nt {
        if cart_doc_parent_same(cart, top_ids[i], cand_idx) {
            if cand_sc > top_sc[i] {
                top_ids[i] = cand_idx;
                top_sc[i] = cand_sc;
                if let Some(ref mut a) = top_cos {
                    a[i] = cand_cos;
                }
                if let Some(ref mut a) = top_cov {
                    a[i] = cand_cov;
                }
                if let Some(ref mut a) = top_cid {
                    a[i] = cand_cid;
                }
                let mut pos = i;
                while pos > 0 && top_sc[pos] > top_sc[pos - 1] {
                    top_ids.swap(pos, pos - 1);
                    top_sc.swap(pos, pos - 1);
                    if let Some(ref mut a) = top_cos {
                        a.swap(pos, pos - 1);
                    }
                    if let Some(ref mut a) = top_cov {
                        a.swap(pos, pos - 1);
                    }
                    if let Some(ref mut a) = top_cid {
                        a.swap(pos, pos - 1);
                    }
                    pos -= 1;
                }
            }
            return;
        }
    }
    let pos = if nt < max_k {
        *n_top = nt + 1;
        nt
    } else if max_k > 0 && cand_sc > top_sc[max_k - 1] {
        max_k - 1
    } else {
        return;
    };
    top_ids[pos] = cand_idx;
    top_sc[pos] = cand_sc;
    if let Some(ref mut a) = top_cos {
        a[pos] = cand_cos;
    }
    if let Some(ref mut a) = top_cov {
        a[pos] = cand_cov;
    }
    if let Some(ref mut a) = top_cid {
        a[pos] = cand_cid;
    }
    let mut p = pos;
    while p > 0 && top_sc[p] > top_sc[p - 1] {
        top_ids.swap(p, p - 1);
        top_sc.swap(p, p - 1);
        if let Some(ref mut a) = top_cos {
            a.swap(p, p - 1);
        }
        if let Some(ref mut a) = top_cov {
            a.swap(p, p - 1);
        }
        if let Some(ref mut a) = top_cid {
            a.swap(p, p - 1);
        }
        p -= 1;
    }
}

pub fn cart_query_has_unknown_explicit_id(
    cart: &Cartridge,
    raw_query: &str,
    dh: u64,
    bh: u64,
    qf: Option<&QueryFilter>,
) -> bool {
    if raw_query.is_empty() {
        return false;
    }
    let eids = extract_explicit_ids(raw_query);
    if eids.is_empty() {
        return false;
    }
    for eid in &eids {
        let mut matched = false;
        if let Some(tj) = cart.find_term(eid.joined.as_bytes()) {
            if tj.post_off + tj.post_cnt <= cart.hdr.n_postings {
                for pi in 0..tj.post_cnt {
                    let si = cart.posting(tj.post_off + pi).slot_idx as usize;
                    if si < cart.n_slots() && cart.slot_is_eligible(si, dh, bh, qf) {
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            if let Some(td) = cart.find_term(eid.digits.as_bytes()) {
                if td.post_off + td.post_cnt <= cart.hdr.n_postings {
                    for pi in 0..td.post_cnt {
                        let si = cart.posting(td.post_off + pi).slot_idx as usize;
                        if si >= cart.n_slots() || !cart.slot_is_eligible(si, dh, bh, qf) {
                            continue;
                        }
                        if text_matches_explicit_id(cart.slot_text(si), eid)
                            || text_matches_explicit_id(cart.slot_sym(si), eid)
                        {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if !matched {
            let min_l = eid.prefix.len() + eid.digits.len();
            for si in 0..cart.n_slots() {
                if !cart.slot_is_eligible(si, dh, bh, qf) {
                    continue;
                }
                let sp = cart.slot_sym(si);
                if sp.len() >= min_l && text_matches_explicit_id(sp, eid) {
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            return true;
        }
    }
    false
}

fn filter_exact_explicit_ids(
    cart: &Cartridge,
    san: &str,
    ids: &mut [i32; 8],
    scores: &mut [f32; 8],
    mut cos_vals: Option<&mut [f32; 8]>,
    n_io: &mut usize,
) {
    if san.is_empty() || *n_io <= 1 {
        return;
    }
    let q_eids = extract_explicit_ids(san);
    if q_eids.is_empty() {
        return;
    }
    let n_in = (*n_io).min(8);
    let mut keep = Vec::with_capacity(n_in);
    for (i, &id) in ids[..n_in].iter().enumerate() {
        if id < 0 {
            continue;
        }
        let tp = cart.slot_text(id as usize);
        let sp = cart.slot_sym(id as usize);
        let all_ok = q_eids
            .iter()
            .all(|e| text_matches_explicit_id(tp, e) || text_matches_explicit_id(sp, e));
        if all_ok {
            keep.push(i);
        }
    }
    if !keep.is_empty() && keep.len() < n_in {
        for (k, &src_i) in keep.iter().enumerate() {
            ids[k] = ids[src_i];
            scores[k] = scores[src_i];
            if let Some(ref mut cv) = cos_vals {
                cv[k] = cv[src_i];
            }
        }
        for id in &mut ids[keep.len()..n_in] {
            *id = -1;
        }
        *n_io = keep.len();
    }
}

#[inline]
fn has_question_mark(s: &str) -> bool {
    s.contains('?') || s.contains('\u{FF1F}') || s.contains('\u{061F}')
}

#[allow(clippy::too_many_arguments)]
pub fn cart_egb_hybrid_search_ex(
    cart: &Cartridge,
    bm_loaded: Option<&BertModel>,
    model_path: Option<&Path>,
    san_prompt: &str,
    hy_prompt: &str,
    dh: u64,
    bh: u64,
    qf: Option<&QueryFilter>,
    max_k: usize,
    neural_always: bool,
    prompt_tf: Option<&PromptTfMap>,
    is_long_haystack: bool,
    is_question_win: bool,
) -> Result<(EgbSearchRes, usize), String> {
    let mut out = EgbSearchRes::default();
    let max_k = max_k.clamp(1, 8);

    if !is_long_haystack && is_conversational_ack_or_selection(san_prompt) {
        out.abstained = true;
        out.mode_name = "abstained_conversational_ack";
        out.stop_reason = "abstained_conversational_ack";
        return Ok((out, 0));
    }

    if cart_query_has_unknown_explicit_id(cart, san_prompt, dh, bh, qf) {
        out.abstained = true;
        out.mode_name = "abstained_unknown_id";
        out.stop_reason = "abstained_unknown_explicit_id";
        return Ok((out, 0));
    }

    let lc = cart_score_lexical_ex(cart, hy_prompt, dh, bh, qf, prompt_tf, 32);
    let mut lex_ids = [-1i32; 8];
    let mut lex_sc = [0.0f32; 8];
    let mut lex_cov = [0.0f32; 8];
    let mut lex_cid = [false; 8];
    let mut n_lex_dedup = 0usize;
    for c in &lc {
        topk_insert_maxsim(
            cart,
            &mut lex_ids,
            &mut lex_sc,
            None,
            Some(&mut lex_cov),
            Some(&mut lex_cid),
            &mut n_lex_dedup,
            max_k,
            c.idx,
            c.score,
            0.0,
            c.cov,
            c.has_cid_hit,
        );
    }

    let mut lex_ehcnt0 = 0i32;
    let mut lex_melen0 = 0u16;
    if n_lex_dedup > 0 {
        for c in &lc {
            if c.idx == lex_ids[0] {
                lex_ehcnt0 = c.exact_hit_cnt;
                lex_melen0 = c.max_exact_len;
                break;
            }
        }
    }
    let has_qmark = has_question_mark(san_prompt);
    let nfloor = cart.noise.noise_floor;
    let bypass_floor = (nfloor * 1.15).max(1.80);
    let small_single_short_bypass_block = cart.hdr.n_slots < 1000
        && !lex_cid[0]
        && !has_qmark
        && lex_ehcnt0 <= 1
        && lex_melen0 <= 5;
    let can_bypass = if !neural_always
        && n_lex_dedup > 0
        && (lex_ehcnt0 >= 1 || lex_cid[0])
        && !small_single_short_bypass_block
    {
        if is_long_haystack {
            (lex_cid[0] || (lex_ehcnt0 >= 2 && lex_cov[0] >= 0.55))
                && lex_sc[0] >= bypass_floor * 1.15
                && (n_lex_dedup < 2 || (lex_sc[0] - lex_sc[1]) >= 0.45)
        } else {
            (lex_cov[0] >= 0.55 || lex_cid[0])
                && lex_sc[0] >= bypass_floor
                && (n_lex_dedup < 2 || (lex_sc[0] - lex_sc[1]) >= 0.35)
        }
    } else {
        false
    };

    if can_bypass {
        out.mode_name = "egb1_fastpath_bypass";
        let mut kept = 0usize;
        for i in 0..n_lex_dedup {
            if i > 0 && lex_ehcnt0 >= 1 {
                let i_eh = lc
                    .iter()
                    .find(|c| c.idx == lex_ids[i])
                    .map_or(0, |c| c.exact_hit_cnt);
                if i_eh == 0 && !lex_cid[i] {
                    continue;
                }
            }
            out.ids[kept] = lex_ids[i];
            out.scores[kept] = lex_sc[i];
            kept += 1;
        }
        out.n = kept;
        filter_exact_explicit_ids(cart, san_prompt, &mut out.ids, &mut out.scores, None, &mut out.n);
        return Ok((out, 0));
    }

    let owned_bm = if bm_loaded.is_none() {
        match model_path {
            Some(mp) => Some(BertModel::load_file(mp)?),
            None => None,
        }
    } else {
        None
    };
    let bm = bm_loaded.or(owned_bm.as_ref());

    let Some(bm) = bm else {
        out.mode_name = "fastpath";
        if is_long_haystack {
            let lex_ok = n_lex_dedup > 0
                && lex_sc[0] >= nfloor
                && (lex_cid[0]
                    || lex_ehcnt0 >= 2
                    || (is_question_win && lex_ehcnt0 >= 1 && lex_cov[0] >= 0.55));
            if !lex_ok {
                out.n = 0;
                out.abstained = true;
                out.stop_reason = "abstained_below_noise_floor";
                return Ok((out, 0));
            }
        }
        let mut kept = 0usize;
        for i in 0..n_lex_dedup {
            if i > 0 && lex_ehcnt0 >= 1 {
                let i_eh = lc
                    .iter()
                    .find(|c| c.idx == lex_ids[i])
                    .map_or(0, |c| c.exact_hit_cnt);
                if i_eh == 0 && !lex_cid[i] {
                    continue;
                }
            }
            out.ids[kept] = lex_ids[i];
            out.scores[kept] = lex_sc[i];
            kept += 1;
        }
        out.n = kept;
        filter_exact_explicit_ids(cart, san_prompt, &mut out.ids, &mut out.scores, None, &mut out.n);
        return Ok((out, 0));
    };

    // Never dot-product incompatible embedding spaces (e.g., EGB1 vs EGB2 or different weights).
    if cart.has_model_meta && cart.k_dim > 0 && !cart.matches_model(bm) {
        out.model_mismatch = true;
        out.mode_name = "fastpath_model_mismatch";
        if is_long_haystack {
            let lex_ok = n_lex_dedup > 0
                && lex_sc[0] >= nfloor
                && (lex_cid[0]
                    || lex_ehcnt0 >= 2
                    || (is_question_win && lex_ehcnt0 >= 1 && lex_cov[0] >= 0.55));
            if !lex_ok {
                out.n = 0;
                out.abstained = true;
                out.stop_reason = "abstained_below_noise_floor";
                return Ok((out, 0));
            }
        }
        let mut kept = 0usize;
        for i in 0..n_lex_dedup {
            if i > 0 && lex_ehcnt0 >= 1 {
                let i_eh = lc
                    .iter()
                    .find(|c| c.idx == lex_ids[i])
                    .map_or(0, |c| c.exact_hit_cnt);
                if i_eh == 0 && !lex_cid[i] {
                    continue;
                }
            }
            out.ids[kept] = lex_ids[i];
            out.scores[kept] = lex_sc[i];
            kept += 1;
        }
        out.n = kept;
        filter_exact_explicit_ids(cart, san_prompt, &mut out.ids, &mut out.scores, None, &mut out.n);
        return Ok((out, 0));
    }

    let is_egb2 = bm.is_egb2();
    out.mode_name = if is_egb2 {
        "egb2_hybrid"
    } else {
        "egb1_hybrid"
    };
    let enc_owned;
    let enc_in = if is_egb2 {
        san_prompt
    } else {
        enc_owned = format_egb1_query(hy_prompt);
        &enc_owned
    };

    let (mut q_emb, nt) = bm.encode(enc_in);
    let odim = q_emb.len();
    if odim >= WI_DIM {
        let mut n2w = 0.0f32;
        for d in 0..WI_DIM {
            out.qvec[d] = q_emb[d];
            n2w += q_emb[d] * q_emb[d];
        }
        if odim > WI_DIM && n2w > 1e-12 {
            let invw = 1.0f32 / n2w.sqrt();
            for v in &mut out.qvec {
                *v *= invw;
            }
        }
        out.has_qvec = true;
        out.qvec_is_egb2 = is_egb2;
    }

    if odim > 0 && cart.k_dim > 0 && cart.k_dim <= odim && cart.n_slots() > 0 {
        if cart.k_dim < odim {
            q_emb.truncate(cart.k_dim);
            let n2: f32 = q_emb.iter().map(|&v| v * v).sum();
            let inv = 1.0f32 / (n2 + 1e-12).sqrt();
            for v in &mut q_emb {
                *v *= inv;
            }
        }

        let mut cos_sum = 0.0f64;
        let mut cos_sum2 = 0.0f64;
        let mut max_cos = -1.0f32;
        let mut n_elig = 0u32;
        let mut top_ids = [-1i32; 8];
        let mut top_sc = [0.0f32; 8];
        let mut top_cos = [0.0f32; 8];
        let mut top_cov = [0.0f32; 8];
        let mut top_cid = [false; 8];
        let mut n_top = 0usize;

        for j in 0..cart.n_slots() {
            if !cart.slot_is_eligible(j, dh, bh, qf) {
                continue;
            }
            let cos_s = cart.slot_kvec_dot(j, &q_emb);
            if !cos_s.is_finite() {
                continue;
            }
            if cos_s > max_cos {
                max_cos = cos_s;
            }
            cos_sum += cos_s as f64;
            cos_sum2 += (cos_s as f64) * (cos_s as f64);
            n_elig += 1;

            let mut lb = 0.0f32;
            let mut lcov = 0.0f32;
            let mut lcid = false;
            for c in &lc {
                if c.idx == j as i32 {
                    lb = c.score;
                    lcov = c.cov;
                    lcid = c.has_cid_hit;
                    break;
                }
            }
            let lb_sat = if lb > 0.0 { lb / (lb + 6.0) } else { 0.0 };
            let lb_b = lb_sat * if lcid { 1.0 } else { 0.20 + 0.80 * lcov };
            let fused = 0.78 * cos_s + 0.22 * lb_b;
            topk_insert_maxsim(
                cart,
                &mut top_ids,
                &mut top_sc,
                Some(&mut top_cos),
                Some(&mut top_cov),
                Some(&mut top_cid),
                &mut n_top,
                max_k,
                j as i32,
                fused,
                cos_s,
                lcov,
                lcid,
            );
        }

        let mu = if n_elig > 0 {
            (cos_sum / n_elig as f64) as f32
        } else {
            0.0
        };
        let var = if n_elig > 1 {
            (cos_sum2 / n_elig as f64) - (mu as f64) * (mu as f64)
        } else {
            0.0025
        };
        let sd = if var > 0.0009 {
            var.sqrt() as f32
        } else {
            0.030
        };
        out.used_neural = true;
        out.cos_bg_mean = mu;
        out.cos_bg_std = sd;

        // V2_clean_hyb calibrated neural abstention gate
        if n_top > 0 {
            let mut top_lscore = 0.0f32;
            let mut top_hcnt = 0i32;
            let mut top_ehcnt = 0i32;
            let mut top_melen = 0u16;
            for c in &lc {
                if c.idx == top_ids[0] {
                    top_lscore = c.score;
                    top_hcnt = c.hit_cnt;
                    top_ehcnt = c.exact_hit_cnt;
                    top_melen = c.max_exact_len;
                    break;
                }
            }
            let c0 = top_cos[0];
            let exc0 = c0 - mu;
            let z0 = exc0 / sd;
            let cos_gap = if n_top >= 3 {
                top_cos[0] - top_cos[2]
            } else if n_top >= 2 {
                top_cos[0] - top_cos[1]
            } else {
                0.0
            };
            let gap_z = cos_gap / sd;
            let mut abstain = false;
            let abs_c0_floor = if is_egb2 { 0.480f32 } else { 0.360f32 };

            if n_elig < 32 {
                let tiny_c_floor = if is_egb2 {
                    if has_qmark { 0.530 } else { 0.585 }
                } else if has_qmark {
                    0.430
                } else {
                    0.470
                };
                let tiny_lex_c_floor = if is_egb2 { 0.520 } else { 0.415 };
                let tiny_lex_ok = top_cid[0]
                    || (top_ehcnt >= 2 && top_cov[0] >= 0.15)
                    || (top_ehcnt >= 1 && top_cov[0] >= 0.25 && (has_qmark || top_melen > 5))
                    || (top_ehcnt >= 1 && top_melen >= 3 && c0 >= tiny_lex_c_floor);
                // Small project cartridges (8..31 slots) have enough slots for background
                // statistics (`mu`, `sd`, `z0`), allowing clear semantic paraphrase hits
                // cleanly separated from off-topic noise (`c0 <= 0.324`, `exc0 <= 0.106`).
                let tiny_neural_outlier = !is_egb2
                    && !is_long_haystack
                    && n_elig >= 8
                    && c0 >= 0.365
                    && exc0 >= 0.125
                    && z0 >= 2.25;
                let tiny_lex_q_hit = !is_egb2
                    && !is_long_haystack
                    && n_elig >= 8
                    && has_qmark
                    && top_ehcnt >= 1
                    && top_melen >= 5
                    && c0 >= 0.305
                    && exc0 >= 0.095
                    && z0 >= 1.80;
                if (!tiny_lex_ok && !tiny_neural_outlier && !tiny_lex_q_hit && c0 < tiny_c_floor)
                    || (c0 < abs_c0_floor && !top_cid[0] && top_ehcnt < 2 && !tiny_lex_q_hit)
                {
                    abstain = true;
                }
            } else {
                let ev_z = (2.0 * (n_elig as f32).ln()).sqrt();
                let small_single_short =
                    n_elig < 1000 && !top_cid[0] && !has_qmark && top_ehcnt == 1 && top_melen <= 5;
                let lex_grounded = if is_long_haystack && !is_question_win {
                    top_cid[0]
                        || (top_ehcnt >= 2 && top_cov[0] >= 0.25 && top_lscore >= nfloor * 1.25)
                        || (top_ehcnt >= 3
                            && top_cov[0] >= 0.12
                            && top_lscore >= nfloor * 1.50
                            && c0 >= abs_c0_floor
                            && z0 >= 2.20)
                        || (top_ehcnt >= 2 && top_cov[0] >= 0.55 && top_lscore >= 2.0)
                } else if n_elig < 1000 {
                    top_cid[0]
                        || (top_ehcnt >= 2 && top_cov[0] >= 0.25 && top_lscore >= nfloor * 1.25)
                        || (top_ehcnt >= 3 && top_cov[0] >= 0.18 && top_lscore >= nfloor * 1.50)
                        || (has_qmark
                            && top_ehcnt >= 1
                            && top_melen >= 5
                            && top_cov[0] >= 0.20
                            && top_lscore >= nfloor * 1.25
                            && c0 >= abs_c0_floor
                            && z0 >= 2.50)
                } else if !small_single_short {
                    let has_exact_or_strong_typo =
                        top_ehcnt >= 1 || (top_hcnt >= 2 && top_cov[0] >= 0.35 && z0 >= 2.2);
                    top_cid[0]
                        || (has_exact_or_strong_typo
                            && ((top_cov[0] >= 0.55 && top_lscore >= 2.0)
                                || (top_cov[0] >= 0.90 && top_lscore >= 0.8)
                                || (top_hcnt >= 2
                                    && top_cov[0] >= 0.18
                                    && top_lscore >= nfloor * 1.85
                                    && z0 >= 2.0)
                                || (top_hcnt >= 2
                                    && top_cov[0] >= 0.18
                                    && top_lscore >= nfloor * 2.50
                                    && z0 >= 0.5)
                                || (top_cov[0] >= 0.18
                                    && top_lscore >= nfloor * 3.50
                                    && z0 >= 0.5)))
                } else {
                    false
                };

                let strong_neural_hit = !is_long_haystack
                    && c0 >= (if is_egb2 { 0.560 } else { 0.440 })
                    && z0 >= 3.20
                    && gap_z >= 0.90;

                // Homogeneous single-project cartridges (32..1000 slots) have an elevated
                // background cosine mean `mu` on in-domain queries (and `map_mod_*` blocks
                // create a low-cosine tail that inflates `sd`), compressing `exc0 = c0 - mu`
                // and `z0` below needle-in-a-haystack extreme-value floors. Allow recall when
                // BOTH peak cosine and `mu` sit cleanly above the off-topic envelope AND the
                // hit still stands out clearly above the elevated project mean.
                let c_peak = if top_ehcnt >= 1 { c0.max(max_cos) } else { c0 };
                let exc_peak = c_peak - mu;
                let z_peak = exc_peak / sd;
                let coherent_non_q_ok = has_qmark
                    || (top_ehcnt >= 2 && top_cov[0] >= 0.15)
                    || (z_peak >= 2.75 && exc_peak >= 0.160 && gap_z >= 0.65);
                let coherent_project_hit = !is_long_haystack
                    && n_elig < 1000
                    && coherent_non_q_ok
                    && if is_egb2 {
                        c_peak >= 0.590 && mu >= 0.440 && exc_peak >= 0.105 && z_peak >= 1.65
                    } else {
                        c_peak >= 0.465 && mu >= 0.310 && exc_peak >= 0.115 && z_peak >= 1.65
                    };

                if !lex_grounded && !coherent_project_hit {
                    let small_c_floor = if is_egb2 { 0.680 } else { 0.580 };
                    let mid_c_floor = if is_egb2 { 0.640 } else { 0.550 };
                    let large_c_floor = if is_egb2 { 0.620 } else { 0.525 };
                    let haystack_lowcov_c_floor = if is_egb2 { 0.660 } else { 0.540 };
                    if c0 < abs_c0_floor
                        || (z0 < ev_z + 0.10 && exc0 < 0.225)
                        || (!strong_neural_hit
                            && top_cov[0] < 0.45
                            && exc0 < 0.200
                            && c0 < mid_c_floor)
                        || (n_elig >= 1000
                            && top_ehcnt == 0
                            && exc0 < 0.235
                            && c0 < large_c_floor)
                        || (n_elig < 1000
                            && (top_ehcnt == 0 || small_single_short)
                            && exc0 < 0.170
                            && c0 < small_c_floor)
                        || (is_long_haystack
                            && !is_question_win
                            && (z0 < ev_z + 0.40
                                || exc0 < 0.195
                                || (top_cov[0] < 0.12
                                    && (c0 < haystack_lowcov_c_floor
                                        || exc0 < 0.250
                                        || z0 < ev_z + 0.70))))
                    {
                        abstain = true;
                    }
                }
            }

            if abstain {
                out.n = 0;
                out.abstained = true;
                out.stop_reason = "abstained_neural_below_ev_floor";
            } else {
                out.n = n_top;
                out.ids[..n_top].copy_from_slice(&top_ids[..n_top]);
                out.scores[..n_top].copy_from_slice(&top_sc[..n_top]);
                out.cos_vals[..n_top].copy_from_slice(&top_cos[..n_top]);
                filter_exact_explicit_ids(
                    cart,
                    san_prompt,
                    &mut out.ids,
                    &mut out.scores,
                    Some(&mut out.cos_vals),
                    &mut out.n,
                );
            }
        }
    } else {
        out.n = n_lex_dedup;
        out.ids[..n_lex_dedup].copy_from_slice(&lex_ids[..n_lex_dedup]);
        out.scores[..n_lex_dedup].copy_from_slice(&lex_sc[..n_lex_dedup]);
    }

    Ok((out, nt))
}

#[allow(clippy::too_many_arguments)]
pub fn cart_search_long_prompt(
    cart: &Cartridge,
    bm_loaded: Option<&BertModel>,
    model_path: Option<&Path>,
    raw_san: &str,
    dh: u64,
    bh: u64,
    qf: Option<&QueryFilter>,
    max_k: usize,
    neural_always: bool,
) -> Result<(EgbSearchRes, String), String> {
    let (foc, had_xml, had_utag, stripped_empty) = prompt_strip_wrappers(raw_san);
    if stripped_empty || foc.is_empty() {
        let out = EgbSearchRes {
            abstained: true,
            mode_name: "abstained_wrapper_only",
            stop_reason: "abstained_wrapper_only",
            ..Default::default()
        };
        return Ok((out, String::new()));
    }

    if is_conversational_ack_or_selection(&foc) {
        let out = EgbSearchRes {
            abstained: true,
            mode_name: "abstained_conversational_ack",
            stop_reason: "abstained_conversational_ack",
            ..Default::default()
        };
        return Ok((out, String::new()));
    }

    if foc.len() <= FOCUS_LONG_THRESHOLD {
        let hy_short = clean_sloppy_prompt(&foc);
        let (res, _) = cart_egb_hybrid_search_ex(
            cart,
            bm_loaded,
            model_path,
            &foc,
            &hy_short,
            dh,
            bh,
            qf,
            max_k,
            neural_always,
            None,
            false,
            false,
        )?;
        return Ok((res, foc));
    }

    let ptf = PromptTfMap::build(&foc);
    let term_idf_cb = |tok: &str| -> (f32, bool) {
        let tb = tok.as_bytes();
        let cid = is_cid_token(tb);
        if tb.len() < 2 {
            return (0.0, cid);
        }
        let Some(tm) = cart.find_term(tb) else {
            return (0.0, cid);
        };
        if tm.is_concept != 0 {
            return (0.0, cid);
        }
        if cart.hdr.n_slots >= 16 && (tm.post_cnt as u64) * 100 > (cart.hdr.n_slots as u64) * 35 {
            return (0.0, cid);
        }
        let mult = adaptive_df_sharp_mult(tm.post_cnt, cart.hdr.n_slots, tm.idf, cart.hdr.oov_idf);
        (tm.idf * mult, cid)
    };
    let plan = prompt_extract_windows(
        &foc,
        had_xml,
        had_utag,
        stripped_empty,
        &ptf,
        term_idf_cb,
    );
    if plan.wins.is_empty() {
        let out = EgbSearchRes {
            abstained: true,
            mode_name: "abstained_empty_focus",
            stop_reason: "abstained_below_noise_floor",
            ..Default::default()
        };
        return Ok((out, String::new()));
    }

    let nw = plan.wins.len();
    let mut w_lex_sc = vec![0.0f32; nw];
    let mut w_lex_cov = vec![0.0f32; nw];
    let mut w_lex_cid = vec![false; nw];
    let mut w_lex_ehcnt = vec![0i32; nw];
    let mut w_unk_id = vec![false; nw];
    let mut w_prio = vec![0.0f32; nw];
    let mut order: Vec<usize> = (0..nw).collect();

    for (wi, fw) in plan.wins.iter().enumerate() {
        w_unk_id[wi] = cart_query_has_unknown_explicit_id(cart, &fw.text, dh, bh, qf);
        if !w_unk_id[wi] {
            let hy_w = clean_sloppy_prompt(&fw.text);
            let lc = cart_score_lexical_ex(cart, &hy_w, dh, bh, qf, Some(&ptf), 4);
            if let Some(c0) = lc.first() {
                w_lex_sc[wi] = c0.score;
                w_lex_cov[wi] = c0.cov;
                w_lex_cid[wi] = c0.has_cid_hit;
                w_lex_ehcnt[wi] = c0.exact_hit_cnt;
            }
        }
        let is_q_win = fw.kind == WIN_KIND_QUESTION;
        let is_boiler = !is_q_win && fw.novel_words < 2 && w_lex_ehcnt[wi] == 0 && !w_lex_cid[wi];
        let kind_b = if is_q_win {
            10.0
        } else if fw.kind == WIN_KIND_TAIL {
            2.5
        } else if fw.kind == WIN_KIND_HEAD {
            1.0
        } else {
            0.0
        };
        let nov_b = if fw.novel_words >= 2 {
            0.40 * (fw.novel_words.min(10) as f32)
        } else {
            0.0
        };
        w_prio[wi] = if w_unk_id[wi] {
            -100.0
        } else if is_boiler {
            -50.0
        } else {
            kind_b
                + nov_b
                + if w_lex_cid[wi] { 12.0 } else { 0.0 }
                + if w_lex_ehcnt[wi] >= 2 {
                    4.5 + w_lex_sc[wi] * 0.45
                } else {
                    w_lex_sc[wi] * 0.20
                }
                + fw.salience * 0.30
        };
    }

    order.sort_by(|&a, &b| w_prio[b].total_cmp(&w_prio[a]));

    let want_neural = bm_loaded.is_some() || model_path.is_some();
    let nfloor = cart.noise.noise_floor;
    let bypass_floor = (nfloor * 1.15).max(1.80);

    if !neural_always && want_neural {
        for &wi in &order {
            if w_unk_id[wi] {
                continue;
            }
            if (w_lex_cid[wi] || (w_lex_ehcnt[wi] >= 2 && w_lex_cov[wi] >= 0.55))
                && w_lex_sc[wi] >= bypass_floor * 1.15
            {
                let fw = &plan.wins[wi];
                let hy_w = clean_sloppy_prompt(&fw.text);
                if let Ok((mut cand, _)) = cart_egb_hybrid_search_ex(
                    cart,
                    None,
                    None,
                    &fw.text,
                    &hy_w,
                    dh,
                    bh,
                    qf,
                    max_k,
                    false,
                    Some(&ptf),
                    true,
                    fw.kind == WIN_KIND_QUESTION,
                ) {
                    if cand.n > 0 {
                        cand.mode_name = "egb1_fastpath_bypass";
                        return Ok((cand, fw.text.clone()));
                    }
                }
            }
        }
    }

    let has_live_win = (0..nw).any(|wi| !w_unk_id[wi] && w_prio[wi] > -40.0);
    if !has_live_win {
        let out = EgbSearchRes {
            abstained: true,
            mode_name: if want_neural {
                "egb1_hybrid"
            } else {
                "fastpath"
            },
            stop_reason: "abstained_boilerplate_only",
            ..Default::default()
        };
        return Ok((out, String::new()));
    }

    let owned_bm = if bm_loaded.is_none() {
        match model_path {
            Some(mp) => Some(BertModel::load_file(mp)?),
            None => None,
        }
    } else {
        None
    };
    let bm = bm_loaded.or(owned_bm.as_ref());

    let mut best_res: Option<EgbSearchRes> = None;
    let mut best_ev = -1e30f32;
    let mut best_wi = order[0];
    let mut total_bert_toks = 0usize;
    let mut eval_ran = 0usize;
    let mut saw_model_mismatch = false;
    let max_eval = if bm.is_some() { 3 } else { nw };

    for &wi in &order {
        if eval_ran >= max_eval {
            break;
        }
        if w_unk_id[wi] || w_prio[wi] <= -40.0 {
            continue;
        }
        if bm.is_some() && eval_ran >= 2 && (best_res.is_some() || total_bert_toks >= 56) {
            break;
        }
        if bm.is_some() && eval_ran >= 1 && total_bert_toks >= 72 {
            break;
        }
        eval_ran += 1;

        let fw = &plan.wins[wi];
        let is_q = fw.kind == WIN_KIND_QUESTION;
        let hy_w = clean_sloppy_prompt(&fw.text);
        let Ok((wres, wtoks)) = cart_egb_hybrid_search_ex(
            cart,
            bm,
            None,
            &fw.text,
            &hy_w,
            dh,
            bh,
            qf,
            max_k,
            neural_always,
            Some(&ptf),
            true,
            is_q,
        ) else {
            continue;
        };
        if wres.model_mismatch {
            saw_model_mismatch = true;
        }
        total_bert_toks += wtoks;
        if wres.n > 0 && !wres.abstained {
            let ev = if wres.used_neural {
                (wres.scores[0] - 0.78 * wres.cos_bg_mean)
                    + if w_lex_ehcnt[wi] >= 2 { 0.12 } else { 0.0 }
                    + if is_q { 0.06 } else { 0.0 }
            } else {
                wres.scores[0] + if is_q { 1.5 } else { 0.0 }
            };
            if best_res.is_none() || ev > best_ev {
                best_res = Some(wres);
                best_ev = ev;
                best_wi = wi;
            }
            if bm.is_some()
                && (w_lex_cid[wi]
                    || w_lex_ehcnt[wi] >= 2
                    || (is_q && ev >= 0.18)
                    || ev >= 0.24)
            {
                break;
            }
        }
    }

    if let Some(res) = best_res {
        Ok((res, plan.wins[best_wi].text.clone()))
    } else {
        let out = EgbSearchRes {
            abstained: true,
            model_mismatch: saw_model_mismatch,
            mode_name: if saw_model_mismatch {
                "fastpath_model_mismatch"
            } else {
                match bm {
                    Some(m) if m.is_egb2() => "egb2_hybrid",
                    Some(_) => "egb1_hybrid",
                    None => "fastpath",
                }
            },
            stop_reason: if bm.is_some() && !saw_model_mismatch {
                "abstained_neural_below_ev_floor"
            } else {
                "abstained_below_noise_floor"
            },
            ..Default::default()
        };
        Ok((out, plan.wins[order[0]].text.clone()))
    }
}

// =========================================================================
// Dual-layer personal (`~/.dotengram/me.dotengram`) + project retrieval helpers
// =========================================================================

#[derive(Debug, Clone)]
pub struct DualHit {
    pub sym: String,
    pub text: String,
    pub score: f32,
    pub is_personal: bool,
}

pub fn same_canonical_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    a.canonicalize()
        .ok()
        .zip(b.canonicalize().ok())
        .is_some_and(|(ca, cb)| ca == cb)
}

/// Query `~/.dotengram/me.dotengram` when it exists and is distinct from `primary_cart_path`.
/// Handles MDL1 model mismatches gracefully (auto-recompiling `me.dotengram` when `allow_recompile`
/// is true, or loading a matching installed model / falling back to lexical search).
#[allow(clippy::too_many_arguments)]
pub fn search_personal_layer(
    primary_cart_path: &Path,
    bm: Option<&BertModel>,
    model_path: Option<&Path>,
    san_prompt: &str,
    qf: Option<&QueryFilter>,
    max_k: usize,
    elbow_ratio: f32,
    neural_always: bool,
    allow_recompile: bool,
) -> (bool, Vec<DualHit>) {
    let Some((me_j, me_c)) = resolve_personal_me() else {
        return (false, Vec::new());
    };
    if same_canonical_path(&me_c, primary_cart_path) {
        return (false, Vec::new());
    }
    let Ok(mut me_cart) = Cartridge::load_file(&me_c) else {
        return (false, Vec::new());
    };
    if me_cart.n_slots() == 0 {
        return (true, Vec::new());
    }

    let mut alt_bm: Option<BertModel> = None;
    if me_cart.has_model_meta && me_cart.k_dim > 0 {
        if let Some(active_bm) = bm {
            if !me_cart.matches_model(active_bm) {
                if allow_recompile && me_j.is_file() {
                    let lock_p = me_c
                        .parent()
                        .map(|p| p.join("personal.lock"))
                        .unwrap_or_else(|| me_c.with_extension("lock"));
                    let _lock = FileLock::open(&lock_p, true, false).ok();
                    if compile_jsonl_preserving_model(&me_j, &me_c, model_path).is_ok() {
                        if let Ok(reloaded) = Cartridge::load_file(&me_c) {
                            me_cart = reloaded;
                        }
                    }
                } else if let Some(mp) =
                    find_matching_installed_model(me_cart.model_magic, &me_cart.model_sha256)
                {
                    alt_bm = BertModel::load_file(&mp).ok();
                }
            }
        }
    }

    let eff_bm = alt_bm.as_ref().or(bm);
    let cap_k = max_k.clamp(1, 4);
    let Ok((mres, _)) = cart_search_long_prompt(
        &me_cart,
        eff_bm,
        None,
        san_prompt,
        0,
        0,
        qf,
        cap_k,
        neural_always,
    ) else {
        return (true, Vec::new());
    };
    if mres.n == 0 || mres.abstained {
        return (true, Vec::new());
    }

    let keep = if mres.used_neural {
        select_neural_hits_k(&mres, me_cart.n_slots(), elbow_ratio, cap_k)
    } else {
        select_elbow_k(
            &mres.scores[..mres.n],
            me_cart.noise.noise_floor,
            elbow_ratio,
            cap_k,
        )
    };

    let mut out = Vec::with_capacity(keep);
    for idx_i in 0..keep {
        let id = mres.ids[idx_i];
        if id < 0 || (id as usize) >= me_cart.n_slots() {
            continue;
        }
        let tp = me_cart.slot_text(id as usize);
        if tp.is_empty() {
            continue;
        }
        let (hsr, _) = sanitize_text(tp);
        if hsr.blocked {
            continue;
        }
        out.push(DualHit {
            sym: me_cart.slot_sym(id as usize).to_string(),
            text: tp.to_string(),
            score: mres.scores[idx_i],
            is_personal: true,
        });
    }
    (true, out)
}

/// Merge primary (project/mounted) hits with personal (`me.dotengram`) hits.
/// Deduplicates by text and exact key (project rules win on exact key match)
/// while enforcing `max_out` and the token budget `max_tokens`.
pub fn merge_dual_hits(
    primary: Vec<DualHit>,
    personal: Vec<DualHit>,
    max_out: usize,
    max_tokens: usize,
) -> (Vec<DualHit>, usize) {
    let mut merged: Vec<DualHit> = Vec::with_capacity(max_out.min(primary.len() + personal.len()));
    let mut tot_toks = 0usize;

    let mut try_push = |hit: DualHit| {
        if merged.len() >= max_out {
            return;
        }
        if merged
            .iter()
            .any(|m| m.text == hit.text || (!hit.sym.is_empty() && m.sym == hit.sym))
        {
            return;
        }
        let bt = est_tokens(&hit.text);
        if !merged.is_empty() && tot_toks + bt > max_tokens {
            return;
        }
        tot_toks += bt;
        merged.push(hit);
    };

    for h in primary {
        try_push(h);
    }
    for h in personal {
        try_push(h);
    }
    (merged, tot_toks)
}

// =========================================================================
// `dotengram enrich` (Standard, Adaptive/Multi-Hop, RBAC, Federated)
// =========================================================================

#[allow(clippy::too_many_arguments)]
pub fn cmd_enrich(
    cart_path: &Path,
    prompt: &str,
    dir_s: &str,
    br_s: &str,
    model_path: Option<&Path>,
    as_of_s: Option<&str>,
    scope_s: Option<&str>,
    wi_enabled: bool,
    wi_head_path: Option<&Path>,
    neural_always: bool,
) -> i32 {
    let t0 = now_ms();
    if prompt.len() >= crate::norm::MAX_PROMPT_BYTES {
        println!(
            "{}",
            serde_json::json!({"cmd":"enrich","blocked_sec":false,"error":"prompt_too_large","bytes":prompt.len(),"top3":[-1,-1,-1],"blocks":[]})
        );
        return 3;
    }
    let (sr, san) = sanitize_text(prompt);
    if sr.blocked {
        if wi_enabled {
            println!(
                "{}",
                serde_json::json!({
                    "cmd": "enrich", "blocked_sec": true, "reason": sr.reason, "category": sr.category,
                    "top3": [-1, -1, -1], "write_intent_score": 0.0, "write_intent_band": "ignore",
                    "write_intent_nudge": false, "write_intent_confirm": false, "write_intent_tokens": 0,
                    "nudge": null, "blocks": []
                })
            );
        } else {
            println!(
                "{}",
                serde_json::json!({"cmd":"enrich","blocked_sec":true,"reason":sr.reason,"category":sr.category,"top3":[-1,-1,-1],"blocks":[]})
            );
        }
        return 0;
    }

    let Some(qf) = QueryFilter::init(as_of_s, scope_s, true) else {
        eprintln!("enrich: invalid --as-of value");
        return 1;
    };
    let cart = match Cartridge::load_file(cart_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("enrich: failed to load {}: {}", cart_path.display(), e);
            return 1;
        }
    };
    let dh = if !dir_s.is_empty() && dir_s != "-" {
        fnv1a_64(dir_s.as_bytes())
    } else {
        0
    };
    let bh = if !br_s.is_empty() && br_s != "-" {
        fnv1a_64(br_s.as_bytes())
    } else {
        0
    };

    let loaded_bm = match model_path {
        Some(mp) => match BertModel::load_file(mp) {
            Ok(m) => Some(m),
            Err(e) => {
                eprintln!("enrich: {}", e);
                return 1;
            }
        },
        None => None,
    };

    let (hres, best_win) = match cart_search_long_prompt(
        &cart,
        loaded_bm.as_ref(),
        None,
        &san,
        dh,
        bh,
        Some(&qf),
        3,
        neural_always,
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("enrich: {}", e);
            return 1;
        }
    };
    let mode = hres.mode_name;
    let n_top = hres.n.min(3);
    let mut top3 = [-1i32; 3];
    top3[..n_top].copy_from_slice(&hres.ids[..n_top]);
    let mut top_score = if n_top > 0 { hres.scores[0] } else { 0.0 };
    let hy = clean_sloppy_prompt(if !best_win.is_empty() { &best_win } else { &san });

    let mut primary_hits: Vec<DualHit> = Vec::new();
    for (i, &id) in top3[..n_top].iter().enumerate() {
        if id >= 0 && (id as usize) < cart.n_slots() {
            let tp = cart.slot_text(id as usize);
            let (hsr, _) = sanitize_text(tp);
            if hsr.blocked || tp.is_empty() {
                continue;
            }
            let sc = if i == 0 {
                top_score
            } else {
                top_score * if i == 1 { 0.85 } else { 0.70 }
            };
            primary_hits.push(DualHit {
                sym: cart.slot_sym(id as usize).to_string(),
                text: tp.to_string(),
                score: sc,
                is_personal: false,
            });
        }
    }

    // Sibling *.dotengram (and legacy *.engram) auto-discovery inside `.dotengram/`
    let mut n_extra_loaded = 0usize;
    let mut n_extra_rejected = 0usize;
    if let (Some(parent), Some(base_name)) = (cart_path.parent(), cart_path.file_name()) {
        let is_dot_engram = parent.file_name().and_then(|s| s.to_str()) == Some(".dotengram");
        if is_dot_engram {
            if let Ok(rd) = std::fs::read_dir(parent) {
                let mut cands: Vec<std::path::PathBuf> = rd
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name() != Some(base_name)
                            && p.file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|n| {
                                    let low = n.to_ascii_lowercase();
                                    !n.starts_with('.')
                                        && (low.ends_with(".dotengram") || low.ends_with(".engram"))
                                })
                            && is_regular_nosymlink(p)
                    })
                    .collect();
                cands.sort();
                for fp in cands.into_iter().take(16) {
                    if n_extra_loaded >= 7 {
                        break;
                    }
                    let Ok(ec) = Cartridge::load_file(&fp) else {
                        n_extra_rejected += 1;
                        continue;
                    };
                    let elc = cart_score_lexical(&ec, &hy, dh, bh, Some(&qf), 3);
                    for c in elc.into_iter().take(3) {
                        let etp = ec.slot_text(c.idx as usize);
                        let (hsr, _) = sanitize_text(etp);
                        if hsr.blocked
                            || etp.is_empty()
                            || primary_hits.iter().any(|h| h.text == etp)
                        {
                            continue;
                        }
                        let hit = DualHit {
                            sym: ec.slot_sym(c.idx as usize).to_string(),
                            text: etp.to_string(),
                            score: c.score,
                            is_personal: false,
                        };
                        if primary_hits.len() < 3 {
                            primary_hits.push(hit);
                        } else if let Some((min_i, min_h)) = primary_hits
                            .iter()
                            .enumerate()
                            .min_by(|a, b| a.1.score.total_cmp(&b.1.score))
                        {
                            if c.score > min_h.score {
                                primary_hits[min_i] = hit;
                            }
                        }
                    }
                    primary_hits.sort_by(|a, b| b.score.total_cmp(&a.score));
                    if let Some(first) = primary_hits.first() {
                        if first.score > top_score {
                            top_score = first.score;
                        }
                    }
                    n_extra_loaded += 1;
                }
            }
        }
    }

    // Dual-layer `$HOME/.dotengram/me.dotengram` auto-stacking (neural/lexical parity + deduplication)
    let (me_stacked, personal_hits) = search_personal_layer(
        cart_path,
        loaded_bm.as_ref(),
        model_path,
        &san,
        Some(&qf),
        3,
        DEFAULT_ELBOW_RAT,
        neural_always,
        false,
    );
    if let Some(p0) = personal_hits.first() {
        if primary_hits.is_empty() && p0.score > top_score {
            top_score = p0.score;
        }
    }
    let (merged_hits, _) = merge_dual_hits(primary_hits, personal_hits, 5, MAX_TOKENS_HARD);
    let syms: Vec<&str> = merged_hits.iter().map(|h| h.sym.as_str()).collect();
    let blk_refs: Vec<&str> = merged_hits.iter().map(|h| h.text.as_str()).collect();
    let (conf_flags, _) = scan_conflict_badges_fast(&syms, &blk_refs);
    let br = if !blk_refs.is_empty() {
        sanitize_bundle(&blk_refs)
    } else {
        Default::default()
    };

    // Local telemetry `.dotengram/usage.bin`
    if !br.blocked && !merged_hits.is_empty() && cart_path.to_string_lossy().contains(".dotengram") {
        let upath = derive_usage_path(cart_path);
        let now_ep = now_epoch();
        for &id in &top3[..n_top] {
            if id >= 0 && (id as usize) < cart.n_slots() {
                let rh = usage_rule_hash(cart.slot_sym(id as usize), cart.slot_text(id as usize));
                let _ = usage_record_hit(&upath, rh, 1, now_ep);
            }
        }
    }

    let mut wir = WriteIntentResult::default();
    if wi_enabled && !br.blocked {
        let auto_wi = if wi_head_path.is_none() {
            model_path.and_then(find_sibling_wi_head)
        } else {
            None
        };
        let head = wi_head_path
            .or(auto_wi.as_deref())
            .and_then(WriteIntentHead::load_file);
        let wi_text = if !best_win.is_empty() {
            best_win.as_str()
        } else {
            san.as_str()
        };
        wir = write_intent_eval(
            wi_text,
            true,
            if hres.has_qvec {
                Some(&hres.qvec)
            } else {
                None
            },
            head.as_ref(),
        );
    }

    let ms = now_ms() - t0;
    let out_blocks: Vec<String> = if br.blocked {
        Vec::new()
    } else {
        blk_refs
            .iter()
            .enumerate()
            .map(|(i, &t)| {
                if conf_flags[i] {
                    format!("[\u{26A0}\u{FE0F} conflict] {}", t)
                } else {
                    t.to_string()
                }
            })
            .collect()
    };
    let out_refs: Vec<&str> = out_blocks.iter().map(|s| s.as_str()).collect();
    crate::activity::log_search(&out_refs, ms);
    let mut obj = serde_json::json!({
        "cmd": "enrich",
        "mode": mode,
        "me_engram_stacked": me_stacked,
        "extra_carts_loaded": n_extra_loaded,
        "extra_carts_rejected": n_extra_rejected,
        "blocked_sec": br.blocked,
        "top_score": (top_score * 1000.0).round() / 1000.0,
        "wall_ms": (ms * 1000.0).round() / 1000.0,
        "top3": top3,
        "blocks": out_blocks,
    });
    if hres.model_mismatch {
        obj.as_object_mut()
            .unwrap()
            .insert("model_mismatch".into(), true.into());
    }
    if wi_enabled {
        let wi_toks = if wir.band == WI_BAND_CLEAR {
            18
        } else if wir.band == WI_BAND_CONFIRM {
            11
        } else {
            0
        };
        let m = obj.as_object_mut().unwrap();
        m.insert(
            "write_intent_score".into(),
            serde_json::json!((wir.score * 1000.0).round() / 1000.0),
        );
        m.insert("write_intent_band".into(), wir.band_name.into());
        m.insert("write_intent_nudge".into(), (wir.nudge > 0).into());
        m.insert(
            "write_intent_confirm".into(),
            (wir.band == WI_BAND_CONFIRM).into(),
        );
        m.insert("write_intent_tokens".into(), wi_toks.into());
        m.insert(
            "nudge".into(),
            match wir.nudge_text {
                Some(t) if wir.nudge > 0 => t.into(),
                _ => serde_json::Value::Null,
            },
        );
    }
    println!("{}", obj);
    0
}

#[derive(Debug, Clone)]
struct MhNovelEntity {
    tok: String,
    is_cid: bool,
    hash: u64,
    idf: f32,
}

fn mh_is_stopword(w: &str) -> bool {
    if w.len() < 3 {
        return true;
    }
    const SW: &[&str] = &[
        "the", "and", "for", "with", "from", "that", "this", "these", "those", "our", "your",
        "their", "what", "which", "who", "when", "where", "why", "how", "does", "can", "could",
        "should", "would", "will", "not", "all", "any", "some", "into", "out", "over", "under",
        "about", "than", "then", "there", "here", "has", "have", "had", "using", "used", "use",
        "make", "get", "set", "new", "file", "code", "line", "must", "shall", "only", "always",
        "never", "strictly", "required", "rule", "policy", "protocol", "config", "setting",
        "value", "level", "rate", "ratio", "limit", "check", "gate", "guard", "default",
        "current", "active", "updated", "version", "module", "service", "system", "data",
        "prod", "staging", "requires", "depends", "delegates", "governed",
    ];
    SW.contains(&w)
}

fn mh_seen_add_text(seen: &mut std::collections::HashSet<u64>, txt: &str) {
    let b = txt.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        while i < b.len() && !(b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-') {
            i += 1;
        }
        let mut s = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-') {
            i += 1;
        }
        let mut e = i;
        while s < e && b[s] == b'-' {
            s += 1;
        }
        while e > s && b[e - 1] == b'-' {
            e -= 1;
        }
        if e <= s {
            continue;
        }
        let slice = &b[s..e.min(s + 47)];
        let mut low = Vec::with_capacity(slice.len());
        let mut und = Vec::with_capacity(slice.len());
        let mut hd = false;
        for &c in slice {
            let lc = c.to_ascii_lowercase();
            low.push(lc);
            if lc == b'-' {
                hd = true;
                und.push(b'_');
            } else {
                und.push(lc);
            }
        }
        seen.insert(fnv1a_64(&low));
        if hd {
            seen.insert(fnv1a_64(&und));
        }
    }
    let nt = norm_extract(txt);
    for t in nt {
        seen.insert(fnv1a_64(t.tok.as_bytes()));
    }
}

fn mh_extract_novel_candidates(
    txt: &str,
    seen: &std::collections::HashSet<u64>,
    cap: usize,
) -> Vec<MhNovelEntity> {
    let mut out: Vec<MhNovelEntity> = Vec::with_capacity(cap.min(32));
    let b = txt.as_bytes();
    let mut i = 0usize;
    while i < b.len() && out.len() < cap {
        while i < b.len() && !(b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-') {
            i += 1;
        }
        let mut s = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-') {
            i += 1;
        }
        let mut e = i;
        while s < e && b[s] == b'-' {
            s += 1;
        }
        while e > s && b[e - 1] == b'-' {
            e -= 1;
        }
        if e <= s {
            continue;
        }
        let slice = &b[s..e.min(s + 47)];
        let tok: String = slice
            .iter()
            .map(|&c| {
                let lc = c.to_ascii_lowercase();
                if lc == b'-' { '_' } else { lc as char }
            })
            .collect();
        if mh_is_stopword(&tok) {
            continue;
        }
        let hv = fnv1a_64(tok.as_bytes());
        if seen.contains(&hv) || out.iter().any(|x| x.hash == hv) {
            continue;
        }
        let is_cid = is_cid_token(tok.as_bytes());
        out.push(MhNovelEntity {
            tok,
            is_cid,
            hash: hv,
            idf: 0.0,
        });
    }
    let nt = norm_extract(txt);
    for t in nt {
        if out.len() >= cap {
            break;
        }
        if t.tok.len() < 4 || t.tok.len() >= 47 {
            continue;
        }
        let hv = fnv1a_64(t.tok.as_bytes());
        if seen.contains(&hv) || out.iter().any(|x| x.hash == hv) {
            continue;
        }
        out.push(MhNovelEntity {
            tok: t.tok,
            is_cid: true,
            hash: hv,
            idf: 0.0,
        });
    }
    out
}

fn mh_score_unvisited(
    c: &Cartridge,
    cands: &[MhNovelEntity],
    dh: u64,
    bh: u64,
    qf: Option<&QueryFilter>,
    visited: &std::collections::HashSet<usize>,
    top_k: usize,
) -> Vec<CandScore> {
    if c.n_slots() == 0 || c.hdr.n_vocab == 0 || cands.is_empty() || top_k == 0 {
        return Vec::new();
    }
    let inv_avgdl = 1.0f32 / c.hdr.avg_dl.max(1.0);
    let mut scores: std::collections::HashMap<usize, f32> = std::collections::HashMap::new();
    for ne in cands {
        let Some(tm) = c.find_term(ne.tok.as_bytes()) else {
            continue;
        };
        if tm.post_off + tm.post_cnt > c.hdr.n_postings {
            continue;
        }
        let qw = if ne.is_cid { 2.8f32 } else { 1.4f32 };
        let df_mult = adaptive_df_sharp_mult(tm.post_cnt, c.hdr.n_slots, tm.idf, c.hdr.oov_idf);
        for pi in 0..tm.post_cnt {
            let po = c.posting(tm.post_off + pi);
            let si = po.slot_idx as usize;
            if si >= c.n_slots() || visited.contains(&si) || !c.slot_is_eligible(si, dh, bh, qf) {
                continue;
            }
            let dl = c.slot_meta(si).dl;
            let denom = 1.2 * (0.25 + 0.75 * dl * inv_avgdl);
            let tf = po.tf;
            let contrib = tm.idf * df_mult * (tf * 2.2) / (tf + denom) * qw;
            let val = if tm.is_concept != 0 { 0.85 * contrib } else { contrib };
            *scores.entry(si).or_insert(0.0) += val;
        }
    }
    // Exact CID symbol tie-break bonus (+4.0)
    for (&si, sc) in scores.iter_mut() {
        if *sc <= 0.0 {
            continue;
        }
        let sym = c.slot_sym_bytes(si);
        if sym.len() >= 4 {
            for ne in cands {
                if ne.is_cid
                    && sym.len() == ne.tok.len()
                    && sym
                        .iter()
                        .zip(ne.tok.as_bytes().iter())
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
                {
                    *sc += 4.0;
                    break;
                }
            }
        }
    }
    let mut ranked: Vec<CandScore> = scores
        .into_iter()
        .filter(|&(_, sc)| sc > 0.0)
        .map(|(si, sc)| CandScore {
            idx: si as i32,
            score: sc,
            cal_s1: sc,
            ..Default::default()
        })
        .collect();
    ranked.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.idx.cmp(&b.idx)));
    ranked.truncate(top_k);
    ranked
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_enrich_adaptive(
    cart_path: &Path,
    org_opt: Option<&Path>,
    org_pk_opt: Option<&Path>,
    prompt: &str,
    dir_s: &str,
    br_s: &str,
    as_of_s: Option<&str>,
    scope_s: Option<&str>,
    hops_mode: i32,
    max_hops: usize,
    max_tokens: usize,
    top_k_mode: i32,
    elbow_ratio: f32,
    wi_enabled: bool,
    wi_head_path: Option<&Path>,
    model_path: Option<&Path>,
    neural_always: bool,
) -> i32 {
    let t0 = now_ms();
    let _ = (org_opt, org_pk_opt);
    let (sr, san) = sanitize_text(prompt);
    if sr.blocked {
        println!(
            "{}",
            serde_json::json!({"cmd":"enrich","adaptive":true,"blocked_sec":true,"reason":sr.reason,"blocks":[]})
        );
        return 0;
    }
    let Some(qf) = QueryFilter::init(as_of_s, scope_s, true) else {
        eprintln!("enrich: invalid --as-of");
        return 1;
    };
    let cart = match Cartridge::load_file(cart_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("enrich: {}", e);
            return 1;
        }
    };
    let dh = if !dir_s.is_empty() && dir_s != "-" {
        fnv1a_64(dir_s.as_bytes())
    } else {
        0
    };
    let bh = if !br_s.is_empty() && br_s != "-" {
        fnv1a_64(br_s.as_bytes())
    } else {
        0
    };
    let max_k = if top_k_mode <= 0 {
        ADAPTIVE_MAX_K
    } else {
        (top_k_mode as usize).clamp(1, ADAPTIVE_MAX_K)
    };
    let max_toks = max_tokens.clamp(64, MAX_TOKENS_HARD);

    let loaded_bm = match model_path {
        Some(mp) => match BertModel::load_file(mp) {
            Ok(m) => Some(m),
            Err(e) => {
                eprintln!("enrich: {}", e);
                return 1;
            }
        },
        None => None,
    };

    let (hres, best_win) = match cart_search_long_prompt(
        &cart,
        loaded_bm.as_ref(),
        None,
        &san,
        dh,
        bh,
        Some(&qf),
        max_k,
        neural_always,
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("enrich: {}", e);
            return 1;
        }
    };

    let keep1 = if hres.n == 0 {
        0
    } else if top_k_mode > 0 {
        hres.n.min(max_k)
    } else if hres.used_neural {
        select_neural_hits_k(&hres, cart.n_slots(), elbow_ratio, ADAPTIVE_MAX_K)
    } else {
        select_elbow_k(
            &hres.scores[..hres.n],
            cart.noise.noise_floor,
            elbow_ratio,
            ADAPTIVE_MAX_K,
        )
    };

    let mut out_slots: Vec<usize> = Vec::new();
    let mut tot_toks = 0usize;
    for &id in &hres.ids[..keep1] {
        if id < 0 || (id as usize) >= cart.n_slots() {
            continue;
        }
        let tp = cart.slot_text(id as usize);
        let (hsr, _) = sanitize_text(tp);
        if hsr.blocked {
            continue;
        }
        let bt = est_tokens(tp);
        if !out_slots.is_empty() && tot_toks + bt > max_toks {
            break;
        }
        out_slots.push(id as usize);
        tot_toks += bt;
    }

    // Surprise-gated adaptive multi-hop expansion (cycle-safe + mid-chain security!)
    let mut hops_executed = 1usize;
    let mut mh_stop_reason: &'static str = if out_slots.is_empty() {
        hres.stop_reason
    } else if hops_mode == 1 || max_hops <= 1 {
        "single_hop_mode"
    } else {
        "no_novel_entities"
    };
    let hop_limit = if hops_mode == 0 {
        max_hops.clamp(1, MAX_HOPS_HARD)
    } else {
        (hops_mode as usize).clamp(1, MAX_HOPS_HARD)
    };
    if hop_limit > 1 && !out_slots.is_empty() {
        let mut visited: std::collections::HashSet<usize> = out_slots.iter().copied().collect();
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::with_capacity(128);
        mh_seen_add_text(&mut seen, &san);

        let mut frontier_start = 0usize;
        let mut frontier_end = out_slots.len();
        let surprise_idf_min = (cart.hdr.oov_idf * 0.45).max(1.2);
        let max_bridge_df = (cart.hdr.n_slots / 15).clamp(6, 12);
        let nfloor = cart.noise.noise_floor;
        let mut ineligible_midchain_skipped = 0usize;

        for hop in 2..=hop_limit {
            if out_slots.len() >= MULTIHOP_MAX_OUT || frontier_start >= frontier_end {
                break;
            }
            if tot_toks >= max_toks {
                mh_stop_reason = "token_ceiling";
                break;
            }
            let mut cands: Vec<MhNovelEntity> = Vec::with_capacity(48);
            let mut saw_cycle_ptr = false;
            for &fsi in &out_slots[frontier_start..frontier_end] {
                let ftxt = cart.slot_text(fsi);
                let tmp = mh_extract_novel_candidates(ftxt, &seen, 32);
                for mut ne in tmp {
                    if cands.len() >= 48 {
                        break;
                    }
                    let Some(tm) = cart.find_term(ne.tok.as_bytes()) else {
                        continue;
                    };
                    if tm.post_cnt < 2 || tm.post_cnt > max_bridge_df {
                        continue;
                    }
                    if !ne.is_cid && (tm.post_cnt > 4 || tm.idf < surprise_idf_min) {
                        continue;
                    }
                    let mut has_unvisited = false;
                    let mut has_visited_other = false;
                    if tm.post_off + tm.post_cnt <= cart.hdr.n_postings {
                        for pi in 0..tm.post_cnt {
                            let si = cart.posting(tm.post_off + pi).slot_idx as usize;
                            if si == fsi || si >= cart.n_slots() {
                                continue;
                            }
                            if !cart.slot_is_eligible(si, dh, bh, Some(&qf)) {
                                ineligible_midchain_skipped += 1;
                                continue;
                            }
                            if visited.contains(&si) {
                                has_visited_other = true;
                            } else {
                                has_unvisited = true;
                            }
                        }
                    }
                    if has_visited_other && !has_unvisited {
                        saw_cycle_ptr = true;
                        continue;
                    }
                    if !has_unvisited {
                        continue;
                    }
                    ne.idf = tm.idf;
                    if !cands.iter().any(|c| c.hash == ne.hash) {
                        cands.push(ne);
                    }
                }
                mh_seen_add_text(&mut seen, ftxt);
            }
            if cands.is_empty() {
                mh_stop_reason = if saw_cycle_ptr {
                    "cycle_detected"
                } else if ineligible_midchain_skipped > 0 {
                    "blocked_temporal_or_scope_midchain"
                } else {
                    "no_novel_entities"
                };
                break;
            }
            cands.sort_by(|a, b| {
                b.is_cid
                    .cmp(&a.is_cid)
                    .then_with(|| b.idf.total_cmp(&a.idf))
            });
            cands.truncate(6);

            let nxt = mh_score_unvisited(&cart, &cands, dh, bh, Some(&qf), &visited, 4);
            if nxt.is_empty() {
                mh_stop_reason = if saw_cycle_ptr {
                    "cycle_detected"
                } else {
                    "no_unvisited_target"
                };
                break;
            }

            let mut picked: Option<usize> = None;
            for ck in 0..nxt.len() {
                let c_sc = nxt[ck].score;
                let c_nxt = if ck + 1 < nxt.len() {
                    nxt[ck + 1].score
                } else {
                    0.0
                };
                let hop_floor = nfloor.max(1.5);
                let hop_rel = if c_sc > 1e-6 {
                    (c_sc - c_nxt) / c_sc
                } else {
                    0.0
                };
                if !(c_sc >= hop_floor
                    && (c_sc >= 2.2 || hop_rel >= 0.15 || c_sc >= 2.2 * hop_floor))
                {
                    if picked.is_none() {
                        mh_stop_reason = "low_confidence_margin";
                    }
                    break;
                }
                let csi = nxt[ck].idx as usize;
                let ctp = cart.slot_text(csi);
                let (hsr, _) = sanitize_text(ctp);
                if hsr.blocked {
                    visited.insert(csi);
                    mh_stop_reason = "blocked_sec_midchain";
                    continue;
                }
                picked = Some(csi);
                break;
            }
            let Some(psi) = picked else {
                break;
            };
            let tp = cart.slot_text(psi);
            let bt = est_tokens(tp);
            if tot_toks + bt > max_toks {
                mh_stop_reason = "token_ceiling";
                break;
            }
            frontier_start = out_slots.len();
            out_slots.push(psi);
            visited.insert(psi);
            tot_toks += bt;
            frontier_end = out_slots.len();
            hops_executed = hop;
            mh_stop_reason = if hop == hop_limit {
                "max_hops_reached"
            } else {
                "chain_complete"
            };
        }
    }

    let primary_hits: Vec<DualHit> = out_slots
        .iter()
        .enumerate()
        .map(|(i, &s)| DualHit {
            sym: cart.slot_sym(s).to_string(),
            text: cart.slot_text(s).to_string(),
            score: if i < hres.n { hres.scores[i] } else { 0.0 },
            is_personal: false,
        })
        .collect();
    let (me_stacked, personal_hits) = search_personal_layer(
        cart_path,
        loaded_bm.as_ref(),
        model_path,
        &san,
        Some(&qf),
        max_k.min(4),
        elbow_ratio,
        neural_always,
        false,
    );
    let (merged_hits, merged_toks) =
        merge_dual_hits(primary_hits, personal_hits, MULTIHOP_MAX_OUT, max_toks);
    tot_toks = merged_toks;

    let syms: Vec<&str> = merged_hits.iter().map(|h| h.sym.as_str()).collect();
    let txts: Vec<&str> = merged_hits.iter().map(|h| h.text.as_str()).collect();
    let (conf_flags, _) = scan_conflict_badges_fast(&syms, &txts);
    let br = if !txts.is_empty() {
        sanitize_bundle(&txts)
    } else {
        Default::default()
    };

    let mut wir = WriteIntentResult::default();
    if wi_enabled && !br.blocked {
        let auto_wi = if wi_head_path.is_none() {
            model_path.and_then(find_sibling_wi_head)
        } else {
            None
        };
        let head = wi_head_path
            .or(auto_wi.as_deref())
            .and_then(WriteIntentHead::load_file);
        let wi_text = if !best_win.is_empty() {
            best_win.as_str()
        } else {
            san.as_str()
        };
        wir = write_intent_eval(
            wi_text,
            true,
            if hres.has_qvec {
                Some(&hres.qvec)
            } else {
                None
            },
            head.as_ref(),
        );
    }

    let formatted: Vec<String> = if br.blocked {
        Vec::new()
    } else {
        txts.iter()
            .enumerate()
            .map(|(i, &t)| {
                if conf_flags[i] {
                    format!("[\u{26A0}\u{FE0F} conflict] {}", t)
                } else {
                    t.to_string()
                }
            })
            .collect()
    };

    if !br.blocked {
        crate::activity::log_search(&txts, now_ms() - t0);
    }
    let mut obj = serde_json::json!({
        "cmd": "enrich",
        "mode": hres.mode_name,
        "adaptive": true,
        "me_engram_stacked": me_stacked,
        "blocked_sec": br.blocked,
        "abstained": formatted.is_empty(),
        "stop_reason": if hop_limit > 1 && !out_slots.is_empty() { mh_stop_reason } else if !formatted.is_empty() { "ok" } else { hres.stop_reason },
        "k_selected": formatted.len(),
        "hops_executed": hops_executed,
        "est_tokens": tot_toks,
        "wall_ms": now_ms() - t0,
        "blocks": formatted,
    });
    if hres.model_mismatch {
        obj.as_object_mut()
            .unwrap()
            .insert("model_mismatch".into(), true.into());
    }
    if wi_enabled {
        let m = obj.as_object_mut().unwrap();
        m.insert("write_intent_score".into(), wir.score.into());
        m.insert("write_intent_band".into(), wir.band_name.into());
        m.insert("write_intent_nudge".into(), (wir.nudge > 0).into());
    }
    println!("{}", obj);
    0
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_enrich_rbac(
    org_path: &Path,
    org_pk_opt: Option<&Path>,
    repo_path: &Path,
    prompt: &str,
    dir_s: &str,
    br_s: &str,
    as_of_s: Option<&str>,
    scope_s: Option<&str>,
    wi_enabled: bool,
) -> i32 {
    let t0 = now_ms();
    let (sr, san) = sanitize_text(prompt);
    if sr.blocked {
        println!(
            "{}",
            serde_json::json!({"cmd":"enrich","mode":"rbac","blocked_sec":true,"reason":sr.reason,"blocks":[]})
        );
        return 0;
    }
    let Some(qf) = QueryFilter::init(as_of_s, scope_s, true) else {
        return 1;
    };
    let org_c = match Cartridge::load_file(org_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("enrich rbac: load org: {}", e);
            return 1;
        }
    };
    if let Some(pkp) = org_pk_opt {
        let sp = Path::new(&format!("{}.sig", org_path.display())).to_path_buf();
        let valid = match (
            ed25519_read_hex_file(pkp, 32),
            ed25519_read_hex_file(&sp, 64),
        ) {
            (Some(pkv), Some(sv)) => {
                let pk: [u8; 32] = pkv.try_into().unwrap();
                let sig: [u8; 64] = sv.try_into().unwrap();
                ed25519_verify(&pk, org_c.raw_bytes(), &sig)
            }
            _ => false,
        };
        if !valid {
            println!(
                "{}",
                serde_json::json!({"cmd":"enrich","mode":"rbac","ok":false,"error":"org_ed25519_invalid","blocks":[]})
            );
            return 2;
        }
    }
    let repo_c = match Cartridge::load_file(repo_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("enrich rbac: load repo: {}", e);
            return 1;
        }
    };
    let dh = if !dir_s.is_empty() && dir_s != "-" {
        fnv1a_64(dir_s.as_bytes())
    } else {
        0
    };
    let bh = if !br_s.is_empty() && br_s != "-" {
        fnv1a_64(br_s.as_bytes())
    } else {
        0
    };
    let hy = clean_sloppy_prompt(&san);
    let org_hits = cart_score_lexical(&org_c, &hy, dh, bh, Some(&qf), 3);
    let repo_hits = cart_score_lexical(&repo_c, &hy, dh, bh, Some(&qf), 6);

    let mut out_blocks: Vec<String> = Vec::new();
    let mut org_pairs: Vec<(&str, &str)> = Vec::new();
    for c in &org_hits {
        let sym = org_c.slot_sym(c.idx as usize);
        let txt = org_c.slot_text(c.idx as usize);
        org_pairs.push((sym, txt));
        out_blocks.push(txt.to_string());
    }
    let mut blocked_overrides = 0usize;
    for c in &repo_hits {
        if out_blocks.len() >= 3 {
            break;
        }
        let rsym = repo_c.slot_sym(c.idx as usize);
        let rtxt = repo_c.slot_text(c.idx as usize);
        let conflicts = org_pairs
            .iter()
            .any(|&(os, ot)| rbac_repo_conflicts_org(os, ot, rsym, rtxt));
        if conflicts {
            blocked_overrides += 1;
            continue;
        }
        out_blocks.push(rtxt.to_string());
    }
    let refs: Vec<&str> = out_blocks.iter().map(|s| s.as_str()).collect();
    let br = sanitize_bundle(&refs);
    if !br.blocked {
        crate::activity::log_search(&refs, now_ms() - t0);
    }
    let _ = wi_enabled;
    println!(
        "{}",
        serde_json::json!({
            "cmd": "enrich",
            "mode": "rbac_org_repo",
            "org_sig_verified": true,
            "blocked_sec": br.blocked,
            "org_blocks": org_pairs.len(),
            "blocked_repo_overrides": blocked_overrides,
            "rbac_blocked_repo_overrides": blocked_overrides,
            "wall_ms": now_ms() - t0,
            "blocks": if br.blocked { Vec::<String>::new() } else { out_blocks },
        })
    );
    0
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_enrich_federated(
    carts_csv: &str,
    org_opt: Option<&Path>,
    org_pk_opt: Option<&Path>,
    prompt: &str,
    dir_s: &str,
    br_s: &str,
    as_of_s: Option<&str>,
    scope_s: Option<&str>,
    wi_enabled: bool,
) -> i32 {
    let t0 = now_ms();
    let _ = (org_opt, org_pk_opt, wi_enabled);
    let (sr, san) = sanitize_text(prompt);
    if sr.blocked {
        println!(
            "{}",
            serde_json::json!({"cmd":"enrich","mode":"federated","blocked_sec":true,"blocks":[]})
        );
        return 0;
    }
    let Some(qf) = QueryFilter::init(as_of_s, scope_s, true) else {
        return 1;
    };
    let dh = if !dir_s.is_empty() && dir_s != "-" {
        fnv1a_64(dir_s.as_bytes())
    } else {
        0
    };
    let bh = if !br_s.is_empty() && br_s != "-" {
        fnv1a_64(br_s.as_bytes())
    } else {
        0
    };
    let hy = clean_sloppy_prompt(&san);
    let mut all: Vec<(f32, String)> = Vec::new();
    let mut loaded = 0usize;
    for cp in carts_csv.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if let Ok(c) = Cartridge::load_file(Path::new(cp)) {
            loaded += 1;
            for h in cart_score_lexical(&c, &hy, dh, bh, Some(&qf), 3) {
                all.push((h.score, c.slot_text(h.idx as usize).to_string()));
            }
        }
    }
    all.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut blocks: Vec<String> = Vec::new();
    for (_, t) in all {
        if !blocks.contains(&t) {
            blocks.push(t);
            if blocks.len() >= 3 {
                break;
            }
        }
    }
    let refs: Vec<&str> = blocks.iter().map(|s| s.as_str()).collect();
    let br = sanitize_bundle(&refs);
    if !br.blocked {
        crate::activity::log_search(&refs, now_ms() - t0);
    }
    println!(
        "{}",
        serde_json::json!({
            "cmd": "enrich",
            "mode": "federated",
            "carts_loaded": loaded,
            "blocked_sec": br.blocked,
            "wall_ms": now_ms() - t0,
            "blocks": if br.blocked { Vec::<String>::new() } else { blocks },
        })
    );
    0
}
