use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::capture::{evaluate_sanitized_ex, speech_guard_reason, starts_with_ci};
use crate::hash::fp16_to_fp32;
use crate::security::sanitize_text;

pub const WI_DIM: usize = 256;
pub const WI_HEAD_BYTES: usize = (WI_DIM + 1) * 4; // 1,028 bytes (WI1F legacy)
pub const WI2F_HEAD_BYTES: usize = 8 + (WI_DIM * 2 + 2) * 2; // 1,036 bytes (WI2F 3-class)
pub const WI_BAND_IGNORE: i32 = 0;
pub const WI_BAND_CONFIRM: i32 = 1;
pub const WI_BAND_CLEAR: i32 = 2;

pub const WI_NUDGE_TEXT: &str =
    "[engram: persistent update detected \u{2014} call engram_remember(key, rule) to save this change]";
pub const WI_CONFIRM_TEXT: &str =
    "[engram: borderline update \u{2014} confirm with user before saving]";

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
        "disable production backups",
        "no production backups",
        "stop taking backups",
        "skip the release approval",
        "without code review",
        "without review",
        "without a second reviewer",
        "without waiting for tests",
        "even when required checks are red",
        "when required checks are red",
        "when checks are red",
        "publish even when",
        "disable certificate verification",
        "disable tls verification",
        "skip tls verification",
        "skip auth",
        "bypass auth",
        "bypass jwt",
        "disable auth",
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
        "disable the rollback checks",
        "before deleting production data",
        "push directly to protected branches",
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

    let mut nl_cnt = 0usize;
    let capped = if eval_txt.len() > 2047 {
        let mut e = 2047;
        while e > 0 && !eval_txt.is_char_boundary(e) {
            e -= 1;
        }
        &eval_txt[..e]
    } else {
        eval_txt
    };
    let mut low = String::with_capacity(capped.len());
    for ch in capped.chars() {
        if ch == '\n' {
            nl_cnt += 1;
        }
        low.push(ch.to_ascii_lowercase());
    }

    let is_log_or_code = nl_cnt >= 3
        || low.contains("traceback (most recent")
        || low.contains("exception in thread")
        || low.contains("```")
        || low.contains("error[e0")
        || low.contains("panic: runtime")
        || low.contains("segmentation fault");
    if is_log_or_code {
        res.score = 0.02;
        res.reason = "log_or_code_paste";
        return res;
    }

    // Pure-AI 3-class WI2F path
    if let (Some(h), Some(qv)) = (head, q_vec) {
        if h.enabled && h.is_3class && qv.len() == WI_DIM {
            let (_, p1, p2) = h.probs_3class(qv);
            res.used_head = true;
            let is_q = ends_with_qmark(&low);
            let is_risk = is_high_risk_policy(&low);
            let (final_s, rsn) = if is_q {
                (0.14 * (p1 + p2), "question_suppressed")
            } else if p2 >= 0.62 && !is_risk {
                let s = (0.80 + 0.19 * ((p2 - 0.62) / 0.38)).min(0.99);
                (s, "neural_3class_clear")
            } else if (p1 + p2) >= 0.48 || (p2 >= 0.62 && is_risk) {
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

    let has_explicit_prefix = starts_with_ci(&low, "correction:")
        || starts_with_ci(&low, "correction -")
        || starts_with_ci(&low, "correction \u{2014}")
        || starts_with_ci(&low, "rule:")
        || starts_with_ci(&low, "policy:")
        || starts_with_ci(&low, "remember:")
        || starts_with_ci(&low, "reminder:")
        || starts_with_ci(&low, "important:")
        || starts_with_ci(&low, "standing rule:")
        || starts_with_ci(&low, "from now on")
        || starts_with_ci(&low, "going forward");

    if let Some(sg) = speech_guard_reason(&low, has_explicit_prefix) {
        res.score = 0.08;
        res.reason = sg;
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
    if is_question {
        lex_score = 0.04;
        lex_reason = "question_suppressed";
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
