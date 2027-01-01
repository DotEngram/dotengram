//! Universal Bio / Legal / Finance / Math Symbol & Unit Normalizer,
//! UTF-8 Canonical Folder, Explicit Structured-ID Extractor,
//! Long-Prompt Needle-in-a-Haystack Windowing, and Sloppy Stack-Trace Cleaner
//! (100% parity with `engram_norm.h` + `engram_clean_sloppy_prompt`).

pub const NORM_MAX_TOKS: usize = 64;
pub const NORM_TOK_CAP: usize = 48;
pub const MAX_EXPLICIT_IDS: usize = 8;
pub const MAX_PROMPT_BYTES: usize = 32768;
pub const FOCUS_LONG_THRESHOLD: usize = 280;
pub const FOCUS_MAX_WINS: usize = 8;
pub const FOCUS_WIN_CAP: usize = 384;
pub const PROMPT_TF_SLOTS: usize = 512;

pub const WIN_KIND_FULL: u8 = 0;
pub const WIN_KIND_UNWRAPPED: u8 = 1;
pub const WIN_KIND_QUESTION: u8 = 2;
pub const WIN_KIND_TAIL: u8 = 3;
pub const WIN_KIND_HEAD: u8 = 4;
pub const WIN_KIND_SLIDE: u8 = 5;

#[derive(Debug, Clone)]
pub struct NormTok {
    pub tok: String,
    pub weight: f32,
    pub is_single: bool,
}

#[derive(Debug, Clone)]
pub struct ExplicitId {
    pub prefix: String,
    pub digits: String,
    pub joined: String,
}

#[inline]
fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

#[inline]
fn bound_before(s: &[u8], pos: usize) -> bool {
    pos == 0 || !is_alnum(s[pos - 1])
}

#[inline]
fn bound_after(s: &[u8], pos: usize) -> bool {
    pos >= s.len() || !is_alnum(s[pos])
}

#[inline]
fn ci_prefix(s: &[u8], lit: &[u8]) -> bool {
    if s.len() < lit.len() {
        return false;
    }
    for i in 0..lit.len() {
        if !s[i].eq_ignore_ascii_case(&lit[i]) {
            return false;
        }
    }
    true
}

fn push_tok(arr: &mut Vec<NormTok>, s: &str, w: f32, is_single: bool) {
    if s.is_empty() || s.len() >= NORM_TOK_CAP {
        return;
    }
    if let Some(existing) = arr.iter_mut().find(|t| t.tok == s) {
        if w > existing.weight {
            existing.weight = w;
        }
        return;
    }
    if arr.len() < NORM_MAX_TOKS {
        arr.push(NormTok {
            tok: s.to_string(),
            weight: w,
            is_single,
        });
    }
}

fn fmt_num(s: &[u8], strip_frac_zeros: bool) -> String {
    let mut out = String::with_capacity(s.len().min(32));
    let mut has_dot = false;
    for &c in s {
        if out.len() >= 31 {
            break;
        }
        if c == b',' {
            continue;
        } else if c == b'.' {
            if !has_dot {
                out.push('_');
                has_dot = true;
            }
        } else if c.is_ascii_digit() {
            out.push(c as char);
        }
    }
    if strip_frac_zeros && has_dot {
        while out.len() > 1 && out.ends_with('0') {
            out.pop();
        }
        if out.len() > 1 && out.ends_with('_') {
            out.pop();
        }
    }
    out
}

fn parse_ref(s: &[u8], pos: usize) -> Option<(String, usize)> {
    let len = s.len();
    let mut i = pos;
    while i < len && matches!(s[i], b' ' | b'\t' | b'~' | b'#' | b':') {
        i += 1;
    }
    if i + 3 <= len && (ci_prefix(&s[i..], b"no.") || ci_prefix(&s[i..], b"no ")) {
        i += 3;
        while i < len && matches!(s[i], b' ' | b'\t') {
            i += 1;
        }
    }
    let mut open_p = false;
    if i < len && s[i] == b'(' {
        open_p = true;
        i += 1;
    }
    if i >= len || !s[i].is_ascii_digit() {
        return None;
    }
    let mut out = String::new();
    while i < len && s[i].is_ascii_digit() && out.len() < 31 {
        out.push(s[i] as char);
        i += 1;
    }
    while i + 1 < len && s[i] == b'.' && s[i + 1].is_ascii_digit() && out.len() + 2 < 32 {
        out.push('_');
        i += 1;
        while i < len && s[i].is_ascii_digit() && out.len() < 31 {
            out.push(s[i] as char);
            i += 1;
        }
    }
    let save = i;
    if i < len && s[i] == b' ' && i + 2 < len && s[i + 1] == b'(' && s[i + 2].is_ascii_alphabetic()
    {
        i += 1;
    }
    if i + 2 < len && s[i] == b'(' && s[i + 1].is_ascii_alphabetic() && s[i + 2] == b')' {
        if out.len() + 2 < 32 {
            out.push('_');
            out.push(s[i + 1].to_ascii_lowercase() as char);
        }
        i += 3;
    } else if i < len
        && s[i].is_ascii_alphabetic()
        && (i + 1 == len || !s[i + 1].is_ascii_alphabetic())
    {
        if out.len() + 2 < 32 {
            out.push('_');
            out.push(s[i].to_ascii_lowercase() as char);
        }
        i += 1;
    } else {
        i = save;
    }
    if open_p && i < len && s[i] == b')' {
        i += 1;
    }
    if out.is_empty() {
        None
    } else {
        Some((out, i))
    }
}

fn match_si_unit(s: &[u8], pos: usize, has_leading_num: bool) -> Option<(&'static str, usize)> {
    let len = s.len();
    if pos >= len {
        return None;
    }
    let rem = len - pos;
    let u = &s[pos..];

    let (pfx_len, pfx_kind) = if rem >= 2
        && ((u[0] == 0xC2 && u[1] == 0xB5) || (u[0] == 0xCE && u[1] == 0xBC))
    {
        (2usize, b'u')
    } else if matches!(u[0], b'u' | b'm' | b'n' | b'p' | b'f' | b'k' | b'M' | b'G') {
        (1usize, u[0])
    } else {
        (0usize, 0u8)
    };

    if pfx_len > 0 && pos + pfx_len < len {
        let b = &s[pos + pfx_len..];
        let brem = b.len();
        if brem >= 4
            && b[0] == b'g'
            && b[1] == b'/'
            && b[2] == b'm'
            && matches!(b[3], b'L' | b'l')
            && bound_after(s, pos + pfx_len + 4)
        {
            let name = match pfx_kind {
                b'u' => Some("ug_ml"),
                b'm' => Some("mg_ml"),
                b'n' => Some("ng_ml"),
                b'p' => Some("pg_ml"),
                _ => None,
            };
            if let Some(nm) = name {
                return Some((nm, pfx_len + 4));
            }
        }
        if brem >= 3 && &b[..3] == b"mol" && bound_after(s, pos + pfx_len + 3) {
            let name = match pfx_kind {
                b'u' => Some("umol"),
                b'm' => Some("mmol"),
                b'n' => Some("nmol"),
                b'p' => Some("pmol"),
                _ => None,
            };
            if let Some(nm) = name {
                return Some((nm, pfx_len + 3));
            }
        }
        if brem >= 2 && &b[..2] == b"Hz" && bound_after(s, pos + pfx_len + 2) {
            let name = match pfx_kind {
                b'k' => Some("khz"),
                b'M' => Some("mhz"),
                b'G' => Some("ghz"),
                _ => None,
            };
            if let Some(nm) = name {
                return Some((nm, pfx_len + 2));
            }
        }
        if brem >= 2 && &b[..2] == b"Pa" && bound_after(s, pos + pfx_len + 2) {
            let name = match pfx_kind {
                b'k' => Some("kpa"),
                b'M' => Some("mpa"),
                _ => None,
            };
            if let Some(nm) = name {
                return Some((nm, pfx_len + 2));
            }
        }
        if pfx_kind == b'k' && brem >= 2 && &b[..2] == b"Da" && bound_after(s, pos + pfx_len + 2) {
            return Some(("kda", pfx_len + 2));
        }
        if brem >= 1 && bound_after(s, pos + pfx_len + 1) {
            let c = b[0];
            let res = match pfx_kind {
                b'u' => match c {
                    b'M' => Some("um"),
                    b'g' => Some("ug"),
                    b'L' | b'l' => Some("ul"),
                    b'm' => Some("umeter"),
                    b's' if has_leading_num || pfx_len == 2 => Some("us"),
                    b'W' => Some("uw"),
                    _ => None,
                },
                b'm' => match c {
                    b'M' => Some("mm"),
                    b'g' => Some("mg"),
                    b'L' | b'l' => Some("ml"),
                    b'm' if has_leading_num => Some("mmeter"),
                    b's' if has_leading_num => Some("ms"),
                    b'W' => Some("mw"),
                    b'V' => Some("mv"),
                    b'K' => Some("mk"),
                    _ => None,
                },
                b'n' => match c {
                    b'M' => Some("nm"),
                    b'g' => Some("ng"),
                    b'L' | b'l' => Some("nl"),
                    b'm' if has_leading_num => Some("nmeter"),
                    b's' if has_leading_num => Some("ns"),
                    _ => None,
                },
                b'p' => match c {
                    b'M' => Some("pm"),
                    b'g' => Some("pg"),
                    b'L' | b'l' => Some("pl"),
                    _ => None,
                },
                b'f' => match c {
                    b'M' => Some("fm"),
                    b's' if has_leading_num => Some("fs"),
                    _ => None,
                },
                b'M' if c == b'W' => Some("megaw"),
                b'k' if c == b'g' && has_leading_num => Some("kg"),
                _ => None,
            };
            if let Some(nm) = res {
                return Some((nm, pfx_len + 1));
            }
        }
    }

    if has_leading_num {
        if rem >= 1 && s[pos] == b'M' && bound_after(s, pos + 1) {
            return Some(("molar", 1));
        }
        if rem >= 2 && &s[pos..pos + 2] == b"eV" && bound_after(s, pos + 2) {
            return Some(("ev", 2));
        }
        if rem >= 3 && &s[pos..pos + 3] == b"ppm" && bound_after(s, pos + 3) {
            return Some(("ppm", 3));
        }
        if rem >= 3 && &s[pos..pos + 3] == b"rpm" && bound_after(s, pos + 3) {
            return Some(("rpm", 3));
        }
        if rem >= 2 && &s[pos..pos + 2] == b"bp" && bound_after(s, pos + 2) {
            return Some(("bp", 2));
        }
        if rem >= 1 && s[pos] == b'K' && bound_after(s, pos + 1) {
            return Some(("kelvin", 1));
        }
    }
    None
}

fn greek_utf8(cp: u32) -> Option<&'static str> {
    match cp {
        0x0391 | 0x03B1 => Some("alpha"),
        0x0392 | 0x03B2 => Some("beta"),
        0x0393 | 0x03B3 => Some("gamma"),
        0x0394 | 0x03B4 => Some("delta"),
        0x0395 | 0x03B5 => Some("epsilon"),
        0x0396 | 0x03B6 => Some("zeta"),
        0x0397 | 0x03B7 => Some("eta"),
        0x0398 | 0x03B8 => Some("theta"),
        0x039A | 0x03BA => Some("kappa"),
        0x039B | 0x03BB => Some("lambda"),
        0x039C | 0x03BC => Some("mu"),
        0x039D | 0x03BD => Some("nu"),
        0x039E | 0x03BE => Some("xi"),
        0x03A0 | 0x03C0 => Some("pi"),
        0x03A1 | 0x03C1 => Some("rho"),
        0x03A3 | 0x03C3 | 0x03C2 => Some("sigma"),
        0x03A4 | 0x03C4 => Some("tau"),
        0x03A6 | 0x03C6 | 0x03D5 => Some("phi"),
        0x03A7 | 0x03C7 => Some("chi"),
        0x03A8 | 0x03C8 => Some("psi"),
        0x03A9 | 0x03C9 => Some("omega"),
        _ => None,
    }
}

fn emit_currency(out: &mut Vec<NormTok>, cur: &str, num_s: &[u8], mag: Option<char>) {
    let nf = fmt_num(num_s, true);
    if nf.is_empty() {
        return;
    }
    if let Some(m) = mag {
        push_tok(out, &format!("{cur}_{nf}{m}"), 1.75, false);
    } else {
        push_tok(out, &format!("{cur}_{nf}"), 1.65, false);
        if !nf.contains('_') && (4..=12).contains(&nf.len()) {
            if nf.len() >= 7 && nf.ends_with("000000") {
                push_tok(out, &format!("{cur}_{}m", &nf[..nf.len() - 6]), 1.75, false);
            } else if nf.ends_with("000") {
                push_tok(out, &format!("{cur}_{}k", &nf[..nf.len() - 3]), 1.75, false);
            }
        }
    }
}

pub fn norm_extract(input: &str) -> Vec<NormTok> {
    let s = input.as_bytes();
    let in_len = s.len();
    let mut out = Vec::new();
    let mut i = 0;

    while i < in_len && out.len() < NORM_MAX_TOKS {
        let c = s[i];

        // 1. LaTeX backslash commands
        if c == b'\\' && i + 1 < in_len && s[i + 1].is_ascii_alphabetic() {
            let st = i + 1;
            let mut p = st;
            while p < in_len && s[p].is_ascii_alphabetic() {
                p += 1;
            }
            let cmd = &s[st..p];
            if cmd == b"ell" {
                let mut q = p;
                if q < in_len && s[q] == b'_' {
                    q += 1;
                }
                if q < in_len && s[q] == b'{' {
                    q += 1;
                }
                if q < in_len && matches!(s[q], b'2' | b'1' | b'p') {
                    let lt = format!("l{}", s[q] as char);
                    push_tok(&mut out, &lt, 1.70, false);
                    i = q + 1;
                    if i < in_len && s[i] == b'}' {
                        i += 1;
                    }
                    continue;
                } else if q + 6 <= in_len && &s[q..q + 6] == b"\\infty" {
                    push_tok(&mut out, "linf", 1.70, false);
                    i = q + 6;
                    if i < in_len && s[i] == b'}' {
                        i += 1;
                    }
                    continue;
                }
            }
            if cmd == b"eqref" && p < in_len && s[p] == b'{' {
                let mut q = p + 1;
                let d0 = q;
                while q < in_len && (s[q].is_ascii_digit() || s[q] == b'.') {
                    q += 1;
                }
                if q > d0 && q < in_len && s[q] == b'}' {
                    let nf = fmt_num(&s[d0..q], false);
                    push_tok(&mut out, &format!("eq_{nf}"), 1.80, false);
                    i = q + 1;
                    continue;
                }
            }
            const GREEK_TEX: &[(&[u8], &str)] = &[
                (b"alpha", "alpha"),
                (b"beta", "beta"),
                (b"gamma", "gamma"),
                (b"delta", "delta"),
                (b"epsilon", "epsilon"),
                (b"varepsilon", "epsilon"),
                (b"zeta", "zeta"),
                (b"eta", "eta"),
                (b"theta", "theta"),
                (b"vartheta", "theta"),
                (b"kappa", "kappa"),
                (b"lambda", "lambda"),
                (b"mu", "mu"),
                (b"nu", "nu"),
                (b"xi", "xi"),
                (b"pi", "pi"),
                (b"rho", "rho"),
                (b"sigma", "sigma"),
                (b"tau", "tau"),
                (b"phi", "phi"),
                (b"varphi", "phi"),
                (b"chi", "chi"),
                (b"psi", "psi"),
                (b"omega", "omega"),
            ];
            let lowc: Vec<u8> = cmd.iter().map(|b| b.to_ascii_lowercase()).collect();
            for &(k, v) in GREEK_TEX {
                if lowc.as_slice() == k {
                    push_tok(&mut out, v, 1.45, false);
                    break;
                }
            }
            i = p;
            continue;
        }

        // 2. UTF-8 Non-ASCII symbols
        if c >= 0x80 {
            if c == 0xC2 && i + 1 < in_len && s[i + 1] == 0xA7 {
                if let Some((rf, end_p)) = parse_ref(s, i + 2) {
                    push_tok(&mut out, &format!("sec_{rf}"), 1.85, false);
                    i = end_p;
                    continue;
                }
                i += 2;
                continue;
            }
            if c == 0xE2 && i + 2 < in_len && s[i + 1] == 0x84 && s[i + 2] == 0x93 {
                let mut q = i + 3;
                if q < in_len && s[q] == b'_' {
                    q += 1;
                }
                if q < in_len && matches!(s[q], b'2' | b'1' | b'p') {
                    push_tok(&mut out, &format!("l{}", s[q] as char), 1.70, false);
                    i = q + 1;
                    continue;
                }
                i += 3;
                continue;
            }
            if (c == 0xE2 && i + 2 < in_len && s[i + 1] == 0x82 && s[i + 2] == 0xAC)
                || (c == 0xC2 && i + 1 < in_len && s[i + 1] == 0xA3)
            {
                let cur = if c == 0xE2 { "eur" } else { "gbp" };
                let step0 = if c == 0xE2 { 3 } else { 2 };
                let mut q = i + step0;
                while q < in_len && s[q] == b' ' {
                    q += 1;
                }
                let n0 = q;
                while q < in_len && (s[q].is_ascii_digit() || s[q] == b',' || s[q] == b'.') {
                    q += 1;
                }
                if q > n0 {
                    let n1 = q;
                    while q < in_len && s[q] == b' ' {
                        q += 1;
                    }
                    let mut mag = None;
                    if q < in_len
                        && matches!(s[q], b'M' | b'm')
                        && (bound_after(s, q + 1) || ci_prefix(&s[q..], b"million"))
                    {
                        mag = Some('m');
                        q += if ci_prefix(&s[q..], b"million") {
                            7
                        } else {
                            1
                        };
                    } else if q < in_len
                        && matches!(s[q], b'B' | b'b')
                        && (bound_after(s, q + 1) || ci_prefix(&s[q..], b"billion"))
                    {
                        mag = Some('b');
                        q += if ci_prefix(&s[q..], b"billion") {
                            7
                        } else {
                            1
                        };
                    } else if q < in_len && matches!(s[q], b'K' | b'k') && bound_after(s, q + 1) {
                        mag = Some('k');
                        q += 1;
                    }
                    emit_currency(&mut out, cur, &s[n0..n1], mag);
                    i = q;
                    continue;
                }
                i += step0;
                continue;
            }
            if (c == 0xC2 && i + 1 < in_len && s[i + 1] == 0xB5)
                || (c == 0xCE && i + 1 < in_len && s[i + 1] == 0xBC)
            {
                if let Some((un, uc)) = match_si_unit(s, i, false) {
                    push_tok(&mut out, &format!("unit_{un}"), 1.70, false);
                    i += uc;
                    continue;
                }
            }
            if (c & 0xE0) == 0xC0 && i + 1 < in_len && (s[i + 1] & 0xC0) == 0x80 {
                let cp = (((c & 0x1F) as u32) << 6) | ((s[i + 1] & 0x3F) as u32);
                if let Some(gr) = greek_utf8(cp) {
                    push_tok(&mut out, gr, 1.45, false);
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        // 3. ASCII $ Currency
        if c == b'$' && i + 1 < in_len && (s[i + 1].is_ascii_digit() || s[i + 1] == b' ') {
            let mut q = i + 1;
            while q < in_len && s[q] == b' ' {
                q += 1;
            }
            let n0 = q;
            while q < in_len && (s[q].is_ascii_digit() || s[q] == b',' || s[q] == b'.') {
                q += 1;
            }
            if q > n0 {
                let n1 = q;
                while q < in_len && s[q] == b' ' {
                    q += 1;
                }
                let mut mag = None;
                if q < in_len && ci_prefix(&s[q..], b"million") && bound_after(s, q + 7) {
                    mag = Some('m');
                    q += 7;
                } else if q < in_len && ci_prefix(&s[q..], b"billion") && bound_after(s, q + 7) {
                    mag = Some('b');
                    q += 7;
                } else if q < in_len && matches!(s[q], b'M' | b'm') && bound_after(s, q + 1) {
                    mag = Some('m');
                    q += 1;
                } else if q < in_len && matches!(s[q], b'B' | b'b') && bound_after(s, q + 1) {
                    mag = Some('b');
                    q += 1;
                } else if q < in_len && matches!(s[q], b'K' | b'k') && bound_after(s, q + 1) {
                    mag = Some('k');
                    q += 1;
                }
                emit_currency(&mut out, "usd", &s[n0..n1], mag);
                i = q;
                continue;
            }
        }

        // 4. Signed / Unsigned Numbers -> Temp, BPS, Multiples, SI Units, Trailing Currency
        let is_neg_num = c == b'-'
            && i + 1 < in_len
            && s[i + 1].is_ascii_digit()
            && (i == 0
                || matches!(
                    s[i - 1],
                    b' ' | b'(' | b'[' | b':' | b'=' | b','
                ));
        let is_pos_num = c.is_ascii_digit() && bound_before(s, i);
        if is_neg_num || is_pos_num {
            let num_start = if is_neg_num { i + 1 } else { i };
            let mut p = num_start;
            let mut has_dot = false;
            while p < in_len {
                if s[p].is_ascii_digit()
                    || (s[p] == b','
                        && p + 3 < in_len
                        && s[p + 1].is_ascii_digit()
                        && s[p + 2].is_ascii_digit()
                        && s[p + 3].is_ascii_digit())
                {
                    p += 1;
                } else if s[p] == b'.' && !has_dot && p + 1 < in_len && s[p + 1].is_ascii_digit() {
                    has_dot = true;
                    p += 1;
                } else {
                    break;
                }
            }
            let num_end = p;
            let nf = fmt_num(&s[num_start..num_end], true);

            let mut q = num_end;
            let mut had_space = false;
            while q < in_len && matches!(s[q], b' ' | b'\t') {
                q += 1;
                had_space = true;
            }

            // 4a. Temperature
            let mut is_temp_c = false;
            let mut temp_end = q;
            if q + 2 < in_len && s[q] == 0xC2 && (s[q + 1] == 0xB0 || s[q + 1] == 0xBA) {
                let mut tq = q + 2;
                if tq < in_len && s[tq] == b' ' {
                    tq += 1;
                }
                if tq < in_len && matches!(s[tq], b'C' | b'c') && bound_after(s, tq + 1) {
                    is_temp_c = true;
                    temp_end = tq + 1;
                }
            } else if ci_prefix(&s[q..], b"degc") && bound_after(s, q + 4) {
                is_temp_c = true;
                temp_end = q + 4;
            } else if ci_prefix(&s[q..], b"deg c") && bound_after(s, q + 5) {
                is_temp_c = true;
                temp_end = q + 5;
            } else if q < in_len
                && (s[q] == b'C'
                    || (s[q] == b'c'
                        && !had_space
                        && nf.len() <= 3
                        && (is_neg_num || (i > 0 && s[i - 1] == b' '))))
                && bound_after(s, q + 1)
                && (q + 1 >= in_len || !matches!(s[q + 1], b'+' | b'#'))
                && (!had_space || nf.len() <= 4)
            {
                is_temp_c = true;
                temp_end = q + 1;
            }
            if is_temp_c && !nf.is_empty() {
                let tok = if is_neg_num {
                    format!("temp_neg{nf}c")
                } else {
                    format!("temp_{nf}c")
                };
                push_tok(&mut out, &tok, 1.85, false);
                i = temp_end;
                continue;
            }

            // 4b. Basis points
            if !is_neg_num && !nf.is_empty() {
                let bps_end = if ci_prefix(&s[q..], b"bps") && bound_after(s, q + 3) {
                    Some(q + 3)
                } else if ci_prefix(&s[q..], b"basis points") && bound_after(s, q + 12) {
                    Some(q + 12)
                } else if ci_prefix(&s[q..], b"basis point") && bound_after(s, q + 11) {
                    Some(q + 11)
                } else {
                    None
                };
                if let Some(be) = bps_end {
                    push_tok(&mut out, &format!("{nf}bps"), 1.85, false);
                    push_tok(&mut out, "unit_bps", 1.40, false);
                    i = be;
                    continue;
                }
            }

            // 4c. Multiples (4.25x)
            if !is_neg_num && !had_space && !nf.is_empty() && q < in_len {
                let xlen = if matches!(s[q], b'x' | b'X') && bound_after(s, q + 1) && nf != "0" {
                    1usize
                } else if s[q] == 0xC3 && q + 1 < in_len && s[q + 1] == 0x97 && bound_after(s, q + 2)
                {
                    2usize
                } else {
                    0usize
                };
                if xlen > 0 {
                    push_tok(&mut out, &format!("mult_{nf}x"), 1.75, false);
                    i = q + xlen;
                    continue;
                }
            }

            // 4d. Case-sensitive SI units
            if !is_neg_num && !nf.is_empty() && q < in_len {
                if let Some((un, uc)) = match_si_unit(s, q, true) {
                    push_tok(&mut out, &format!("unit_{un}"), 1.65, false);
                    push_tok(&mut out, &format!("q_{nf}_{un}"), 1.90, false);
                    i = q + uc;
                    continue;
                }
            }

            // 4e. Trailing currency
            if !is_neg_num && !nf.is_empty() {
                let mut mag = None;
                let mut mq = num_end;
                if mq < in_len
                    && matches!(s[mq], b'M' | b'B' | b'K' | b'k')
                    && mq + 1 < in_len
                    && s[mq + 1] == b' '
                {
                    mag = Some(s[mq].to_ascii_lowercase() as char);
                    mq += 1;
                }
                while mq < in_len && s[mq] == b' ' {
                    mq += 1;
                }
                let cur = if mq + 3 <= in_len && bound_after(s, mq + 3) {
                    match &s[mq..mq + 3] {
                        b"USD" => Some("usd"),
                        b"EUR" => Some("eur"),
                        b"GBP" => Some("gbp"),
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(cs) = cur {
                    emit_currency(&mut out, cs, &s[num_start..num_end], mag);
                    i = mq + 3;
                    continue;
                }
            }

            i = num_end;
            continue;
        }

        // 5. Keyword-prefixed tokens
        if c.is_ascii_alphabetic() && bound_before(s, i) {
            const REFS: &[(&[u8], &str)] = &[
                (b"section", "sec"),
                (b"sec.", "sec"),
                (b"sec", "sec"),
                (b"covenant", "cov"),
                (b"cov.", "cov"),
                (b"cov", "cov"),
                (b"clause", "clause"),
                (b"article", "art"),
                (b"art.", "art"),
                (b"side letter", "side_letter"),
                (b"amendment", "amendment"),
                (b"amend.", "amendment"),
                (b"theorem", "theorem"),
                (b"thm.", "theorem"),
                (b"thm", "theorem"),
                (b"lemma", "lemma"),
                (b"lem.", "lemma"),
                (b"proposition", "prop"),
                (b"prop.", "prop"),
                (b"table", "table"),
                (b"tab.", "table"),
                (b"figure", "fig"),
                (b"fig.", "fig"),
                (b"fig", "fig"),
                (b"equation", "eq"),
                (b"eq.", "eq"),
                (b"eq", "eq"),
            ];
            let mut matched_ref = false;
            for &(kw, pfx) in REFS {
                if ci_prefix(&s[i..], kw) {
                    let after = i + kw.len();
                    if after < in_len
                        && (matches!(s[after], b' ' | b'\t' | b'~' | b'#' | b'(')
                            || kw[kw.len() - 1] == b'.')
                    {
                        let mut ref_start = after;
                        while ref_start < in_len && matches!(s[ref_start], b' ' | b'\t') {
                            ref_start += 1;
                        }
                        if pfx == "amendment"
                            && ref_start + 1 < in_len
                            && matches!(s[ref_start], b'v' | b'V')
                            && s[ref_start + 1].is_ascii_digit()
                        {
                            ref_start += 1;
                        }
                        if let Some((rf, end_p)) = parse_ref(s, ref_start) {
                            push_tok(&mut out, &format!("{pfx}_{rf}"), 1.85, false);
                            i = end_p;
                            matched_ref = true;
                            break;
                        }
                    }
                }
            }
            if matched_ref {
                continue;
            }

            // 5b. pH 7.4
            if in_len - i >= 3
                && matches!(s[i], b'p' | b'P')
                && matches!(s[i + 1], b'H' | b'h')
                && matches!(s[i + 2], b' ' | b'=' | b':')
            {
                let mut q = i + 2;
                while q < in_len && matches!(s[q], b' ' | b'=' | b':') {
                    q += 1;
                }
                let n0 = q;
                while q < in_len && (s[q].is_ascii_digit() || s[q] == b'.') {
                    q += 1;
                }
                if q > n0 {
                    let nf = fmt_num(&s[n0..q], true);
                    push_tok(&mut out, &format!("ph_{nf}"), 1.85, false);
                    i = q;
                    continue;
                }
            }

            // 5c. L_2 / L_1 / L_inf
            if s[i] == b'L' {
                let mut q = i + 1;
                if q < in_len && s[q] == b'_' {
                    q += 1;
                }
                if q < in_len && s[q] == b'{' {
                    q += 1;
                }
                if q < in_len && matches!(s[q], b'2' | b'1') && bound_after(s, q + 1) {
                    push_tok(&mut out, &format!("l{}", s[q] as char), 1.70, false);
                    i = q + 1;
                    if i < in_len && s[i] == b'}' {
                        i += 1;
                    }
                    continue;
                }
                if q + 3 <= in_len && ci_prefix(&s[q..], b"inf") && bound_after(s, q + 3) {
                    push_tok(&mut out, "linf", 1.70, false);
                    i = q + 3;
                    if i < in_len && s[i] == b'}' {
                        i += 1;
                    }
                    continue;
                }
            }

            // 5d. Prefix currency
            if in_len - i >= 5
                && (s[i..].starts_with(b"USD ")
                    || s[i..].starts_with(b"EUR ")
                    || s[i..].starts_with(b"GBP "))
            {
                let cur = match s[i] {
                    b'U' => "usd",
                    b'E' => "eur",
                    _ => "gbp",
                };
                let mut q = i + 4;
                while q < in_len && s[q] == b' ' {
                    q += 1;
                }
                let n0 = q;
                while q < in_len && (s[q].is_ascii_digit() || s[q] == b',' || s[q] == b'.') {
                    q += 1;
                }
                if q > n0 {
                    let n1 = q;
                    while q < in_len && s[q] == b' ' {
                        q += 1;
                    }
                    let mut mag = None;
                    if q < in_len && matches!(s[q], b'M' | b'm') && bound_after(s, q + 1) {
                        mag = Some('m');
                        q += 1;
                    } else if q < in_len && matches!(s[q], b'B' | b'b') && bound_after(s, q + 1) {
                        mag = Some('b');
                        q += 1;
                    } else if q < in_len && matches!(s[q], b'K' | b'k') && bound_after(s, q + 1) {
                        mag = Some('k');
                        q += 1;
                    }
                    emit_currency(&mut out, cur, &s[n0..n1], mag);
                    i = q;
                    continue;
                }
            }

            // 5e. Bio/Chem compound IDs
            if ci_prefix(&s[i..], b"crispr")
                && i + 6 < in_len
                && matches!(s[i + 6], b'-' | b'/' | b' ')
                && ci_prefix(&s[i + 7..], b"cas")
            {
                let mut p = i + 10;
                while p < in_len && s[p].is_ascii_alphanumeric() {
                    p += 1;
                }
                let cas_id = String::from_utf8_lossy(&s[i + 7..p]).to_ascii_lowercase();
                if cas_id.len() < 24 {
                    push_tok(&mut out, &format!("crispr_{cas_id}"), 1.85, false);
                    push_tok(&mut out, &cas_id, 1.55, false);
                }
                i = p;
                continue;
            }
            if ci_prefix(&s[i..], b"hek") {
                let mut q = i + 3;
                if q < in_len && matches!(s[q], b'-' | b' ') {
                    q += 1;
                }
                if q + 3 <= in_len && &s[q..q + 3] == b"293" {
                    q += 3;
                    if q < in_len && matches!(s[q], b'T' | b't') && bound_after(s, q + 1) {
                        push_tok(&mut out, "hek293t", 1.75, false);
                        i = q + 1;
                        continue;
                    } else if bound_after(s, q) {
                        push_tok(&mut out, "hek293", 1.70, false);
                        i = q;
                        continue;
                    }
                }
            }
            if (ci_prefix(&s[i..], b"pbs-t") && bound_after(s, i + 5))
                || (ci_prefix(&s[i..], b"pbst") && bound_after(s, i + 4))
            {
                push_tok(&mut out, "pbs_t", 1.75, false);
                i += if ci_prefix(&s[i..], b"pbs-t") { 5 } else { 4 };
                continue;
            }
            if ci_prefix(&s[i..], b"tris-hcl") && bound_after(s, i + 8) {
                push_tok(&mut out, "tris_hcl", 1.70, false);
                i += 8;
                continue;
            }
            if ci_prefix(&s[i..], b"trypsin-edta") && bound_after(s, i + 12) {
                push_tok(&mut out, "trypsin_edta", 1.70, false);
                i += 12;
                continue;
            }

            // 5f. Standalone SI unit
            if let Some((un, uc)) = match_si_unit(s, i, false) {
                push_tok(&mut out, &format!("unit_{un}"), 1.65, false);
                i += uc;
                continue;
            }

            // 5g. Chemical formulas
            let mut p = i;
            let (mut has_upper, mut has_digit, mut has_lower) = (0usize, 0usize, 0usize);
            while p < in_len && s[p].is_ascii_alphanumeric() {
                if s[p].is_ascii_uppercase() {
                    has_upper += 1;
                } else if s[p].is_ascii_digit() {
                    has_digit += 1;
                } else if s[p].is_ascii_lowercase() {
                    has_lower += 1;
                }
                p += 1;
            }
            let wlen = p - i;
            if (3..=12).contains(&wlen)
                && s[i].is_ascii_uppercase()
                && ((has_digit > 0
                    && has_upper >= 1
                    && (has_upper + has_lower) >= 2
                    && s[i] != b'V'
                    && s[i] != b'P')
                    || &s[i..p] == b"DMSO")
            {
                let chem = String::from_utf8_lossy(&s[i..p]).to_ascii_lowercase();
                if !matches!(
                    chem.as_str(),
                    "utf8"
                        | "sha256"
                        | "http2"
                        | "http1"
                        | "json2"
                        | "base64"
                        | "avx2"
                        | "int4"
                        | "int8"
                        | "fp16"
                        | "bf16"
                        | "fp32"
                        | "c11"
                        | "rs256"
                ) {
                    push_tok(&mut out, &chem, 1.55, false);
                }
            }
            i = p;
            continue;
        }

        i += 1;
    }

    out
}

/// Canonical UTF-8 folder matching `engram_norm_utf8_fold`:
/// preserves ASCII case & non-Latin scripts/SI symbols; folds fullwidth ASCII, NFD combining marks,
/// curly quotes/dashes, ß->ss, and Latin-1/Extended-A/B precomposed diacritics.
pub fn utf8_fold(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let cp = ch as u32;
        if cp < 0x80 {
            out.push(ch);
            continue;
        }
        if (0xFF01..=0xFF5E).contains(&cp) {
            out.push((cp - 0xFEE0) as u8 as char);
            continue;
        }
        if cp == 0x3000 || cp == 0x00A0 {
            out.push(' ');
            continue;
        }
        if (0x0300..=0x036F).contains(&cp) {
            continue;
        }
        if (0x2018..=0x201B).contains(&cp) {
            out.push('\'');
            continue;
        }
        if (0x201C..=0x201F).contains(&cp) {
            out.push('"');
            continue;
        }
        if (0x2010..=0x2015).contains(&cp) || cp == 0x2212 {
            out.push('-');
            continue;
        }
        if cp == 0x00DF {
            out.push_str("ss");
            continue;
        }
        let mapped = match cp {
            0x00C0..=0x00C5 | 0x0102 | 0x0104 | 0x0100 => Some('A'),
            0x00E0..=0x00E5 | 0x0103 | 0x0105 | 0x0101 => Some('a'),
            0x00C7 | 0x0106 | 0x010C => Some('C'),
            0x00E7 | 0x0107 | 0x010D => Some('c'),
            0x010E | 0x0110 => Some('D'),
            0x010F | 0x0111 => Some('d'),
            0x00C8..=0x00CB | 0x0112 | 0x0118 | 0x011A => Some('E'),
            0x00E8..=0x00EB | 0x0113 | 0x0119 | 0x011B => Some('e'),
            0x00CC..=0x00CF | 0x012A | 0x0130 => Some('I'),
            0x00EC..=0x00EF | 0x012B | 0x0131 => Some('i'),
            0x0141 => Some('L'),
            0x0142 => Some('l'),
            0x00D1 | 0x0143 | 0x0147 => Some('N'),
            0x00F1 | 0x0144 | 0x0148 => Some('n'),
            0x00D2..=0x00D6 | 0x00D8 | 0x014C | 0x0150 => Some('O'),
            0x00F2..=0x00F6 | 0x00F8 | 0x014D | 0x0151 => Some('o'),
            0x0158 => Some('R'),
            0x0159 => Some('r'),
            0x015A | 0x015E | 0x0160 | 0x0218 => Some('S'),
            0x015B | 0x015F | 0x0161 | 0x0219 => Some('s'),
            0x0162 | 0x0164 | 0x021A => Some('T'),
            0x0163 | 0x0165 | 0x021B => Some('t'),
            0x00D9..=0x00DC | 0x016A | 0x016E | 0x0170 => Some('U'),
            0x00F9..=0x00FC | 0x016B | 0x016F | 0x0171 => Some('u'),
            0x00DD | 0x0178 => Some('Y'),
            0x00FD | 0x00FF => Some('y'),
            0x0179 | 0x017B | 0x017D => Some('Z'),
            0x017A | 0x017C | 0x017E => Some('z'),
            _ => None,
        };
        if let Some(m) = mapped {
            out.push(m);
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_generic_std_prefix(p: &str) -> bool {
    matches!(
        p,
        "utf"
            | "sha"
            | "crc"
            | "rfc"
            | "iso"
            | "net"
            | "http"
            | "tls"
            | "ssl"
            | "aes"
            | "rsa"
            | "fips"
            | "nist"
            | "ieee"
            | "ansi"
            | "posix"
            | "iec"
            | "x86"
            | "arm"
            | "utf8"
            | "base"
            | "ipv"
            | "tcp"
            | "udp"
            | "port"
            | "top"
            | "max"
            | "min"
            | "bsl"
    )
}

pub fn extract_explicit_ids(raw_q: &str) -> Vec<ExplicitId> {
    let folded_s = utf8_fold(&raw_q[..raw_q.floor_char_boundary(raw_q.len().min(2047))]);
    let f = folded_s.as_bytes();
    let flen = f.len();
    let mut out: Vec<ExplicitId> = Vec::new();
    let mut i = 0;

    while i < flen && out.len() < MAX_EXPLICIT_IDS {
        while i < flen && !f[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i >= flen {
            break;
        }
        let mut s = i;
        while i < flen && (f[i].is_ascii_alphanumeric() || f[i] == b'-' || f[i] == b'_') {
            i += 1;
        }
        let mut e = i;
        while s < e && (f[s] == b'-' || f[s] == b'_') {
            s += 1;
        }
        while e > s && (f[e - 1] == b'-' || f[e - 1] == b'_') {
            e -= 1;
        }
        let tl = e - s;
        if !(5..46).contains(&tl) {
            continue;
        }
        let sep = match (s..e).rev().find(|&p| f[p] == b'-' || f[p] == b'_') {
            Some(p) if p > s && p + 2 < e => p,
            _ => continue,
        };
        let pl = sep - s;
        if !(2..23).contains(&pl) || !f[s].is_ascii_alphabetic() {
            continue;
        }
        let p_letters = f[s..sep].iter().filter(|b| b.is_ascii_alphabetic()).count();
        if p_letters < 2 {
            continue;
        }
        let ds = sep + 1;
        let dl = e - ds;
        if !(2..23).contains(&dl) {
            continue;
        }
        let lead_dig = f[ds..e].iter().take_while(|b| b.is_ascii_digit()).count();
        if lead_dig < 2 {
            continue;
        }
        if dl == 4
            && lead_dig == 4
            && ((f[ds] == b'1' && f[ds + 1] == b'9') || (f[ds] == b'2' && f[ds + 1] == b'0'))
        {
            continue;
        }
        let prefix: String = f[s..sep]
            .iter()
            .map(|&b| {
                let lc = b.to_ascii_lowercase() as char;
                if lc == '-' {
                    '_'
                } else {
                    lc
                }
            })
            .collect();
        if is_generic_std_prefix(&prefix) {
            continue;
        }
        let digits: String = f[ds..e]
            .iter()
            .map(|&b| b.to_ascii_lowercase() as char)
            .collect();
        let joined = format!("{prefix}_{digits}");
        if joined.len() >= 48 || out.iter().any(|x| x.joined == joined) {
            continue;
        }
        out.push(ExplicitId {
            prefix,
            digits,
            joined,
        });
    }
    out
}

pub fn text_matches_explicit_id(txt: &str, eid: &ExplicitId) -> bool {
    let tb = txt.as_bytes();
    let pb = eid.prefix.as_bytes();
    let db = eid.digits.as_bytes();
    if tb.len() < pb.len() + db.len() || pb.is_empty() || db.is_empty() {
        return false;
    }
    for i in 0..=tb.len() - pb.len() - db.len() {
        if i > 0 && tb[i - 1].is_ascii_alphanumeric() {
            continue;
        }
        let mut ok = true;
        for k in 0..pb.len() {
            let mut lc = tb[i + k].to_ascii_lowercase();
            if lc == b'-' {
                lc = b'_';
            }
            if lc != pb[k] {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let mut pos = i + pb.len();
        if pos < tb.len() && matches!(tb[pos], b'-' | b'_' | b' ') {
            pos += 1;
        }
        if pos + db.len() > tb.len() {
            continue;
        }
        for k in 0..db.len() {
            if tb[pos + k].to_ascii_lowercase() != db[k] {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let end_p = pos + db.len();
        if end_p < tb.len() && tb[end_p].is_ascii_alphanumeric() {
            continue;
        }
        return true;
    }
    false
}

// =========================================================================
// Long-Prompt Wrapper Stripping & Sliding-Window Focus Engine
// =========================================================================

#[derive(Debug, Clone)]
pub struct PromptTfMap {
    pub hashes: [u64; PROMPT_TF_SLOTS],
    pub counts: [u16; PROMPT_TF_SLOTS],
    pub total_words: u32,
    pub active: bool,
}

impl Default for PromptTfMap {
    fn default() -> Self {
        Self {
            hashes: [0; PROMPT_TF_SLOTS],
            counts: [0; PROMPT_TF_SLOTS],
            total_words: 0,
            active: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FocusWin {
    pub text: String,
    pub novel_words: u16,
    pub start_off: u32,
    pub kind: u8,
    pub salience: f32,
}

#[derive(Debug, Clone, Default)]
pub struct FocusPlan {
    pub wins: Vec<FocusWin>,
    pub had_xml_wrapper: bool,
    pub had_user_intent_tag: bool,
    pub stripped_empty: bool,
    pub is_long_unstructured: bool,
    pub focused_len: usize,
}

#[inline]
fn focus_fnv1a(s: &[u8]) -> u64 {
    let h = crate::hash::fnv1a_64(s);
    if h == 0 {
        1
    } else {
        h
    }
}

fn is_tag_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b':')
}

fn parse_open_tag(s: &[u8], pos: usize) -> Option<(usize, usize, usize)> {
    if pos + 3 >= s.len() || s[pos] != b'<' || !s[pos + 1].is_ascii_alphabetic() {
        return None;
    }
    let mut p = pos + 1;
    while p < s.len() && (p - (pos + 1)) < 48 && is_tag_name_char(s[p]) {
        p += 1;
    }
    let nlen = p - (pos + 1);
    if !(2..48).contains(&nlen) {
        return None;
    }
    if p < s.len() && !matches!(s[p], b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/') {
        return None;
    }
    let scan_lim = (pos + 256).min(s.len());
    while p < scan_lim && s[p] != b'>' && s[p] != b'<' {
        p += 1;
    }
    if p >= scan_lim || s[p] != b'>' || (p > pos + 1 && s[p - 1] == b'/') {
        return None;
    }
    Some((pos + 1, nlen, p + 1))
}

fn find_close_tag(s: &[u8], after_open: usize, tag_name: &[u8]) -> Option<(usize, usize)> {
    let mut depth = 1i32;
    let mut i = after_open;
    let tag_len = tag_name.len();
    while i + 3 < s.len() {
        if s[i] != b'<' {
            i += 1;
            continue;
        }
        if s[i + 1] == b'/' {
            let ns = i + 2;
            let mut p = ns;
            while p < s.len() && (p - ns) < 48 && is_tag_name_char(s[p]) {
                p += 1;
            }
            if p - ns == tag_len && s[ns..p].eq_ignore_ascii_case(tag_name) {
                while p < s.len() && matches!(s[p], b' ' | b'\t') {
                    p += 1;
                }
                if p < s.len() && s[p] == b'>' {
                    depth -= 1;
                    if depth == 0 {
                        return Some((i, p + 1));
                    }
                    i = p + 1;
                    continue;
                }
            }
        } else if let Some((no, nl, te)) = parse_open_tag(s, i) {
            if nl == tag_len && s[no..no + nl].eq_ignore_ascii_case(tag_name) {
                depth += 1;
                i = te;
                continue;
            }
        }
        i += 1;
    }
    None
}

fn is_user_intent_tag(nm: &[u8], allow_generic: bool) -> bool {
    let low = String::from_utf8_lossy(nm).to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "user_request"
            | "user-request"
            | "userrequest"
            | "user_query"
            | "user-query"
            | "userquery"
            | "user_prompt"
            | "user-prompt"
            | "user_message"
            | "user-message"
            | "user_input"
            | "user-input"
            | "human_message"
            | "human_turn"
    ) {
        return true;
    }
    allow_generic && matches!(low.as_str(), "prompt" | "question" | "query" | "request")
}

fn is_wrapper_tag(nm: &[u8], body_len: usize, total_len: usize) -> bool {
    if body_len < 40 && total_len <= FOCUS_LONG_THRESHOLD {
        return false;
    }
    let low = String::from_utf8_lossy(nm).to_ascii_lowercase();
    if low.contains("instruction") || low.starts_with("system") {
        return true;
    }
    if matches!(
        low.as_str(),
        "environment_context"
            | "environment-context"
            | "ide_opened_file"
            | "ide-opened-file"
            | "ide_selection"
            | "ide_context"
            | "runtime_info"
            | "runtime-info"
            | "additional_metadata"
            | "user_information"
            | "user_rules"
            | "user_settings"
            | "user_settings_change"
            | "open_files"
            | "workspace_context"
            | "available_skills"
            | "mcp_servers"
            | "slash_commands"
            | "tool_definitions"
            | "attached_files"
            | "cursor_rules"
            | "project_rules"
            | "context_files"
            | "reminders"
            | "guidelines"
            | "identity"
            | "artifacts"
            | "skills"
            | "subagents"
            | "messaging"
            | "work_efficiently"
            | "communication_style"
            | "pull_request_linking"
            | "conversation_transcript"
            | "thinking"
            | "scratchpad"
            | "metadata"
    ) {
        return true;
    }
    body_len >= 40
        && (low.ends_with("_instructions")
            || low.ends_with("-instructions")
            || low.ends_with("_reminder")
            || low.ends_with("-reminder")
            || low.ends_with("_context")
            || low.ends_with("-context")
            || low.ends_with("_metadata")
            || low.ends_with("-metadata")
            || low.ends_with("_rules")
            || low.ends_with("-rules")
            || low.ends_with("_info")
            || low.ends_with("-info")
            || low.ends_with("_settings")
            || low.ends_with("-settings"))
}

fn count_content_chars(s: &[u8]) -> usize {
    s.iter()
        .filter(|&&b| b.is_ascii_alphanumeric() || b >= 0x80)
        .count()
}

pub fn prompt_strip_wrappers(input: &str) -> (String, bool, bool, bool) {
    let s = input.as_bytes();
    let in_len = s.len();
    if in_len == 0 {
        return (String::new(), false, false, false);
    }
    let has_lt = s.contains(&b'<');
    let has_lb = s.contains(&b'[');
    if !has_lt && !has_lb {
        return (input.to_string(), false, false, false);
    }

    let mut seg_s = 0usize;
    let mut seg_e = in_len;
    let mut had_wrapper = false;
    let mut had_user_tag = false;

    if has_lt {
        let mut allow_generic = in_len > 200;
        for _ in 0..4 {
            let mut found = None;
            let mut i = seg_s;
            while i < seg_e {
                if s[i] != b'<' {
                    i += 1;
                    continue;
                }
                if let Some((no, nl, te)) = parse_open_tag(&s[..seg_e], i) {
                    if let Some((cs, ce)) = find_close_tag(&s[..seg_e], te, &s[no..no + nl]) {
                        let blen = cs - te;
                        if is_wrapper_tag(&s[no..no + nl], blen, in_len) {
                            allow_generic = true;
                            had_wrapper = true;
                            i = ce;
                            continue;
                        }
                        if is_user_intent_tag(&s[no..no + nl], allow_generic) {
                            if count_content_chars(&s[te..cs]) >= 2 {
                                found = Some((te, cs));
                            }
                            i = ce;
                            continue;
                        }
                    }
                }
                i += 1;
            }
            match found {
                Some((fs, fe)) => {
                    seg_s = fs;
                    seg_e = fe;
                    had_user_tag = true;
                    had_wrapper = true;
                }
                None => break,
            }
        }
    }

    let mut out = Vec::with_capacity(seg_e - seg_s);
    let mut i = seg_s;
    let mut modified = had_user_tag;
    while i < seg_e {
        if s[i] == b'<' {
            if let Some((no, nl, te)) = parse_open_tag(&s[..seg_e], i) {
                if let Some((cs, ce)) = find_close_tag(&s[..seg_e], te, &s[no..no + nl]) {
                    let inner_len = cs - te;
                    if is_wrapper_tag(&s[no..no + nl], inner_len, in_len)
                        || (is_user_intent_tag(&s[no..no + nl], true)
                            && count_content_chars(&s[te..cs]) < 2)
                    {
                        had_wrapper = true;
                        modified = true;
                        if let Some(&last) = out.last() {
                            if last != b'\n' && last != b' ' {
                                out.push(b'\n');
                            }
                        }
                        i = ce;
                        continue;
                    }
                }
            }
        } else if s[i] == b'['
            && i + 10 < seg_e
            && (ci_prefix(&s[i..seg_e], b"[attached ") || ci_prefix(&s[i..seg_e], b"[attachment"))
        {
            let lim = (i + 512).min(seg_e);
            let mut q = i + 1;
            while q < lim && s[q] != b']' {
                q += 1;
            }
            if q < lim && s[q] == b']' {
                modified = true;
                i = q + 1;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }

    let mut text = String::from_utf8_lossy(&out).into_owned();
    let mut stripped_empty = false;
    if modified {
        text = text.trim().to_string();
        if had_wrapper && count_content_chars(text.as_bytes()) < 3 {
            stripped_empty = true;
            text.clear();
        }
    }
    (text, had_wrapper, had_user_tag, stripped_empty)
}

impl PromptTfMap {
    fn inc(&mut self, low: &[u8]) {
        if low.len() < 2 {
            return;
        }
        let tl = low.len().min(47);
        let hv = focus_fnv1a(&low[..tl]);
        let idx = (hv as usize) & (PROMPT_TF_SLOTS - 1);
        for pr in 0..16 {
            let slot = (idx + pr) & (PROMPT_TF_SLOTS - 1);
            if self.hashes[slot] == 0 {
                self.hashes[slot] = hv;
                self.counts[slot] = 1;
                break;
            }
            if self.hashes[slot] == hv {
                self.counts[slot] = self.counts[slot].saturating_add(1);
                break;
            }
        }
    }

    pub fn build(body: &str) -> Self {
        let mut tf = Self::default();
        let b = body.as_bytes();
        if b.len() <= FOCUS_LONG_THRESHOLD {
            return tf;
        }
        tf.active = true;
        let mut i = 0;
        while i < b.len() {
            while i < b.len() && !is_alnum(b[i]) {
                i += 1;
            }
            let s = i;
            while i < b.len() && is_alnum(b[i]) {
                i += 1;
            }
            let tl = i - s;
            if tl < 2 {
                continue;
            }
            tf.total_words += 1;
            let cl = tl.min(47);
            let mut low = [0u8; 48];
            let mut has_us = false;
            for k in 0..cl {
                let lc = b[s + k].to_ascii_lowercase();
                low[k] = lc;
                if lc == b'_' {
                    has_us = true;
                }
            }
            tf.inc(&low[..cl]);
            if low[0].is_ascii_digit() {
                let mut d = 0;
                while d < cl && low[d].is_ascii_digit() {
                    d += 1;
                }
                if d >= 1 && d < cl && low[d].is_ascii_alphabetic() {
                    let mut a = d;
                    while a < cl && low[a].is_ascii_alphabetic() {
                        a += 1;
                    }
                    if a == cl {
                        if d >= 2 {
                            tf.inc(&low[..d]);
                        }
                        if cl - d >= 2 {
                            tf.inc(&low[d..cl]);
                        }
                    }
                }
            }
            if has_us {
                let mut p = 0;
                while p < cl {
                    let ps = p;
                    while p < cl && low[p] != b'_' {
                        p += 1;
                    }
                    if p - ps >= 2 && p - ps < cl {
                        tf.inc(&low[ps..p]);
                    }
                    if p < cl && low[p] == b'_' {
                        p += 1;
                    }
                }
            }
        }
        tf
    }

    pub fn count(&self, tok: &[u8]) -> u16 {
        if !self.active || tok.len() < 2 {
            return 1;
        }
        let hv = focus_fnv1a(tok);
        let idx = (hv as usize) & (PROMPT_TF_SLOTS - 1);
        for pr in 0..16 {
            let slot = (idx + pr) & (PROMPT_TF_SLOTS - 1);
            if self.hashes[slot] == 0 {
                return 1;
            }
            if self.hashes[slot] == hv {
                return self.counts[slot];
            }
        }
        1
    }

    pub fn weight(&self, tok: &[u8]) -> f32 {
        if !self.active {
            return 1.0;
        }
        match self.count(tok) {
            0..=2 => 1.0,
            3 => 0.65,
            4..=5 => 0.25,
            _ => 0.04,
        }
    }

    pub fn feat_weight(&self, tok: &[u8]) -> f32 {
        if !self.active || tok.len() < 2 {
            return 1.0;
        }
        let direct = self.weight(tok);
        if direct < 1.0 {
            return direct;
        }
        if tok.contains(&b'_') {
            let mut i = 0;
            let mut n_parts = 0usize;
            let mut n_boiler = 0usize;
            let mut max_pw = 0.0f32;
            while i < tok.len() {
                let s = i;
                while i < tok.len() && tok[i] != b'_' {
                    i += 1;
                }
                let pl = i - s;
                if pl >= 2 && &tok[s..i] != b"unit" {
                    let pw = self.weight(&tok[s..i]);
                    n_parts += 1;
                    if pw <= 0.25 {
                        n_boiler += 1;
                    }
                    if pw > max_pw {
                        max_pw = pw;
                    }
                }
                if i < tok.len() && tok[i] == b'_' {
                    i += 1;
                }
            }
            if n_parts > 0 && n_boiler == n_parts {
                return max_pw;
            }
        }
        1.0
    }
}

fn count_novel_words(s: &[u8], tf: Option<&PromptTfMap>) -> u16 {
    if s.is_empty() {
        return 0;
    }
    let Some(tf) = tf.filter(|t| t.active) else {
        return 4;
    };
    let mut seen = Vec::with_capacity(64);
    let mut nov = 0u16;
    let mut i = 0;
    while i < s.len() {
        while i < s.len() && !is_alnum(s[i]) {
            i += 1;
        }
        let st = i;
        while i < s.len() && is_alnum(s[i]) {
            i += 1;
        }
        let tl = i - st;
        if tl < 3 {
            continue;
        }
        let cl = tl.min(47);
        let mut low = [0u8; 48];
        let mut has_alpha = false;
        for k in 0..cl {
            if s[st + k].is_ascii_alphabetic() {
                has_alpha = true;
            }
            low[k] = s[st + k].to_ascii_lowercase();
        }
        if !has_alpha {
            continue;
        }
        let hv = focus_fnv1a(&low[..cl]);
        if seen.contains(&hv) {
            continue;
        }
        if seen.len() < 64 {
            seen.push(hv);
        }
        if tf.count(&low[..cl]) <= 2 {
            nov = nov.saturating_add(1);
        }
    }
    nov
}

fn is_basic_stop(w: &[u8]) -> bool {
    if w.len() <= 2 {
        return true;
    }
    matches!(
        w,
        b"the"
            | b"and"
            | b"for"
            | b"with"
            | b"from"
            | b"that"
            | b"this"
            | b"these"
            | b"those"
            | b"you"
            | b"your"
            | b"our"
            | b"their"
            | b"what"
            | b"which"
            | b"who"
            | b"when"
            | b"where"
            | b"why"
            | b"how"
            | b"does"
            | b"did"
            | b"can"
            | b"could"
            | b"should"
            | b"would"
            | b"will"
            | b"not"
            | b"all"
            | b"any"
            | b"some"
            | b"into"
            | b"out"
            | b"over"
            | b"under"
            | b"about"
            | b"than"
            | b"then"
            | b"there"
            | b"here"
            | b"has"
            | b"have"
            | b"had"
            | b"are"
            | b"was"
            | b"were"
            | b"been"
            | b"being"
            | b"its"
            | b"just"
            | b"also"
            | b"very"
            | b"but"
            | b"they"
            | b"them"
            | b"she"
            | b"him"
            | b"her"
            | b"his"
            | b"yes"
            | b"yep"
            | b"yeah"
            | b"okay"
            | b"sure"
            | b"thanks"
            | b"please"
            | b"more"
            | b"most"
            | b"only"
            | b"like"
            | b"info"
            | b"warn"
            | b"debug"
            | b"error"
            | b"true"
            | b"false"
            | b"null"
    )
}

fn score_slice_salience<F>(s: &[u8], tf: &PromptTfMap, idf_cb: &F) -> (f32, usize, f32)
where
    F: Fn(&str) -> (f32, bool),
{
    let mut seen = Vec::with_capacity(64);
    let mut cart_sc = 0.0f32;
    let mut best_tok_sc = 0.0f32;
    let mut peak_rel = s.len() / 2;
    let mut alpha_chars = 0usize;
    let mut non_prose_chars = 0usize;
    let mut novel_prose_words = 0u32;
    let mut total_words = 0u32;

    for &b in s {
        if b.is_ascii_alphabetic() || b >= 0x80 {
            alpha_chars += 1;
        } else if !b.is_ascii_whitespace()
            && !matches!(b, b'.' | b',' | b'?' | b'!' | b'\'' | b'-')
        {
            non_prose_chars += 1;
        }
    }

    let mut i = 0;
    while i < s.len() {
        while i < s.len() && !(s[i].is_ascii_alphanumeric() || s[i] == b'_' || s[i] == b'-') {
            i += 1;
        }
        let mut st = i;
        while i < s.len() && (s[i].is_ascii_alphanumeric() || s[i] == b'_' || s[i] == b'-') {
            i += 1;
        }
        let mut ed = i;
        while st < ed && s[st] == b'-' {
            st += 1;
        }
        while ed > st && s[ed - 1] == b'-' {
            ed -= 1;
        }
        if ed <= st {
            continue;
        }
        let tl = ed - st;
        total_words += 1;
        if tl < 2 {
            continue;
        }
        let cl = tl.min(47);
        let mut low = [0u8; 48];
        let mut und = [0u8; 48];
        let mut has_dash = false;
        let mut all_alpha = true;
        for k in 0..cl {
            let ch = s[st + k];
            if !ch.is_ascii_alphabetic() {
                all_alpha = false;
            }
            let lc = ch.to_ascii_lowercase();
            low[k] = lc;
            if lc == b'-' {
                has_dash = true;
                und[k] = b'_';
            } else {
                und[k] = lc;
            }
        }
        let hv = focus_fnv1a(&low[..cl]);
        if seen.contains(&hv) {
            continue;
        }
        if seen.len() < 64 {
            seen.push(hv);
        }
        let ptf = tf.count(&low[..cl]);
        let nov = tf.weight(&low[..cl]);
        if all_alpha && cl >= 4 && ptf <= 1 && !is_basic_stop(&low[..cl]) {
            novel_prose_words += 1;
            if best_tok_sc <= 0.0 {
                peak_rel = st;
            }
        }
        if !is_basic_stop(&low[..cl]) {
            let low_s = std::str::from_utf8(&low[..cl]).unwrap_or("");
            let (mut idf, mut is_cid) = idf_cb(low_s);
            if idf <= 0.0 && has_dash {
                let und_s = std::str::from_utf8(&und[..cl]).unwrap_or("");
                let (idf2, cid2) = idf_cb(und_s);
                idf = idf2;
                is_cid = cid2;
            }
            if idf > 0.0 {
                if ptf >= 4 {
                    is_cid = false;
                }
                let tsc = idf * nov * if is_cid { 2.2 } else { 1.0 };
                cart_sc += tsc;
                if tsc > best_tok_sc {
                    best_tok_sc = tsc;
                    peak_rel = st;
                }
            }
        }
    }

    let prose_ratio = if alpha_chars + non_prose_chars > 0 {
        (alpha_chars as f32) / ((alpha_chars + non_prose_chars) as f32)
    } else {
        0.0
    };
    let prose_mult = if prose_ratio >= 0.72 {
        1.0
    } else if prose_ratio >= 0.55 {
        0.45
    } else {
        0.15
    };
    let nov_sc = if total_words >= 4 {
        (novel_prose_words as f32) * prose_mult
    } else {
        0.0
    };
    (cart_sc, peak_rel, nov_sc)
}

fn snap_utf8_fwd(s: &[u8], mut pos: usize) -> usize {
    while pos < s.len() && (s[pos] & 0xC0) == 0x80 {
        pos += 1;
    }
    pos
}

fn snap_utf8_back(s: &[u8], mut pos: usize) -> usize {
    if pos >= s.len() {
        return s.len();
    }
    while pos > 0 && (s[pos] & 0xC0) == 0x80 {
        pos -= 1;
    }
    pos
}

fn focus_add_win(
    plan: &mut FocusPlan,
    src: &[u8],
    seg_start: usize,
    seg_len: usize,
    kind: u8,
    salience: f32,
    tf: Option<&PromptTfMap>,
) {
    if seg_len == 0 || plan.wins.len() >= FOCUS_MAX_WINS {
        return;
    }
    let mut a = seg_start;
    let mut b = (seg_start + seg_len).min(src.len());
    while a < b && src[a].is_ascii_whitespace() {
        a += 1;
    }
    while b > a && src[b - 1].is_ascii_whitespace() {
        b -= 1;
    }
    a = snap_utf8_fwd(&src[..b], a);
    b = snap_utf8_back(src, b);
    if b <= a {
        return;
    }
    let mut n = b - a;
    if n >= FOCUS_WIN_CAP {
        n = snap_utf8_back(&src[a..b], FOCUS_WIN_CAP - 1);
        let mut back = n;
        while back > 64 && !src[a + back].is_ascii_whitespace() {
            back -= 1;
        }
        if back > 64 {
            n = back;
        }
    }
    if count_content_chars(&src[a..a + n]) < 3 {
        return;
    }
    for w in &mut plan.wins {
        let ps = w.start_off as usize;
        let pe = ps + w.text.len();
        let cs = a;
        let ce = a + n;
        let ov_s = ps.max(cs);
        let ov_e = pe.min(ce);
        if ov_e > ov_s {
            let ov = ov_e - ov_s;
            let mn = n.min(w.text.len());
            if mn > 0 && ov * 100 >= mn * 78 {
                if salience > w.salience {
                    w.salience = salience;
                }
                return;
            }
        }
    }
    let text = String::from_utf8_lossy(&src[a..a + n]).into_owned();
    let novel_words = count_novel_words(text.as_bytes(), tf);
    plan.wins.push(FocusWin {
        text,
        novel_words,
        start_off: a as u32,
        kind,
        salience,
    });
}

fn focal_bounds(
    body: &[u8],
    win_s: usize,
    win_e: usize,
    mut abs_peak: usize,
) -> (usize, usize) {
    if abs_peak < win_s || abs_peak >= win_e {
        abs_peak = win_s + (win_e - win_s) / 2;
    }
    let mut ls = abs_peak;
    while ls > win_s && body[ls - 1] != b'\n' && (abs_peak - ls) < 120 {
        ls -= 1;
    }
    let mut le = abs_peak;
    while le < win_e && body[le] != b'\n' && (le - abs_peak) < 140 {
        le += 1;
    }
    if le - ls < 48 {
        if le + 1 < win_e && body[le] == b'\n' {
            let mut le2 = le + 1;
            while le2 < win_e && body[le2] != b'\n' && (le2 - ls) < 190 {
                le2 += 1;
            }
            le = le2;
        }
        if le - ls < 48 && ls > win_s + 1 && body[ls - 1] == b'\n' {
            let mut ls2 = ls - 1;
            while ls2 > win_s && body[ls2 - 1] != b'\n' && (le - ls2) < 190 {
                ls2 -= 1;
            }
            ls = ls2;
        }
    }
    if le - ls > 190 {
        let mut ns = if abs_peak > ls + 80 {
            abs_peak - 80
        } else {
            ls
        };
        while ns > ls && !body[ns].is_ascii_whitespace() {
            ns -= 1;
        }
        let mut ne = (ns + 190).min(le);
        while ne > ns + 48 && ne < le && !body[ne].is_ascii_whitespace() {
            ne -= 1;
        }
        ls = ns;
        le = ne;
    }
    (ls.min(body.len()), le.min(body.len()))
}

pub fn prompt_extract_windows<F>(
    body: &str,
    had_xml_wrapper: bool,
    had_user_intent_tag: bool,
    stripped_empty: bool,
    tf: &PromptTfMap,
    idf_cb: F,
) -> FocusPlan
where
    F: Fn(&str) -> (f32, bool),
{
    let mut plan = FocusPlan {
        wins: Vec::new(),
        had_xml_wrapper,
        had_user_intent_tag,
        stripped_empty,
        is_long_unstructured: false,
        focused_len: body.len(),
    };
    let b = body.as_bytes();
    let blen = b.len();
    if stripped_empty || blen == 0 {
        return plan;
    }
    if blen <= FOCUS_LONG_THRESHOLD {
        focus_add_win(
            &mut plan,
            b,
            0,
            blen,
            if had_xml_wrapper {
                WIN_KIND_UNWRAPPED
            } else {
                WIN_KIND_FULL
            },
            10.0,
            None,
        );
        return plan;
    }
    plan.is_long_unstructured = true;

    // 1. Extract ?-terminated real question sentences
    let mut qspans: Vec<(usize, usize, f32)> = Vec::new();
    for i in 0..blen {
        if qspans.len() >= 32 {
            break;
        }
        if b[i] != b'?' {
            continue;
        }
        if i + 1 < blen {
            let nxt = b[i + 1];
            if nxt.is_ascii_alphanumeric() || matches!(nxt, b'=' | b'&' | b'/' | b'_') {
                continue;
            }
        }
        let mut in_url = false;
        let mut bk = i;
        while bk > 0 && (i - bk) < 96 {
            if b[bk - 1].is_ascii_whitespace() {
                break;
            }
            if bk >= 3 && &b[bk - 3..bk] == b"://" {
                in_url = true;
                break;
            }
            bk -= 1;
        }
        if in_url {
            continue;
        }

        let mut s = i;
        while s > 0 && (i - s) < 220 {
            let prev = b[s - 1];
            if prev == b'\n' {
                break;
            }
            if (i - s) >= 20 && matches!(prev, b'.' | b'!' | b'?') && b[s].is_ascii_whitespace() {
                break;
            }
            s -= 1;
        }
        while s < i && b[s].is_ascii_whitespace() {
            s += 1;
        }
        let scan_lim = (s + 48).min(i);
        let mut colon_pos = 0usize;
        for cp in s + 2..scan_lim {
            if b[cp] == b':' && cp + 1 < i && b[cp + 1].is_ascii_whitespace() {
                colon_pos = cp;
            }
        }
        if colon_pos > s && count_content_chars(&b[colon_pos + 1..i + 1]) >= 12 {
            let (pfx_sc, _, _) = score_slice_salience(&b[s..colon_pos], tf, &idf_cb);
            if pfx_sc <= 0.01 {
                s = colon_pos + 1;
                while s < i && b[s].is_ascii_whitespace() {
                    s += 1;
                }
            }
        }
        let ql = (i + 1) - s;
        if count_content_chars(&b[s..s + ql]) < 4 {
            continue;
        }
        let (qsc, _, nov_p) = score_slice_salience(&b[s..s + ql], tf, &idf_cb);
        qspans.push((s, ql, qsc + 0.15 * nov_p));
    }

    if !qspans.is_empty() {
        let mut best_q = 0usize;
        for q in 1..qspans.len() {
            if qspans[q].2 >= qspans[best_q].2 {
                best_q = q;
            }
        }
        focus_add_win(
            &mut plan,
            b,
            qspans[best_q].0,
            qspans[best_q].1,
            WIN_KIND_QUESTION,
            qspans[best_q].2 + 2.0,
            Some(tf),
        );
        let last_q = qspans.len() - 1;
        if last_q != best_q {
            focus_add_win(
                &mut plan,
                b,
                qspans[last_q].0,
                qspans[last_q].1,
                WIN_KIND_QUESTION,
                qspans[last_q].2 + 1.5,
                Some(tf),
            );
        }
        if qspans.len() >= 2 {
            let mut sec_q = None;
            let mut sec_sc = -1.0f32;
            for (q, item) in qspans.iter().enumerate() {
                if q == best_q || q == last_q {
                    continue;
                }
                if item.2 > sec_sc {
                    sec_sc = item.2;
                    sec_q = Some(q);
                }
            }
            if let Some(sq) = sec_q {
                focus_add_win(
                    &mut plan,
                    b,
                    qspans[sq].0,
                    qspans[sq].1,
                    WIN_KIND_QUESTION,
                    qspans[sq].2 + 1.0,
                    Some(tf),
                );
            }
        }
    }

    // 2. Tail paragraph
    {
        let mut te = blen;
        while te > 0 && b[te - 1].is_ascii_whitespace() {
            te -= 1;
        }
        let mut ts = te.saturating_sub(192);
        let mut p = te;
        while p > ts + 16 {
            if b[p - 1] == b'\n' && b[p - 2] == b'\n' && count_content_chars(&b[p..te]) >= 8 {
                ts = p;
                break;
            }
            p -= 1;
        }
        if ts > 0 && !b[ts - 1].is_ascii_whitespace() {
            while ts < te && !b[ts].is_ascii_whitespace() {
                ts += 1;
            }
        }
        let (tsc, _, nov_p) = score_slice_salience(&b[ts..te], tf, &idf_cb);
        focus_add_win(
            &mut plan,
            b,
            ts,
            te - ts,
            WIN_KIND_TAIL,
            tsc + 0.25 * nov_p + 0.5,
            Some(tf),
        );
    }

    // 3. Head paragraph
    {
        let mut hs = 0usize;
        while hs < blen && b[hs].is_ascii_whitespace() {
            hs += 1;
        }
        let mut he = (hs + 192).min(blen);
        for p in hs + 24..he.saturating_sub(1) {
            if b[p] == b'\n' && b[p + 1] == b'\n' {
                he = p;
                break;
            }
        }
        if he < blen && !b[he].is_ascii_whitespace() {
            while he > hs + 32 && !b[he - 1].is_ascii_whitespace() {
                he -= 1;
            }
        }
        let (hsc, _, nov_p) = score_slice_salience(&b[hs..he], tf, &idf_cb);
        focus_add_win(
            &mut plan,
            b,
            hs,
            he - hs,
            WIN_KIND_HEAD,
            hsc + 0.20 * nov_p + 0.2,
            Some(tf),
        );
    }

    // 4. Streaming 48-word sliding windows (stride 24)
    #[derive(Clone, Copy, Default)]
    struct SlideCand {
        ws: usize,
        we: usize,
        peak: usize,
        sc: f32,
    }
    let mut top_cart: Vec<SlideCand> = Vec::new();
    let mut top_novel: Option<SlideCand> = None;

    let mut ring_s = [0usize; 64];
    let mut ring_e = [0usize; 64];
    let mut w_cnt = 0usize;
    let mut next_eval = 48usize;
    let mut pos = 0usize;
    while pos < blen {
        while pos < blen && b[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= blen {
            break;
        }
        let ws = pos;
        while pos < blen && !b[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let we = pos;
        ring_s[w_cnt & 63] = ws;
        ring_e[w_cnt & 63] = we;
        w_cnt += 1;

        if w_cnt == next_eval || pos >= blen {
            let win_w = w_cnt.min(48);
            let mut b0 = ring_s[(w_cnt - win_w) & 63];
            let b1 = ring_e[(w_cnt - 1) & 63];
            if b1 > b0 && b1 - b0 > 1024 {
                b0 = b1 - 1024;
            }
            let (csc, pk_rel, nov_p) = score_slice_salience(&b[b0..b1], tf, &idf_cb);
            let abs_pk = b0 + pk_rel;
            if csc > 0.5 {
                if let Some(ov) = top_cart.iter_mut().find(|c| b0 < c.we && b1 > c.ws) {
                    if csc > ov.sc {
                        *ov = SlideCand {
                            ws: b0,
                            we: b1,
                            peak: abs_pk,
                            sc: csc,
                        };
                    }
                } else if top_cart.len() < 3 {
                    top_cart.push(SlideCand {
                        ws: b0,
                        we: b1,
                        peak: abs_pk,
                        sc: csc,
                    });
                } else if let Some(mi) = top_cart
                    .iter()
                    .enumerate()
                    .min_by(|a, b| a.1.sc.total_cmp(&b.1.sc))
                    .map(|(idx, _)| idx)
                {
                    if csc > top_cart[mi].sc {
                        top_cart[mi] = SlideCand {
                            ws: b0,
                            we: b1,
                            peak: abs_pk,
                            sc: csc,
                        };
                    }
                }
            }
            if top_novel.is_none_or(|tn| nov_p > tn.sc) {
                top_novel = Some(SlideCand {
                    ws: b0,
                    we: b1,
                    peak: abs_pk,
                    sc: nov_p,
                });
            }
            if w_cnt == next_eval {
                next_eval += 24;
            }
        }
    }

    top_cart.sort_by(|a, b| b.sc.total_cmp(&a.sc));
    let has_good_novel = top_novel.is_some_and(|tn| tn.sc >= 3.0);
    let cart_lim = if has_good_novel && plan.wins.len() + 1 >= FOCUS_MAX_WINS {
        0
    } else if has_good_novel && top_cart.len() > 2 {
        2
    } else {
        top_cart.len()
    };
    for cand in top_cart.iter().take(cart_lim) {
        if plan.wins.len() >= FOCUS_MAX_WINS {
            break;
        }
        let (fs, fe) = focal_bounds(b, cand.ws, cand.we, cand.peak);
        focus_add_win(
            &mut plan,
            b,
            fs,
            fe - fs,
            WIN_KIND_SLIDE,
            cand.sc,
            Some(tf),
        );
    }
    if let Some(tn) = top_novel {
        if tn.sc >= 3.0 && plan.wins.len() < FOCUS_MAX_WINS {
            let (fs, fe) = focal_bounds(b, tn.ws, tn.we, tn.peak);
            focus_add_win(
                &mut plan,
                b,
                fs,
                fe - fs,
                WIN_KIND_SLIDE,
                0.35 * tn.sc,
                Some(tf),
            );
        }
    }
    plan
}

/// Deterministic sloppy stack-trace & dev-abbreviation hygiene matching `engram_clean_sloppy_prompt`.
pub fn clean_sloppy_prompt(input: &str) -> String {
    let nl_cnt = input.bytes().filter(|&b| b == b'\n').count();
    let stage = if nl_cnt >= 3 {
        let mut st = String::new();
        let mut last_line = "";
        for raw_line in input.split('\n') {
            let trimmed = raw_line.trim_end_matches(['\r', ' ']).trim_start_matches([' ', '\t']);
            if trimmed.is_empty() {
                continue;
            }
            last_line = trimmed;
            let is_boiler = trimmed.contains("node_modules/")
                || trimmed.contains("site-packages/requests")
                || trimmed.contains("/usr/lib/python")
                || trimmed.contains("/usr/local/go/src/runtime")
                || trimmed.starts_with("Checking ")
                || trimmed.starts_with("Compiling ")
                || trimmed.starts_with("Traceback (most recent");
            let is_signal = trimmed.contains("Error")
                || trimmed.contains("Exception")
                || trimmed.contains("error[E")
                || trimmed.contains("panic:")
                || trimmed.contains("Warning:")
                || trimmed.contains("src/")
                || trimmed.contains("middleware/");
            if !is_boiler && is_signal && st.len() + trimmed.len() + 4 < 4096 {
                if !st.is_empty() {
                    st.push_str(" | ");
                }
                st.push_str(trimmed);
            }
        }
        if !last_line.is_empty() && st.len() + last_line.len() + 4 < 4096 {
            if !st.is_empty() {
                st.push_str(" | ");
            }
            st.push_str(last_line);
        }
        if st.len() < 10 {
            input[..input.floor_char_boundary(input.len().min(4095))].to_string()
        } else {
            st
        }
    } else {
        input[..input.floor_char_boundary(input.len().min(4095))].to_string()
    };

    const MAP: &[(&str, &str)] = &[
        ("hdr", "header"),
        ("hdrs", "headers"),
        ("req", "request"),
        ("resp", "response"),
        ("err", "error"),
        ("cfg", "config"),
        ("mw", "middleware"),
        ("auth", "authorization"),
        ("dflt", "default"),
        ("env", "environment"),
        ("throtl", "throttle"),
        ("msg", "message"),
    ];

    let sb = stage.as_bytes();
    let mut out = String::with_capacity(sb.len() + 32);
    let mut i = 0;
    while i < sb.len() {
        if sb[i].is_ascii_alphanumeric() || sb[i] == b'_' {
            let st = i;
            while i < sb.len() && (sb[i].is_ascii_alphanumeric() || sb[i] == b'_') {
                i += 1;
            }
            let wl = i - st;
            let in_hyphen_cid = (st > 0 && sb[st - 1] == b'-') || (i < sb.len() && sb[i] == b'-');
            let word = &stage[st..i];
            let rep = if wl <= 6 && !in_hyphen_cid {
                let low = word.to_ascii_lowercase();
                MAP.iter().find(|&&(a, _)| a == low).map(|&(_, full)| full)
            } else {
                None
            };
            if let Some(r) = rep {
                out.push_str(r);
            } else {
                out.push_str(word);
            }
        } else {
            // Preserve valid UTF-8 chars cleanly
            let ch = stage[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}
