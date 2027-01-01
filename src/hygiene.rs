use std::fs::{File, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use crate::contradict::contradict_score_pair;
use crate::hash::fnv1a_64;
use crate::os::{now_epoch, write_atomic_durable};

pub const USAGE_MAGIC: u32 = 0x3147_5355; // "USG1"
pub const USAGE_DEFAULT_CAP: u32 = 4096;
pub const USAGE_HDR_BYTES: usize = 16;
pub const USAGE_SLOT_BYTES: usize = 24;

pub fn usage_rule_hash(key: &str, text: &str) -> u64 {
    let h = if !key.is_empty() {
        fnv1a_64(key.as_bytes())
    } else if !text.is_empty() {
        fnv1a_64(text.as_bytes())
    } else {
        1
    };
    if h == 0 {
        1
    } else {
        h
    }
}

pub fn derive_usage_path(cart_or_jsonl: &Path) -> PathBuf {
    if let Some(p) = cart_or_jsonl.parent() {
        if !p.as_os_str().is_empty() {
            return p.join("usage.bin");
        }
    }
    PathBuf::from("usage.bin")
}

pub fn derive_archive_path(jsonl_path: &Path) -> PathBuf {
    if let Some(p) = jsonl_path.parent() {
        if !p.as_os_str().is_empty() {
            return p.join("archive.jsonl");
        }
    }
    PathBuf::from("archive.jsonl")
}

fn parse_usage_hdr(b: &[u8]) -> Option<(u32, u32, u32, u32)> {
    if b.len() < USAGE_HDR_BYTES {
        return None;
    }
    let magic = u32::from_le_bytes(b[0..4].try_into().ok()?);
    let version = u32::from_le_bytes(b[4..8].try_into().ok()?);
    let capacity = u32::from_le_bytes(b[8..12].try_into().ok()?);
    let count = u32::from_le_bytes(b[12..16].try_into().ok()?);
    if magic == USAGE_MAGIC
        && version == 1
        && (64..=65536).contains(&capacity)
        && (capacity & (capacity - 1)) == 0
    {
        Some((magic, version, capacity, count))
    } else {
        None
    }
}

pub fn usage_ensure_file(usage_path: &Path) -> bool {
    if let Ok(mut f) = File::open(usage_path) {
        let mut hdr = [0u8; USAGE_HDR_BYTES];
        if f.read_exact(&mut hdr).is_ok() && parse_usage_hdr(&hdr).is_some() {
            return true;
        }
    }
    if let Some(p) = usage_path.parent() {
        if !p.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(p);
        }
    }
    let tot = USAGE_HDR_BYTES + (USAGE_DEFAULT_CAP as usize) * USAGE_SLOT_BYTES;
    let mut buf = vec![0u8; tot];
    buf[0..4].copy_from_slice(&USAGE_MAGIC.to_le_bytes());
    buf[4..8].copy_from_slice(&1u32.to_le_bytes());
    buf[8..12].copy_from_slice(&USAGE_DEFAULT_CAP.to_le_bytes());
    buf[12..16].copy_from_slice(&0u32.to_le_bytes());
    write_atomic_durable(usage_path, &buf).is_ok()
}

pub fn usage_record_hit(
    usage_path: &Path,
    rule_hash64: u64,
    add_count: u64,
    now_ep: i64,
) -> bool {
    if rule_hash64 == 0 {
        return false;
    }
    let now = if now_ep <= 0 { now_epoch() } else { now_ep };
    let add = if add_count == 0 { 1 } else { add_count };
    let f = match OpenOptions::new().read(true).write(true).open(usage_path) {
        Ok(f) => f,
        Err(_) => {
            if !usage_ensure_file(usage_path) {
                return false;
            }
            match OpenOptions::new().read(true).write(true).open(usage_path) {
                Ok(f) => f,
                Err(_) => return false,
            }
        }
    };
    #[cfg(unix)]
    {
        let mut hdr = [0u8; USAGE_HDR_BYTES];
        if f.read_exact_at(&mut hdr, 0).is_err() {
            return false;
        }
        let Some((_, _, capacity, _)) = parse_usage_hdr(&hdr) else {
            return false;
        };
        let mask = capacity - 1;
        let mut idx = ((rule_hash64 ^ (rule_hash64 >> 32)) as u32) & mask;
        for _ in 0..32u32 {
            let off = (USAGE_HDR_BYTES + (idx as usize) * USAGE_SLOT_BYTES) as u64;
            let mut sb = [0u8; USAGE_SLOT_BYTES];
            if f.read_exact_at(&mut sb, off).is_err() {
                break;
            }
            let rh = u64::from_le_bytes(sb[0..8].try_into().unwrap());
            let uc = u64::from_le_bytes(sb[8..16].try_into().unwrap());
            let lu = i64::from_le_bytes(sb[16..24].try_into().unwrap());
            if rh == 0 || rh == rule_hash64 {
                let mut out = [0u8; USAGE_SLOT_BYTES];
                out[0..8].copy_from_slice(&rule_hash64.to_le_bytes());
                out[8..16].copy_from_slice(&uc.saturating_add(add).to_le_bytes());
                out[16..24].copy_from_slice(&lu.max(now).to_le_bytes());
                let _ = f.write_all_at(&out, off);
                return true;
            }
            idx = (idx + 1) & mask;
        }
        false
    }
    #[cfg(not(unix))]
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = f;
        let mut hdr = [0u8; USAGE_HDR_BYTES];
        if f.read_exact(&mut hdr).is_err() {
            return false;
        }
        let Some((_, _, capacity, _)) = parse_usage_hdr(&hdr) else {
            return false;
        };
        let mask = capacity - 1;
        let mut idx = ((rule_hash64 ^ (rule_hash64 >> 32)) as u32) & mask;
        for _ in 0..32u32 {
            let off = (USAGE_HDR_BYTES + (idx as usize) * USAGE_SLOT_BYTES) as u64;
            if f.seek(SeekFrom::Start(off)).is_err() {
                break;
            }
            let mut sb = [0u8; USAGE_SLOT_BYTES];
            if f.read_exact(&mut sb).is_err() {
                break;
            }
            let rh = u64::from_le_bytes(sb[0..8].try_into().unwrap());
            let uc = u64::from_le_bytes(sb[8..16].try_into().unwrap());
            let lu = i64::from_le_bytes(sb[16..24].try_into().unwrap());
            if rh == 0 || rh == rule_hash64 {
                let mut out = [0u8; USAGE_SLOT_BYTES];
                out[0..8].copy_from_slice(&rule_hash64.to_le_bytes());
                out[8..16].copy_from_slice(&uc.saturating_add(add).to_le_bytes());
                out[16..24].copy_from_slice(&lu.max(now).to_le_bytes());
                if f.seek(SeekFrom::Start(off)).is_ok() {
                    let _ = f.write_all(&out);
                }
                return true;
            }
            idx = (idx + 1) & mask;
        }
        false
    }
}

pub fn usage_lookup_mem(buf: &[u8], rule_hash64: u64) -> Option<(u64, i64)> {
    if rule_hash64 == 0 {
        return None;
    }
    let (_, _, capacity, _) = parse_usage_hdr(buf)?;
    let need = USAGE_HDR_BYTES + (capacity as usize) * USAGE_SLOT_BYTES;
    if need > buf.len() {
        return None;
    }
    let mask = capacity - 1;
    let mut idx = ((rule_hash64 ^ (rule_hash64 >> 32)) as u32) & mask;
    for _ in 0..32u32 {
        let off = USAGE_HDR_BYTES + (idx as usize) * USAGE_SLOT_BYTES;
        let rh = u64::from_le_bytes(buf[off..off + 8].try_into().ok()?);
        if rh == 0 {
            return None;
        }
        if rh == rule_hash64 {
            let uc = u64::from_le_bytes(buf[off + 8..off + 16].try_into().ok()?);
            let lu = i64::from_le_bytes(buf[off + 16..off + 24].try_into().ok()?);
            return Some((uc, lu));
        }
        idx = (idx + 1) & mask;
    }
    None
}

fn contains_ci(hay: &str, ndl: &str) -> bool {
    if ndl.is_empty() || ndl.len() > hay.len() {
        return false;
    }
    let hb = hay.as_bytes();
    let nb = ndl.as_bytes();
    for i in 0..=hb.len() - nb.len() {
        if hb[i..i + nb.len()]
            .iter()
            .zip(nb.iter())
            .all(|(&a, &b)| a.eq_ignore_ascii_case(&b))
        {
            return true;
        }
    }
    false
}

fn is_word_ch(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn contains_word_ci(hay: &str, ndl: &str) -> bool {
    if ndl.is_empty() || ndl.len() > hay.len() {
        return false;
    }
    let hb = hay.as_bytes();
    let nb = ndl.as_bytes();
    let need_l = is_word_ch(nb[0]);
    let need_r = is_word_ch(nb[nb.len() - 1]);
    for i in 0..=hb.len() - nb.len() {
        if hb[i..i + nb.len()]
            .iter()
            .zip(nb.iter())
            .all(|(&a, &b)| a.eq_ignore_ascii_case(&b))
        {
            let l_ok = !need_l || i == 0 || !is_word_ch(hb[i - 1]);
            let r_ok = !need_r || i + nb.len() >= hb.len() || !is_word_ch(hb[i + nb.len()]);
            if l_ok && r_ok {
                return true;
            }
        }
    }
    false
}

pub fn hygiene_is_immune(key: &str, text: &str, scope_tags: &str) -> bool {
    if !scope_tags.is_empty() {
        const IMM_SCOPES: &[&str] = &[
            "pinned",
            "critical",
            "invariant",
            "priority:high",
            "org",
            "locked",
            "security",
            "compliance",
            "safety",
            "immutable",
        ];
        for s in IMM_SCOPES {
            if contains_word_ci(scope_tags, s) {
                return true;
            }
        }
    }
    if !key.is_empty() {
        const IMM_KEYS: &[&str] = &[
            "org_",
            "sec_",
            "inv_",
            "crit_",
            "pin_",
            "safety_",
            "compliance_",
            "gdpr_",
            "hipaa_",
            "map_",
        ];
        let kl = key.to_ascii_lowercase();
        for p in IMM_KEYS {
            if kl.starts_with(p) {
                return true;
            }
        }
    }
    if !text.is_empty() {
        const IMM_TEXT: &[&str] = &[
            "[locked:1]",
            "never",
            "must not",
            "do not",
            "prod",
            "production",
            "gdpr",
            "hipaa",
            "soc2",
            "sox",
            "pci-dss",
            "security",
            "backup",
            "backups",
            "breach",
            "password",
            "passwords",
            "secret",
            "secrets",
            "private key",
            "signing key",
            "cryptographic",
            "ed25519",
            "encryption",
            "encrypted",
            "tls",
            "mtls",
            "immutable",
            "biosafety",
            "bsl-",
            "hazard",
            "hazards",
            "sterile",
            "sterilization",
            "sterilize",
            "compliance",
            "audit",
            "audits",
            "invariant:",
            "non-negotiable",
            "catastrophic",
            "disaster recovery",
            "clawback",
            "dual signoff",
            "two-person",
            "kill switch",
            "rate limit",
            "firewall",
        ];
        for t in IMM_TEXT {
            if contains_word_ci(text, t) {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Default)]
pub struct DupSig {
    pub tok_h: Vec<u64>,
    pub exact_norm_h: u64,
    pub digit_sig: u64,
}

pub fn build_dup_sig(text: &str) -> DupSig {
    let mut out = DupSig::default();
    if text.is_empty() {
        return out;
    }
    let bytes = text.as_bytes();
    let mut eh: u64 = 14695981039346656037;
    let mut dh: u64 = 14695981039346656037;
    let mut has_digit = false;
    let mut i = 0usize;
    const DSTOP: &[&str] = &[
        "a", "an", "the", "is", "are", "was", "be", "to", "of", "in", "on", "at", "by", "for",
        "with", "as", "or", "and", "that", "this", "it", "we", "our", "all", "please", "remember",
        "note", "rule", "policy", "always", "use", "using",
    ];
    while i < bytes.len() {
        while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let s = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let wl = i - s;
        if wl == 0 {
            continue;
        }
        let cl = wl.min(47);
        let mut lw = [0u8; 48];
        let mut tok_has_digit = false;
        for k in 0..cl {
            let c = bytes[s + k].to_ascii_lowercase();
            lw[k] = c;
            if c.is_ascii_digit() {
                tok_has_digit = true;
            }
        }
        for &c in &lw[..cl] {
            eh ^= c as u64;
            eh = eh.wrapping_mul(1099511628211);
        }
        eh ^= b' ' as u64;
        eh = eh.wrapping_mul(1099511628211);
        if tok_has_digit {
            has_digit = true;
            for &c in &lw[..cl] {
                dh ^= c as u64;
                dh = dh.wrapping_mul(1099511628211);
            }
            dh ^= b'|' as u64;
            dh = dh.wrapping_mul(1099511628211);
        }
        let tok_str = std::str::from_utf8(&lw[..cl]).unwrap_or("");
        if cl < 2 || DSTOP.contains(&tok_str) {
            continue;
        }
        let eff = if cl >= 5 && lw[cl - 1] == b's' && lw[cl - 2] != b's' {
            cl - 1
        } else {
            cl
        };
        let mut th = fnv1a_64(&lw[..eff]);
        if th == 0 {
            th = 1;
        }
        if !out.tok_h.contains(&th) && out.tok_h.len() < 48 {
            out.tok_h.push(th);
        }
    }
    out.exact_norm_h = eh;
    out.digit_sig = if has_digit { dh } else { 0 };
    out
}

#[allow(clippy::too_many_arguments)]
pub fn dup_similarity(
    a: &DupSig,
    b: &DupSig,
    key_a: &str,
    txt_a: &str,
    key_b: &str,
    txt_b: &str,
    scope_a: &str,
    scope_b: &str,
) -> f32 {
    if scope_a != scope_b {
        return 0.0;
    }
    if a.exact_norm_h != 0 && a.exact_norm_h == b.exact_norm_h {
        return 1.0;
    }
    if a.tok_h.len() < 3 || b.tok_h.len() < 3 {
        return 0.0;
    }
    if a.digit_sig != b.digit_sig {
        return 0.0;
    }
    let inter = a.tok_h.iter().filter(|h| b.tok_h.contains(h)).count();
    let uni = a.tok_h.len() + b.tok_h.len() - inter;
    let jacc = if uni > 0 {
        inter as f32 / uni as f32
    } else {
        0.0
    };
    let min_t = a.tok_h.len().min(b.tok_h.len());
    let max_t = a.tok_h.len().max(b.tok_h.len());
    let contain = if min_t > 0 {
        inter as f32 / min_t as f32
    } else {
        0.0
    };
    let cos_sim = inter as f32 / ((a.tok_h.len() * b.tok_h.len()) as f32).sqrt();

    let cand_sim = if jacc >= 0.85 {
        jacc
    } else if cos_sim >= 0.85 && contain >= 0.85 && max_t * 2 <= min_t * 3 {
        cos_sim
    } else {
        return jacc;
    };

    if inter == a.tok_h.len() && inter == b.tok_h.len() {
        let na = contains_ci(txt_a, " not ")
            || contains_ci(txt_a, "never ")
            || contains_ci(txt_a, "don't ");
        let nb = contains_ci(txt_b, " not ")
            || contains_ci(txt_b, "never ")
            || contains_ci(txt_b, "don't ");
        return if na == nb { 1.0 } else { 0.0 };
    }

    let (cs, _) = contradict_score_pair(key_a, txt_a, key_b, txt_b, 0.0);
    if cs >= 0.55 {
        return 0.0;
    }
    cand_sim
}

fn is_ref_delim(c: u8) -> bool {
    c.is_ascii_whitespace()
        || matches!(
            c,
            b'`' | b'"' | b'\'' | b'(' | b')' | b'[' | b']' | b',' | b';'
        )
}

pub fn has_dead_code_ref(repo_dir: &Path, text: &str) -> Option<String> {
    if repo_dir.as_os_str().is_empty() || text.is_empty() {
        return None;
    }
    const EXTS: &[&str] = &[
        ".py", ".c", ".h", ".ts", ".tsx", ".js", ".jsx", ".rs", ".go", ".sh", ".sql", ".yaml",
        ".yml", ".toml", ".md",
    ];
    let bytes = text.as_bytes();
    let mut found_refs = 0usize;
    let mut missing_refs = 0usize;
    let mut first_dead: Option<String> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && is_ref_delim(bytes[i]) {
            i += 1;
        }
        let s = i;
        while i < bytes.len() && !is_ref_delim(bytes[i]) {
            i += 1;
        }
        let mut wl = i - s;
        if wl == 0 {
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        while wl > 0 && (bytes[s + wl - 1] == b'.' || bytes[s + wl - 1] == b':') {
            wl -= 1;
        }
        if !(5..180).contains(&wl) {
            continue;
        }
        let Ok(tok) = std::str::from_utf8(&bytes[s..s + wl]) else {
            continue;
        };
        if !tok.contains('/')
            || tok.contains("://")
            || tok.contains("..")
            || tok.starts_with('/')
        {
            continue;
        }
        if !EXTS.iter().any(|e| tok.len() > e.len() && tok.ends_with(e)) {
            continue;
        }
        found_refs += 1;
        let full = repo_dir.join(tok);
        if !full.exists() {
            missing_refs += 1;
            if first_dead.is_none() {
                first_dead = Some(tok.to_string());
            }
        }
    }
    if found_refs > 0 && missing_refs == found_refs {
        first_dead
    } else {
        None
    }
}
