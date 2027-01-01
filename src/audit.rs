use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::hash::{from_hex_exact, sha256_hex, to_hex_lower, SHA256_GENESIS_HEX};
use crate::os::{now_epoch, now_ms, FileLock};
use crate::temporal::format_epoch_utc_iso;

pub const AUDIT_GENESIS_HASH: &str = SHA256_GENESIS_HEX;

#[derive(Debug, Clone)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub entries_verified: u64,
    pub error_line: u64,
    pub error_reason: &'static str,
    pub head_hash: String,
    pub wall_ms: f64,
}

fn sanitize_field(src: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(src.len().min(max_len));
    for &b in src.as_bytes() {
        if out.len() >= max_len {
            break;
        }
        if b < 0x20 || b == 0x7f || b == b'|' {
            out.push('_');
        } else {
            out.push(b as char);
        }
    }
    // Re-decode UTF-8 safely when non-ASCII bytes existed
    let mut clean_bytes = Vec::with_capacity(src.len().min(max_len));
    for &b in src.as_bytes() {
        if clean_bytes.len() >= max_len {
            break;
        }
        if b < 0x20 || b == 0x7f || b == b'|' {
            clean_bytes.push(b'_');
        } else {
            clean_bytes.push(b);
        }
    }
    String::from_utf8_lossy(&clean_bytes).into_owned()
}

pub fn compute_entry_hash(
    seq: u64,
    ts_utc: &str,
    event: &str,
    actor: &str,
    target: &str,
    detail: &str,
    prev_hash: &str,
) -> String {
    let mut pre = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        seq,
        ts_utc,
        event,
        actor,
        target,
        detail,
        if prev_hash.is_empty() {
            AUDIT_GENESIS_HASH
        } else {
            prev_hash
        }
    );
    if pre.len() > 1023 {
        let mut end = 1023;
        while end > 0 && !pre.is_char_boundary(end) {
            end -= 1;
        }
        pre.truncate(end);
    }
    sha256_hex(pre.as_bytes())
}

fn read_tail(audit_path: &Path) -> (u64, String) {
    let Ok(mut f) = File::open(audit_path) else {
        return (0, AUDIT_GENESIS_HASH.to_string());
    };
    let Ok(sz) = f.seek(SeekFrom::End(0)) else {
        return (0, AUDIT_GENESIS_HASH.to_string());
    };
    if sz == 0 {
        return (0, AUDIT_GENESIS_HASH.to_string());
    }
    let seek_off = sz.saturating_sub(2048);
    if f.seek(SeekFrom::Start(seek_off)).is_err() {
        return (0, AUDIT_GENESIS_HASH.to_string());
    }
    let mut buf = Vec::new();
    let _ = f.take(2048).read_to_end(&mut buf);
    while let Some(&b) = buf.last() {
        if b == b'\n' || b == b'\r' || b == b' ' {
            buf.pop();
        } else {
            break;
        }
    }
    if buf.is_empty() {
        return (0, AUDIT_GENESIS_HASH.to_string());
    }
    let start = buf
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let last_ln = String::from_utf8_lossy(&buf[start..]);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&last_ln) {
        let seq = v.get("seq").and_then(|x| x.as_u64());
        let eh = v.get("entry_hash").and_then(|x| x.as_str());
        if let (Some(s), Some(h)) = (seq, eh) {
            if h.len() == 64 {
                return (s, h.to_string());
            }
        }
    }
    (0, AUDIT_GENESIS_HASH.to_string())
}

fn push_json_str(dst: &mut String, s: &str) {
    dst.push('"');
    for ch in s.chars() {
        match ch {
            '"' => dst.push_str("\\\""),
            '\\' => dst.push_str("\\\\"),
            '\n' => dst.push_str("\\n"),
            '\r' => dst.push_str("\\r"),
            '\t' => dst.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                dst.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => dst.push(c),
        }
    }
    dst.push('"');
}

pub fn audit_append(
    audit_path: &Path,
    event: &str,
    actor: Option<&str>,
    target: &str,
    detail: &str,
) -> io::Result<String> {
    if let Some(parent) = audit_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let lock_path = PathBuf::from(format!("{}.lock", audit_path.display()));
    let _lock = FileLock::open(&lock_path, true, false).ok();

    // Crash recovery under lock: truncate trailing non-newline-terminated fragment
    if let Ok(mut rf) = OpenOptions::new().read(true).write(true).open(audit_path) {
        if let Ok(sz) = rf.seek(SeekFrom::End(0)) {
            if sz > 0 {
                let back = sz.min(4096);
                if rf.seek(SeekFrom::Start(sz - back)).is_ok() {
                    let mut tail = vec![0u8; back as usize];
                    if let Ok(rd) = rf.read(&mut tail) {
                        if rd > 0 && tail[rd - 1] != b'\n' {
                            let mut cut = sz - rd as u64;
                            for k in (1..=rd).rev() {
                                if tail[k - 1] == b'\n' {
                                    cut = sz - rd as u64 + k as u64;
                                    break;
                                }
                            }
                            let _ = rf.set_len(cut);
                        }
                    }
                }
            }
        }
    }

    let (prev_seq, prev_hash) = read_tail(audit_path);
    let seq = prev_seq + 1;
    let ts = format_epoch_utc_iso(now_epoch());

    let raw_actor = actor
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| std::env::var("USER").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("USERNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "dotengram".to_string());

    let s_ev = sanitize_field(event, 63);
    let s_act = sanitize_field(&raw_actor, 95);
    let s_tgt = sanitize_field(target, 239);
    let s_det = sanitize_field(detail, 239);

    let entry_hash = compute_entry_hash(seq, &ts, &s_ev, &s_act, &s_tgt, &s_det, &prev_hash);

    let mut line = String::with_capacity(512);
    line.push_str(&format!("{{\"seq\":{},\"ts_utc\":", seq));
    push_json_str(&mut line, &ts);
    line.push_str(",\"event\":");
    push_json_str(&mut line, &s_ev);
    line.push_str(",\"actor\":");
    push_json_str(&mut line, &s_act);
    line.push_str(",\"target\":");
    push_json_str(&mut line, &s_tgt);
    line.push_str(",\"detail\":");
    push_json_str(&mut line, &s_det);
    line.push_str(",\"prev_hash\":");
    push_json_str(&mut line, &prev_hash);
    line.push_str(",\"entry_hash\":");
    push_json_str(&mut line, &entry_hash);
    line.push_str("}\n");

    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path)?;
    f.write_all(line.as_bytes())?;
    let _ = f.sync_all();
    Ok(entry_hash)
}

pub fn audit_auto_log(near_path: &Path, event: &str, target: &str, detail: &str) {
    let dir = near_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new(".dotengram"));
    let ap = dir.join("audit.jsonl");
    let _ = audit_append(&ap, event, None, target, detail);
}

pub fn audit_verify_line(
    line: &str,
    expected_seq: u64,
    expected_prev_hash: &str,
) -> Result<String, &'static str> {
    let v: serde_json::Value =
        serde_json::from_str(line).map_err(|_| "malformed_json")?;
    let obj = v.as_object().ok_or("malformed_json")?;
    let seq = obj
        .get("seq")
        .and_then(|x| x.as_u64())
        .ok_or("malformed_json")?;
    let ts = obj
        .get("ts_utc")
        .and_then(|x| x.as_str())
        .ok_or("malformed_json")?;
    let ev = obj
        .get("event")
        .and_then(|x| x.as_str())
        .ok_or("malformed_json")?;
    let act = obj
        .get("actor")
        .and_then(|x| x.as_str())
        .ok_or("malformed_json")?;
    let tgt = obj
        .get("target")
        .and_then(|x| x.as_str())
        .ok_or("malformed_json")?;
    let ph = obj
        .get("prev_hash")
        .and_then(|x| x.as_str())
        .ok_or("malformed_json")?;
    let eh = obj
        .get("entry_hash")
        .and_then(|x| x.as_str())
        .ok_or("malformed_json")?;
    let det = obj.get("detail").and_then(|x| x.as_str()).unwrap_or("");

    if seq != expected_seq {
        return Err("seq_gap");
    }
    if ph.len() != 64 || ph != expected_prev_hash {
        return Err("prev_hash_mismatch");
    }
    let calc = compute_entry_hash(seq, ts, ev, act, tgt, det, ph);
    if eh.len() != 64 || eh != calc {
        return Err("hash_mismatch");
    }
    Ok(calc)
}

pub fn audit_verify_file(audit_path: &Path) -> AuditVerifyResult {
    let t0 = now_ms();
    let mut res = AuditVerifyResult {
        valid: false,
        entries_verified: 0,
        error_line: 0,
        error_reason: "ok",
        head_hash: AUDIT_GENESIS_HASH.to_string(),
        wall_ms: 0.0,
    };

    let Ok(f) = File::open(audit_path) else {
        res.error_reason = "file_not_found";
        res.wall_ms = now_ms() - t0;
        return res;
    };
    let mut reader = BufReader::with_capacity(65536, f);
    let mut buf = Vec::with_capacity(4096);
    let mut exp_prev = AUDIT_GENESIS_HASH.to_string();
    let mut line_no: u64 = 0;
    let mut exp_seq: u64 = 1;
    let mut total_bytes_seen: usize = 0;
    res.valid = true;

    loop {
        buf.clear();
        let rd = match reader.read_until(b'\n', &mut buf) {
            Ok(n) => n,
            Err(_) => {
                res.valid = false;
                res.error_line = line_no + 1;
                res.error_reason = "io_error";
                break;
            }
        };
        if rd == 0 {
            break;
        }
        total_bytes_seen += rd;
        line_no += 1;
        if buf.contains(&0u8) {
            res.valid = false;
            res.error_line = line_no;
            res.error_reason = "embedded_nul_byte";
            break;
        }
        if buf.len() >= 4096 {
            res.valid = false;
            res.error_line = line_no;
            res.error_reason = "oversized_line";
            break;
        }
        let mut slice = buf.as_slice();
        if line_no == 1 && slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
            slice = &slice[3..];
        }
        let Ok(s) = std::str::from_utf8(slice) else {
            res.valid = false;
            res.error_line = line_no;
            res.error_reason = "malformed_json";
            break;
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        match audit_verify_line(trimmed, exp_seq, &exp_prev) {
            Ok(cur_hash) => {
                exp_prev = cur_hash.clone();
                res.head_hash = cur_hash;
                res.entries_verified += 1;
                exp_seq += 1;
            }
            Err(reason) => {
                res.valid = false;
                res.error_line = line_no;
                res.error_reason = reason;
                break;
            }
        }
    }

    if res.valid && total_bytes_seen > 0 && res.entries_verified == 0 {
        res.valid = false;
        res.error_line = 1;
        res.error_reason = "no_valid_entries";
    }
    res.wall_ms = now_ms() - t0;
    res
}

// =========================================================================
// Ed25519 (RFC 8032 strict canonical & low-order-point hardened)
// =========================================================================

pub fn ed25519_random_seed() -> io::Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| io::Error::other(format!("OS CSPRNG error: {}", e)))?;
    Ok(seed)
}

pub fn ed25519_derive_pk(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let sk = SigningKey::from_bytes(seed);
    sk.sign(msg).to_bytes()
}

fn ed_scalar_lt_l(s: &[u8]) -> bool {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    for i in (0..32).rev() {
        if s[i] < L[i] {
            return true;
        }
        if s[i] > L[i] {
            return false;
        }
    }
    false
}

fn ed_fe_is_canonical(enc: &[u8]) -> bool {
    let top = enc[31] & 0x7f;
    if top < 0x7f {
        return true;
    }
    for i in (1..=30).rev() {
        if enc[i] < 0xff {
            return true;
        }
    }
    enc[0] < 0xed
}

fn ed_is_low_order_point(enc: &[u8]) -> bool {
    const LOW_ORDER: [[u8; 32]; 8] = [
        [0x00; 32],
        [
            0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    let mut norm = [0u8; 32];
    norm.copy_from_slice(&enc[..32]);
    norm[31] &= 0x7f;
    LOW_ORDER.iter().any(|lo| lo == &norm)
}

pub fn ed25519_verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    if !ed_scalar_lt_l(&sig[32..64]) {
        return false;
    }
    if !ed_fe_is_canonical(pk) || ed_is_low_order_point(pk) {
        return false;
    }
    if !ed_fe_is_canonical(&sig[0..32]) || ed_is_low_order_point(&sig[0..32]) {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(pk) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(msg, &signature).is_ok()
}

pub fn ed25519_read_hex_file(path: &Path, expected_bytes: usize) -> Option<Vec<u8>> {
    let s = std::fs::read_to_string(path).ok()?;
    from_hex_exact(&s, expected_bytes)
}

pub fn ed25519_write_hex_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut hex = to_hex_lower(data);
    hex.push('\n');
    crate::os::write_atomic_durable(path, hex.as_bytes())
}

pub fn ed25519_rfc8032_selftest() -> bool {
    const VECTORS: &[(&str, &str, &str, usize, &str)] = &[
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            0,
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            1,
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            2,
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    for &(seed_hex, pk_hex, msg_hex, msg_len, sig_hex) in VECTORS {
        let Some(seed_v) = from_hex_exact(seed_hex, 32) else {
            return false;
        };
        let Some(pk_v) = from_hex_exact(pk_hex, 32) else {
            return false;
        };
        let Some(sig_v) = from_hex_exact(sig_hex, 64) else {
            return false;
        };
        let msg = if msg_len > 0 {
            let Some(m) = from_hex_exact(msg_hex, msg_len) else {
                return false;
            };
            m
        } else {
            Vec::new()
        };
        let seed: [u8; 32] = seed_v.try_into().unwrap();
        let exp_pk: [u8; 32] = pk_v.try_into().unwrap();
        let exp_sig: [u8; 64] = sig_v.try_into().unwrap();
        let got_pk = ed25519_derive_pk(&seed);
        if got_pk != exp_pk {
            return false;
        }
        let mut got_sig = ed25519_sign(&seed, &msg);
        if got_sig != exp_sig {
            return false;
        }
        if !ed25519_verify(&got_pk, &msg, &got_sig) {
            return false;
        }
        got_sig[0] ^= 1;
        if ed25519_verify(&got_pk, &msg, &got_sig) {
            return false;
        }
    }
    true
}
