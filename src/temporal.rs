//! Deterministic Temporal & Conditional Scope Validity (100% parity with `engram_temporal.h`).

use crate::hash::fnv1a_64;
use crate::os::now_epoch;

pub const MAX_SCOPE_TAGS: usize = 16;
pub const MAX_SCOPE_BYTES: usize = 256;
pub const MAX_TAG_LEN: usize = 48;

#[derive(Debug, Clone, Default)]
pub struct QueryFilter {
    pub as_of_epoch: i64,
    pub has_as_of: bool,
    pub scope_bloom: u64,
    pub tags: Vec<String>,
}

#[inline]
pub fn scope_tag_bit(tag: &[u8]) -> u64 {
    let h = fnv1a_64(tag);
    let b1 = 1u64 << (h & 63);
    let b2 = 1u64 << ((h >> 17) & 63);
    b1 | b2
}

#[inline]
pub fn is_leap_year(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

#[inline]
pub fn days_in_month(y: i64, m: i32) -> i32 {
    const DIM: [i32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&m) {
        return 0;
    }
    if m == 2 && is_leap_year(y) {
        return 29;
    }
    DIM[(m - 1) as usize]
}

/// Howard Hinnant's exact days-from-civil (1970-01-01 -> 0).
#[inline]
pub fn days_from_civil(mut y: i64, m: u32, d: u32) -> i64 {
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Format UTC epoch seconds back to ISO-8601 `YYYY-MM-DD`.
pub fn format_epoch_ymd(epoch: i64) -> String {
    if epoch == 0 {
        return String::new();
    }
    let ep = epoch.clamp(-62_167_219_200, 253_402_300_799);
    let qd = if ep >= 0 {
        ep / 86_400
    } else {
        (ep - 86_399) / 86_400
    };
    let z = qd + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{:04}-{:02}-{:02}", y.clamp(0, 9999), m, d)
}

pub fn format_epoch_utc_iso(epoch: i64) -> String {
    let qd = if epoch >= 0 {
        epoch / 86_400
    } else {
        (epoch - 86_399) / 86_400
    };
    let mut rem = epoch - qd * 86_400;
    if rem < 0 {
        rem += 86_400;
    }
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let ymd = if epoch == 0 {
        "1970-01-01".to_string()
    } else {
        format_epoch_ymd(epoch)
    };
    format!("{ymd}T{hh:02}:{mm:02}:{ss:02}Z")
}

#[inline]
pub fn intervals_are_disjoint(a_from: i64, a_until: i64, b_from: i64, b_until: i64) -> bool {
    if a_until != 0 && b_from != 0 && a_until < b_from {
        return true;
    }
    if b_until != 0 && a_from != 0 && b_until < a_from {
        return true;
    }
    false
}

/// Parse ISO-8601 date/datetime or integer Unix epoch into UTC epoch seconds.
/// `day_mode`: 0 = 00:00:00 (`valid_from`), 1 = 23:59:59 (`valid_until`), 2 = 12:00:00 (`--as-of`).
pub fn parse_time_utc(raw: &str, day_mode: i32) -> Option<i64> {
    if raw.len() > 64 {
        return None;
    }
    let s = raw.trim();
    if s.is_empty()
        || s == "-"
        || s == "0"
        || s.eq_ignore_ascii_case("all")
        || s.eq_ignore_ascii_case("none")
    {
        return Some(0);
    }
    let b = s.as_bytes();
    let len = b.len();

    // Check ISO-8601 YYYY-MM-DD[T| HH:MM:SS[.frac][Z|+-HH:MM|+-HHMM]]
    if len >= 10
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4] == b'-'
        && b[5].is_ascii_digit()
        && b[6].is_ascii_digit()
        && b[7] == b'-'
        && b[8].is_ascii_digit()
        && b[9].is_ascii_digit()
    {
        let year = (b[0] - b'0') as i64 * 1000
            + (b[1] - b'0') as i64 * 100
            + (b[2] - b'0') as i64 * 10
            + (b[3] - b'0') as i64;
        let mon = (b[5] - b'0') as i32 * 10 + (b[6] - b'0') as i32;
        let day = (b[8] - b'0') as i32 * 10 + (b[9] - b'0') as i32;
        if !(1969..=9999).contains(&year) || !(1..=12).contains(&mon) {
            return None;
        }
        let dim = days_in_month(year, mon);
        if day < 1 || day > dim {
            return None;
        }

        let (mut hh, mut mm, mut ss) = (0i64, 0i64, 0i64);
        let mut tz_offset_sec = 0i64;
        if len == 10 {
            if day_mode == 1 {
                hh = 23;
                mm = 59;
                ss = 59;
            } else if day_mode == 2 {
                hh = 12;
            }
        } else if len >= 19
            && matches!(b[10], b'T' | b't' | b' ')
            && b[11].is_ascii_digit()
            && b[12].is_ascii_digit()
            && b[13] == b':'
            && b[14].is_ascii_digit()
            && b[15].is_ascii_digit()
            && b[16] == b':'
            && b[17].is_ascii_digit()
            && b[18].is_ascii_digit()
        {
            hh = ((b[11] - b'0') * 10 + (b[12] - b'0')) as i64;
            mm = ((b[14] - b'0') * 10 + (b[15] - b'0')) as i64;
            ss = ((b[17] - b'0') * 10 + (b[18] - b'0')) as i64;
            if hh > 23 || mm > 59 || ss > 59 {
                return None;
            }
            let mut p = 19usize;
            if p < len && b[p] == b'.' {
                p += 1;
                let mut frac_d = 0usize;
                while p < len && b[p].is_ascii_digit() {
                    p += 1;
                    frac_d += 1;
                }
                if frac_d == 0 || frac_d > 9 {
                    return None;
                }
            }
            if p < len {
                if matches!(b[p], b'Z' | b'z') {
                    p += 1;
                } else if matches!(b[p], b'+' | b'-') {
                    let sign = if b[p] == b'+' { 1i64 } else { -1i64 };
                    p += 1;
                    let (tzh, tzm) = if p + 5 == len
                        && b[p].is_ascii_digit()
                        && b[p + 1].is_ascii_digit()
                        && b[p + 2] == b':'
                        && b[p + 3].is_ascii_digit()
                        && b[p + 4].is_ascii_digit()
                    {
                        let h = ((b[p] - b'0') * 10 + (b[p + 1] - b'0')) as i64;
                        let m = ((b[p + 3] - b'0') * 10 + (b[p + 4] - b'0')) as i64;
                        p += 5;
                        (h, m)
                    } else if p + 4 == len
                        && b[p].is_ascii_digit()
                        && b[p + 1].is_ascii_digit()
                        && b[p + 2].is_ascii_digit()
                        && b[p + 3].is_ascii_digit()
                    {
                        let h = ((b[p] - b'0') * 10 + (b[p + 1] - b'0')) as i64;
                        let m = ((b[p + 2] - b'0') * 10 + (b[p + 3] - b'0')) as i64;
                        p += 4;
                        (h, m)
                    } else {
                        return None;
                    };
                    if !(0..=59).contains(&tzm) {
                        return None;
                    }
                    let total_min = sign * (tzh * 60 + tzm);
                    if !(-12 * 60..=14 * 60).contains(&total_min) {
                        return None;
                    }
                    tz_offset_sec = total_min * 60;
                } else {
                    return None;
                }
            }
            if p != len {
                return None;
            }
        } else {
            return None;
        }
        let days = days_from_civil(year, mon as u32, day as u32);
        return Some(days * 86_400 + hh * 3600 + mm * 60 + ss - tz_offset_sec);
    }

    // Raw 64-bit integer Unix epoch (1969..9999)
    let mut i = 0;
    let mut neg = false;
    if b[0] == b'-' {
        neg = true;
        i = 1;
    } else if b[0] == b'+' {
        i = 1;
    }
    if i >= len || len - i > 15 {
        return None;
    }
    let mut acc: u64 = 0;
    for &ch in &b[i..] {
        if !ch.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (ch - b'0') as u64;
        if acc > 253_402_300_799 {
            return None;
        }
    }
    if neg && acc > 31_536_000 {
        return None;
    }
    Some(if neg { -(acc as i64) } else { acc as i64 })
}

#[inline]
pub fn scope_char_ok(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b':' | b'-' | b'_' | b'.' | b'/')
}

pub fn normalize_scope_tags(raw: &str) -> (String, u64) {
    let b = raw.as_bytes();
    let mut tags: Vec<String> = Vec::new();
    let mut i = 0;
    while i < b.len() && tags.len() < MAX_SCOPE_TAGS {
        while i < b.len()
            && matches!(
                b[i],
                b',' | b';' | b' ' | b'\t' | b'[' | b']' | b'"' | b'\''
            )
        {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let mut tbuf = Vec::with_capacity(MAX_TAG_LEN);
        while i < b.len() && !matches!(b[i], b',' | b';' | b']' | b'"' | b'\'') {
            let c = b[i];
            i += 1;
            if scope_char_ok(c) && tbuf.len() + 1 < MAX_TAG_LEN {
                tbuf.push(c.to_ascii_lowercase());
            }
        }
        while let Some(&last) = tbuf.last() {
            if last == b':' || last == b'-' {
                tbuf.pop();
            } else {
                break;
            }
        }
        if tbuf.is_empty() || tbuf == b"-" {
            continue;
        }
        if let Ok(ts) = String::from_utf8(tbuf) {
            if !tags.iter().any(|x| x == &ts) {
                tags.push(ts);
            }
        }
    }
    tags.sort();
    let mut bloom = 0u64;
    let mut csv = String::new();
    for (idx, t) in tags.iter().enumerate() {
        bloom |= scope_tag_bit(t.as_bytes());
        if idx > 0 && csv.len() + 1 < MAX_SCOPE_BYTES {
            csv.push(',');
        }
        let avail = (MAX_SCOPE_BYTES - 1).saturating_sub(csv.len());
        if avail > 0 {
            let take = t.len().min(avail);
            csv.push_str(&t[..take]);
        }
    }
    (csv, bloom)
}

impl QueryFilter {
    pub fn init(
        as_of_str: Option<&str>,
        scope_str: Option<&str>,
        default_now_if_empty: bool,
    ) -> Option<Self> {
        let mut qf = Self::default();
        if let Some(s) = as_of_str {
            if !s.is_empty() {
                let ep = parse_time_utc(s, 2)?;
                qf.as_of_epoch = ep;
                let ts = s.trim();
                let is_disabled = ts.is_empty()
                    || ts == "-"
                    || ts == "0"
                    || ts.eq_ignore_ascii_case("all")
                    || ts.eq_ignore_ascii_case("none");
                qf.has_as_of = !is_disabled;
            } else if default_now_if_empty {
                qf.as_of_epoch = now_epoch();
                qf.has_as_of = true;
            }
        } else if default_now_if_empty {
            qf.as_of_epoch = now_epoch();
            qf.has_as_of = true;
        }

        if let Some(sc) = scope_str {
            if !sc.is_empty() && sc != "-" {
                let (norm_csv, bloom) = normalize_scope_tags(sc);
                qf.scope_bloom = bloom;
                for part in norm_csv.split(',') {
                    if !part.is_empty() && part.len() < MAX_TAG_LEN && qf.tags.len() < MAX_SCOPE_TAGS
                    {
                        qf.tags.push(part.to_string());
                    }
                }
            }
        }
        Some(qf)
    }

    pub fn matches_slot(
        &self,
        valid_from_epoch: i64,
        valid_until_epoch: i64,
        slot_scope_bloom: u64,
        slot_scope_csv: &str,
    ) -> bool {
        if self.has_as_of || self.as_of_epoch != 0 {
            if valid_from_epoch != 0 && self.as_of_epoch < valid_from_epoch {
                return false;
            }
            if valid_until_epoch != 0 && self.as_of_epoch > valid_until_epoch {
                return false;
            }
        }
        if !self.tags.is_empty() && !slot_scope_csv.is_empty() {
            if slot_scope_bloom != 0 && (slot_scope_bloom & !self.scope_bloom) != 0 {
                return false;
            }
            for tag in slot_scope_csv.split(',') {
                if tag.is_empty() {
                    continue;
                }
                if !self.tags.iter().any(|t| t == tag) {
                    return false;
                }
            }
        }
        true
    }
}
