use crate::egb::{BertModel, BERT_MAX_SEQ};
use crate::hash::fnv1a_64;

pub const EGB1_QUERY_PREFIX: &str = "Represent this sentence for searching relevant passages: ";

pub fn format_egb1_query(text: &str) -> String {
    let mut end = text.len().min(2000);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(EGB1_QUERY_PREFIX.len() + end);
    out.push_str(EGB1_QUERY_PREFIX);
    out.push_str(&text[..end]);
    out
}

pub fn decode_utf8(s: &[u8], i: usize) -> (u32, usize) {
    let b0 = s[i];
    if b0 < 0x80 {
        return (b0 as u32, 1);
    }
    if (b0 & 0xE0) == 0xC0 && i + 1 < s.len() && (s[i + 1] & 0xC0) == 0x80 {
        let cp = (((b0 & 0x1F) as u32) << 6) | ((s[i + 1] & 0x3F) as u32);
        return (cp, 2);
    }
    if (b0 & 0xF0) == 0xE0
        && i + 2 < s.len()
        && (s[i + 1] & 0xC0) == 0x80
        && (s[i + 2] & 0xC0) == 0x80
    {
        let cp = (((b0 & 0x0F) as u32) << 12)
            | (((s[i + 1] & 0x3F) as u32) << 6)
            | ((s[i + 2] & 0x3F) as u32);
        return (cp, 3);
    }
    if (b0 & 0xF8) == 0xF0
        && i + 3 < s.len()
        && (s[i + 1] & 0xC0) == 0x80
        && (s[i + 2] & 0xC0) == 0x80
        && (s[i + 3] & 0xC0) == 0x80
    {
        let cp = (((b0 & 0x07) as u32) << 18)
            | (((s[i + 1] & 0x3F) as u32) << 12)
            | (((s[i + 2] & 0x3F) as u32) << 6)
            | ((s[i + 3] & 0x3F) as u32);
        return (cp, 4);
    }
    (0xFFFD, 1)
}

pub fn encode_utf8(cp: u32, out: &mut [u8; 4]) -> usize {
    if cp < 0x80 {
        out[0] = cp as u8;
        1
    } else if cp < 0x800 {
        out[0] = (0xC0 | (cp >> 6)) as u8;
        out[1] = (0x80 | (cp & 0x3F)) as u8;
        2
    } else if cp < 0x10000 {
        out[0] = (0xE0 | (cp >> 12)) as u8;
        out[1] = (0x80 | ((cp >> 6) & 0x3F)) as u8;
        out[2] = (0x80 | (cp & 0x3F)) as u8;
        3
    } else {
        out[0] = (0xF0 | (cp >> 18)) as u8;
        out[1] = (0x80 | ((cp >> 12) & 0x3F)) as u8;
        out[2] = (0x80 | ((cp >> 6) & 0x3F)) as u8;
        out[3] = (0x80 | (cp & 0x3F)) as u8;
        4
    }
}

fn wp_lookup(m: &BertModel, s: &[u8]) -> i32 {
    if s.is_empty() {
        return -1;
    }
    let h = fnv1a_64(s);
    let mask = m.hdr.wp_ht_mask;
    let ht = m.wp_ht_bytes();
    let strs = m.wp_str_bytes();
    let mut idx = (h as u32) & mask;
    let mut probes = 0u32;
    while probes <= mask {
        let off = (idx as usize) * 16;
        let tok_id = u32::from_le_bytes(ht[off + 12..off + 16].try_into().unwrap());
        if tok_id == 0xFFFF_FFFF {
            return -1;
        }
        let eh = u64::from_le_bytes(ht[off..off + 8].try_into().unwrap());
        let str_off = u32::from_le_bytes(ht[off + 8..off + 12].try_into().unwrap()) as usize;
        if eh == h && str_off < strs.len() {
            let avail = strs.len() - str_off;
            if s.len() < avail && &strs[str_off..str_off + s.len()] == s && strs[str_off + s.len()] == 0 {
                return if tok_id < m.hdr.vocab_size {
                    tok_id as i32
                } else {
                    -1
                };
            }
        }
        idx = (idx + 1) & mask;
        probes += 1;
    }
    -1
}

#[inline]
fn is_ascii_punct(c: u8) -> bool {
    (33..=47).contains(&c)
        || (58..=64).contains(&c)
        || (91..=96).contains(&c)
        || (123..=126).contains(&c)
}

#[inline]
fn is_cjk_cp(cp: u32) -> bool {
    (0x4E00..=0x9FFF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
}

fn fold_latin_cp(cp: u32, do_lower: bool) -> u32 {
    if !do_lower {
        return cp;
    }
    if (b'A' as u32..=b'Z' as u32).contains(&cp) {
        return cp + (b'a' - b'A') as u32;
    }
    match cp {
        0x00C0..=0x00C5 | 0x00E0..=0x00E5 | 0x0100..=0x0105 => b'a' as u32,
        0x00C7 | 0x00E7 | 0x0106 | 0x0107 | 0x010C | 0x010D => b'c' as u32,
        0x010E..=0x0111 => b'd' as u32,
        0x00C8..=0x00CB | 0x00E8..=0x00EB | 0x0112 | 0x0113 | 0x0118..=0x011B => b'e' as u32,
        0x00CC..=0x00CF | 0x00EC..=0x00EF | 0x012A | 0x012B | 0x0130 | 0x0131 => b'i' as u32,
        0x0141 | 0x0142 => b'l' as u32,
        0x00D1 | 0x00F1 | 0x0143 | 0x0144 | 0x0147 | 0x0148 => b'n' as u32,
        0x00D2..=0x00D6 | 0x00F2..=0x00F6 | 0x00D8 | 0x00F8 | 0x014C | 0x014D | 0x0150 | 0x0151 => {
            b'o' as u32
        }
        0x0158 | 0x0159 => b'r' as u32,
        0x015A | 0x015B | 0x015E..=0x0161 | 0x0218 | 0x0219 => b's' as u32,
        0x0162..=0x0165 | 0x021A | 0x021B => b't' as u32,
        0x00D9..=0x00DC | 0x00F9..=0x00FC | 0x016A | 0x016B | 0x016E..=0x0171 => b'u' as u32,
        0x00DD | 0x00FD | 0x00FF | 0x0178 => b'y' as u32,
        0x0179..=0x017E => b'z' as u32,
        _ => cp,
    }
}

fn wp_encode_word(m: &BertModel, word: &[u8], out: &mut Vec<i32>, max_add: usize) {
    if word.is_empty() || max_add == 0 {
        return;
    }
    if word.len() > 100 {
        out.push(m.hdr.unk_id as i32);
        return;
    }
    let mut sub_ids = [0i32; 64];
    let mut n_sub = 0usize;
    let mut start = 0usize;
    let mut is_bad = false;
    let mut probe = [0u8; 128];
    while start < word.len() {
        let mut end = word.len();
        let mut cur_id = -1i32;
        while start < end {
            let slen = end - start;
            let mut plen = 0usize;
            if start > 0 {
                probe[0] = b'#';
                probe[1] = b'#';
                plen = 2;
            }
            if plen + slen < probe.len() {
                probe[plen..plen + slen].copy_from_slice(&word[start..end]);
                plen += slen;
                cur_id = wp_lookup(m, &probe[..plen]);
                if cur_id >= 0 {
                    break;
                }
            }
            end -= 1;
            while end > start && (word[end] & 0xC0) == 0x80 {
                end -= 1;
            }
        }
        if cur_id < 0 {
            is_bad = true;
            break;
        }
        if n_sub < 64 {
            sub_ids[n_sub] = cur_id;
            n_sub += 1;
        }
        start = end;
    }
    if is_bad || n_sub == 0 {
        out.push(m.hdr.unk_id as i32);
        return;
    }
    let cp = n_sub.min(max_add);
    out.extend_from_slice(&sub_ids[..cp]);
}

pub fn tokenize_wordpiece(m: &BertModel, text: &str, max_len: usize) -> Vec<i32> {
    let cap = max_len.min(m.hdr.max_pos as usize).min(BERT_MAX_SEQ);
    if cap < 2 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(cap.min(128));
    out.push(m.hdr.cls_id as i32);
    let lim = cap - 1;
    let s = text.as_bytes();
    let mut cur_w = [0u8; 256];
    let mut cw = 0usize;
    let do_lower = m.hdr.do_lower_case != 0;

    let mut i = 0usize;
    while i < s.len() && out.len() < lim {
        let (mut cp, step) = decode_utf8(s, i);
        i += step;
        if cp == 0 || cp == 0xFFFD {
            continue;
        }
        if (0xFF01..=0xFF5E).contains(&cp) {
            cp -= 0xFEE0;
        } else if cp == 0x3000 {
            cp = b' ' as u32;
        }
        if do_lower && (0x0300..=0x036F).contains(&cp) {
            continue;
        }
        cp = fold_latin_cp(cp, do_lower);

        let is_ws = matches!(cp, 0x20 | 0x09 | 0x0A | 0x0D | 0x00A0);
        let is_punct = (cp < 128 && is_ascii_punct(cp as u8))
            || matches!(cp, 0x00A7 | 0x00B0 | 0x00B5 | 0x2013 | 0x2014 | 0x20AC);
        let is_cjk = is_cjk_cp(cp);

        if is_ws || is_punct || is_cjk {
            if cw > 0 {
                let rem = lim.saturating_sub(out.len());
                wp_encode_word(m, &cur_w[..cw], &mut out, rem);
                cw = 0;
            }
            if (is_punct || is_cjk) && out.len() < lim {
                let mut pbuf = [0u8; 4];
                let pl = encode_utf8(cp, &mut pbuf);
                let rem = lim.saturating_sub(out.len());
                wp_encode_word(m, &pbuf[..pl], &mut out, rem);
            }
        } else {
            let mut cbuf = [0u8; 4];
            let cl = encode_utf8(cp, &mut cbuf);
            if cw + cl < cur_w.len() - 1 {
                cur_w[cw..cw + cl].copy_from_slice(&cbuf[..cl]);
                cw += cl;
            }
        }
    }
    if cw > 0 && out.len() < lim {
        let rem = lim.saturating_sub(out.len());
        wp_encode_word(m, &cur_w[..cw], &mut out, rem);
    }
    out.push(m.hdr.sep_id as i32);
    out
}
