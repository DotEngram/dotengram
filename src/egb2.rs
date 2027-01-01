use crate::egb::{BertModel, BERT_FLAG_POS_OFF2, BERT_MAX_SEQ};
use crate::egb1::{decode_utf8, encode_utf8};
use crate::hash::fnv1a_32;

fn sp_lookup(m: &BertModel, s: &[u8]) -> Option<(i32, f32)> {
    if s.is_empty() {
        return None;
    }
    let ht = m.sp_ht_bytes()?;
    let strs = m.wp_str_bytes();
    let h = fnv1a_32(s);
    let mask = m.hdr.wp_ht_mask;
    let mut idx = h & mask;
    let mut probes = 0u32;
    while probes <= mask {
        let off = (idx as usize) * 12;
        let tok_id = u32::from_le_bytes(ht[off + 8..off + 12].try_into().unwrap());
        if tok_id == 0xFFFF_FFFF {
            return None;
        }
        let eh = u32::from_le_bytes(ht[off..off + 4].try_into().unwrap());
        let str_off = u32::from_le_bytes(ht[off + 4..off + 8].try_into().unwrap()) as usize;
        if eh == h && str_off < strs.len() {
            let avail = strs.len() - str_off;
            if s.len() < avail
                && &strs[str_off..str_off + s.len()] == s
                && strs[str_off + s.len()] == 0
            {
                if tok_id < m.hdr.vocab_size {
                    let mut sc = m.sp_score(tok_id).unwrap_or(m.sp_unk_score);
                    if !sc.is_finite() {
                        sc = m.sp_unk_score;
                    }
                    return Some((tok_id as i32, sc));
                }
                return None;
            }
        }
        idx = (idx + 1) & mask;
        probes += 1;
    }
    None
}

#[inline]
fn sp_utf8_char_len(s: &[u8], i: usize) -> usize {
    if i >= s.len() {
        return 0;
    }
    let b0 = s[i];
    let cl = if b0 < 0x80 {
        1
    } else if (b0 & 0xE0) == 0xC0 {
        2
    } else if (b0 & 0xF0) == 0xE0 {
        3
    } else if (b0 & 0xF8) == 0xF0 {
        4
    } else {
        1
    };
    cl.min(s.len() - i)
}

fn sp_viterbi_segment(m: &BertModel, chunk: &[u8], out: &mut Vec<i32>, max_add: usize) {
    if chunk.is_empty() || max_add == 0 {
        return;
    }
    let clen = chunk.len().min(512);
    let u = &chunk[..clen];
    let unk = m.hdr.unk_id as i32;
    let mut best_sc = [-1e30f32; 513];
    let mut best_len = [0u16; 513];
    let mut best_id = [unk; 513];
    best_sc[0] = 0.0;

    let mut i = 0usize;
    while i < clen {
        let cl = sp_utf8_char_len(u, i);
        if cl == 0 {
            break;
        }
        if best_sc[i] <= -1e29 {
            i += cl;
            continue;
        }
        let mut found_any = false;
        let mut j = i;
        while j < clen && (j - i) < 48 {
            let step = sp_utf8_char_len(u, j);
            if step == 0 {
                break;
            }
            j += step;
            if let Some((tid, sc)) = sp_lookup(m, &u[i..j]) {
                let cand = best_sc[i] + sc;
                if cand > best_sc[j] {
                    best_sc[j] = cand;
                    best_len[j] = (j - i) as u16;
                    best_id[j] = tid;
                }
                found_any = true;
            }
        }
        if !found_any {
            let cand = best_sc[i] + m.sp_unk_score;
            if cand > best_sc[i + cl] {
                best_sc[i + cl] = cand;
                best_len[i + cl] = cl as u16;
                best_id[i + cl] = unk;
            }
        }
        i += cl;
    }

    let mut rev = [0i32; 513];
    let mut nr = 0usize;
    let mut p = clen;
    while p > 0 && nr < 513 {
        let bl = best_len[p] as usize;
        if bl == 0 || bl > p {
            rev[nr] = unk;
            nr += 1;
            p -= 1;
        } else {
            rev[nr] = best_id[p];
            nr += 1;
            p -= bl;
        }
    }

    let mut added = 0usize;
    let mut last_added: Option<i32> = None;
    for k in (0..nr).rev() {
        if added >= max_add {
            break;
        }
        if rev[k] == unk && last_added == Some(unk) {
            continue;
        }
        out.push(rev[k]);
        last_added = Some(rev[k]);
        added += 1;
    }
}

pub fn tokenize_sentencepiece(m: &BertModel, text: &str, max_len: usize) -> Vec<i32> {
    let pos_off = if (m.hdr.flags & BERT_FLAG_POS_OFF2) != 0 {
        2usize
    } else {
        0usize
    };
    let max_eff = (m.hdr.max_pos as usize).saturating_sub(pos_off);
    let cap = max_len.min(max_eff).min(BERT_MAX_SEQ);
    if cap < 2 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(cap.min(128));
    out.push(m.hdr.cls_id as i32);
    let lim = cap - 1;

    let s = text.as_bytes();
    let mut chunk = [0u8; 512];
    let mut cw = 0usize;
    let mut prev_was_space = false;
    let mut started = false;
    const METASPACE: [u8; 3] = [0xE2, 0x96, 0x81]; // "▁"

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
        let is_sp = matches!(cp, 0x20 | 0x09 | 0x0A | 0x0D);
        if is_sp {
            if prev_was_space {
                continue;
            }
            prev_was_space = true;
            if cw > 0 {
                let rem = lim.saturating_sub(out.len());
                sp_viterbi_segment(m, &chunk[..cw], &mut out, rem);
            }
            chunk[..3].copy_from_slice(&METASPACE);
            cw = 3;
            started = true;
        } else {
            prev_was_space = false;
            if !started {
                chunk[..3].copy_from_slice(&METASPACE);
                cw = 3;
                started = true;
            }
            let mut cbuf = [0u8; 4];
            let cl = encode_utf8(cp, &mut cbuf);
            if cw + cl > 448 {
                let rem = lim.saturating_sub(out.len());
                sp_viterbi_segment(m, &chunk[..cw], &mut out, rem);
                cw = 0;
            }
            if cw + cl < chunk.len() {
                chunk[cw..cw + cl].copy_from_slice(&cbuf[..cl]);
                cw += cl;
            }
        }
    }
    if cw > 0 && out.len() < lim {
        let rem = lim.saturating_sub(out.len());
        sp_viterbi_segment(m, &chunk[..cw], &mut out, rem);
    }
    out.push(m.hdr.sep_id as i32);
    out
}
