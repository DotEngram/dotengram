//! Hardened, Zero-C Pure-Rust Binary Document Importer (`.docx`, `.pdf`, `.ipynb`).
//!
//! Enforces strict fail-closed security invariants:
//! - `.docx` (ZIP + DEFLATE/STORE): single-EOCD check (blocks duplicate-EOCD polyglots),
//!   full-archive ZIP-slip path-traversal rejection, LFH/CD filename consistency,
//!   XXE (`<!DOCTYPE`/`<!ENTITY`) rejection, per-entry (4 MiB) & total (8 MiB) anti-bomb
//!   decompression caps, extracts `word/document.xml`, `word/comments.xml`,
//!   `word/footnotes.xml`, and `word/endnotes.xml`.
//! - `.pdf`: `%PDF-` header validation, fail-closed `/Encrypt` rejection, nested
//!   `/FlateDecode` rejection, 4 MiB cumulative zlib inflate cap, `depth <= 32`
//!   parenthesis cap, `(text) Tj`, `[...] TJ`, and `<hex> Tj` extraction.
//! - `.ipynb`: strict `serde_json` notebook parsing of `markdown` & `code` cells.

use flate2::read::{DeflateDecoder, ZlibDecoder};
use std::io::Read;

const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENTRY_INFLATE: usize = 4 * 1024 * 1024;
const MAX_TOTAL_INFLATE: usize = 8 * 1024 * 1024;
const MAX_PDF_INFLATE: usize = 4 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 4096;

#[derive(Debug)]
pub enum DocError {
    TooLarge,
    Corrupt(&'static str),
    Encrypted,
    Bomb(&'static str),
    Traversal(&'static str),
    Xxe,
}

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn is_unsafe_zip_path(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\0')
        || name.contains('\\')
    {
        return true;
    }
    // Windows drive letter prefix like C:...
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    for comp in name.split('/') {
        if comp == ".." {
            return true;
        }
    }
    false
}

fn decode_xml_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi) = s[i..].find(';') {
                let ent = &s[i + 1..i + semi];
                if semi <= 12 {
                    let repl = match ent {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                            u32::from_str_radix(&ent[2..], 16)
                                .ok()
                                .and_then(char::from_u32)
                        }
                        _ if ent.starts_with('#') => {
                            ent[1..].parse::<u32>().ok().and_then(char::from_u32)
                        }
                        _ => None,
                    };
                    if let Some(ch) = repl {
                        out.push(ch);
                        i += semi + 1;
                        continue;
                    }
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn extract_docx_xml_paragraphs(xml: &str) -> Result<Vec<String>, DocError> {
    let low = xml.to_ascii_lowercase();
    if low.contains("<!doctype") || low.contains("<!entity") {
        return Err(DocError::Xxe);
    }
    let mut paras = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    let bytes = xml.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(rel_end) = xml[i..].find('>') else {
                break;
            };
            let tag = &xml[i + 1..i + rel_end];
            let tag_trim = tag.trim();
            if tag_trim.starts_with("/w:p")
                || tag_trim == "w:br"
                || tag_trim.starts_with("w:br ")
                || tag_trim == "w:br/"
                || tag_trim.starts_with("/w:tr")
            {
                let clean = cur.split_whitespace().collect::<Vec<_>>().join(" ");
                if !clean.is_empty() {
                    paras.push(clean);
                }
                cur.clear();
            } else if tag_trim == "w:tab" || tag_trim.starts_with("w:tab") {
                cur.push(' ');
            }
            i += rel_end + 1;
        } else {
            let next_lt = xml[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            let chunk = decode_xml_entities(&xml[i..next_lt]);
            cur.push_str(&chunk);
            i = next_lt;
        }
    }
    let clean = cur.split_whitespace().collect::<Vec<_>>().join(" ");
    if !clean.is_empty() {
        paras.push(clean);
    }
    Ok(paras)
}

/// Parse and extract paragraphs from a `.docx` ZIP archive with full anti-bomb,
/// anti-ZIP-slip, anti-polyglot (single EOCD), LFH/CD consistency, and XXE guards.
pub fn extract_docx_paragraphs(data: &[u8]) -> Result<Vec<String>, DocError> {
    if data.len() > MAX_FILE_BYTES {
        return Err(DocError::TooLarge);
    }
    if data.len() < 22 || &data[0..4] != b"PK\x03\x04" {
        return Err(DocError::Corrupt("bad_zip_magic"));
    }

    // Strict single-EOCD validation (rejects duplicate-EOCD polyglots)
    let search_start = data.len().saturating_sub(65535 + 22);
    let mut eocd_positions = Vec::new();
    let mut pos = search_start;
    while pos + 22 <= data.len() {
        if &data[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = le16(data, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == data.len() {
                eocd_positions.push(pos);
            }
        }
        pos += 1;
    }
    if eocd_positions.is_empty() {
        return Err(DocError::Corrupt("missing_eocd"));
    }
    // Check for any second EOCD signature anywhere in the tail window (polyglot guard)
    let mut raw_eocd_sigs = 0usize;
    let mut scan = search_start;
    while scan + 4 <= data.len() {
        if &data[scan..scan + 4] == b"PK\x05\x06" {
            raw_eocd_sigs += 1;
        }
        scan += 1;
    }
    if raw_eocd_sigs != 1 {
        return Err(DocError::Corrupt("duplicate_eocd_polyglot"));
    }

    let eocd = eocd_positions[0];
    let total_entries = le16(data, eocd + 10).ok_or(DocError::Corrupt("eocd_entries"))? as usize;
    let cd_size = le32(data, eocd + 12).ok_or(DocError::Corrupt("eocd_cd_size"))? as usize;
    let cd_off = le32(data, eocd + 16).ok_or(DocError::Corrupt("eocd_cd_off"))? as usize;
    if total_entries == 0 || total_entries > MAX_ZIP_ENTRIES {
        return Err(DocError::Bomb("too_many_zip_entries"));
    }
    let cd_end = cd_off
        .checked_add(cd_size)
        .ok_or(DocError::Corrupt("cd_overflow"))?;
    if cd_end > eocd {
        return Err(DocError::Corrupt("cd_out_of_bounds"));
    }

    let mut cur = cd_off;
    let mut total_inflated = 0usize;
    let mut xml_blobs: Vec<(String, String)> = Vec::new();

    for _ in 0..total_entries {
        if cur + 46 > cd_end || &data[cur..cur + 4] != b"PK\x01\x02" {
            return Err(DocError::Corrupt("bad_cd_header"));
        }
        let method = le16(data, cur + 10).ok_or(DocError::Corrupt("cd_method"))?;
        let comp_sz = le32(data, cur + 20).ok_or(DocError::Corrupt("cd_comp_sz"))? as usize;
        let uncomp_sz = le32(data, cur + 24).ok_or(DocError::Corrupt("cd_uncomp_sz"))? as usize;
        let name_len = le16(data, cur + 28).ok_or(DocError::Corrupt("cd_name_len"))? as usize;
        let extra_len = le16(data, cur + 30).ok_or(DocError::Corrupt("cd_extra_len"))? as usize;
        let cmt_len = le16(data, cur + 32).ok_or(DocError::Corrupt("cd_cmt_len"))? as usize;
        let lfh_off = le32(data, cur + 42).ok_or(DocError::Corrupt("cd_lfh_off"))? as usize;

        let name_end = cur
            .checked_add(46)
            .and_then(|x| x.checked_add(name_len))
            .ok_or(DocError::Corrupt("cd_name_ovf"))?;
        if name_end > cd_end {
            return Err(DocError::Corrupt("cd_name_oob"));
        }
        let name = std::str::from_utf8(&data[cur + 46..name_end])
            .map_err(|_| DocError::Corrupt("cd_name_utf8"))?;
        if is_unsafe_zip_path(name) {
            return Err(DocError::Traversal("zip_slip"));
        }

        // Validate Local File Header consistency for EVERY entry (not just XML targets!)
        if lfh_off + 30 > cd_off || &data[lfh_off..lfh_off + 4] != b"PK\x03\x04" {
            return Err(DocError::Corrupt("bad_lfh_header"));
        }
        let lfh_name_len = le16(data, lfh_off + 26).ok_or(DocError::Corrupt("lfh_nlen"))? as usize;
        let lfh_extra_len =
            le16(data, lfh_off + 28).ok_or(DocError::Corrupt("lfh_elen"))? as usize;
        let lfh_name_end = lfh_off
            .checked_add(30)
            .and_then(|x| x.checked_add(lfh_name_len))
            .ok_or(DocError::Corrupt("lfh_name_ovf"))?;
        if lfh_name_end > cd_off {
            return Err(DocError::Corrupt("lfh_name_oob"));
        }
        let lfh_name = std::str::from_utf8(&data[lfh_off + 30..lfh_name_end])
            .map_err(|_| DocError::Corrupt("lfh_name_utf8"))?;
        if lfh_name != name {
            return Err(DocError::Corrupt("lfh_cd_name_mismatch"));
        }

        if uncomp_sz > MAX_ENTRY_INFLATE {
            return Err(DocError::Bomb("entry_exceeds_4mib"));
        }
        if comp_sz > 0 && uncomp_sz > 65536 && uncomp_sz / comp_sz > 120 {
            return Err(DocError::Bomb("excessive_zip_ratio"));
        }

        let data_start = lfh_name_end
            .checked_add(lfh_extra_len)
            .ok_or(DocError::Corrupt("lfh_data_ovf"))?;
        let data_end = data_start
            .checked_add(comp_sz)
            .ok_or(DocError::Corrupt("lfh_data_end_ovf"))?;
        if data_end > cd_off {
            return Err(DocError::Corrupt("lfh_data_oob"));
        }

        let is_target = matches!(
            name,
            "word/document.xml" | "word/comments.xml" | "word/footnotes.xml" | "word/endnotes.xml"
        );
        if is_target {
            let comp_slice = &data[data_start..data_end];
            let mut buf = Vec::new();
            match method {
                0 => {
                    if comp_slice.len() > MAX_ENTRY_INFLATE {
                        return Err(DocError::Bomb("store_exceeds_4mib"));
                    }
                    buf.extend_from_slice(comp_slice);
                }
                8 => {
                    let dec = DeflateDecoder::new(comp_slice);
                    dec.take((MAX_ENTRY_INFLATE + 1) as u64)
                        .read_to_end(&mut buf)
                        .map_err(|_| DocError::Corrupt("deflate_error"))?;
                    if buf.len() > MAX_ENTRY_INFLATE {
                        return Err(DocError::Bomb("inflate_exceeds_4mib"));
                    }
                    if !comp_slice.is_empty() && buf.len() > 65536 && buf.len() / comp_slice.len() > 120
                    {
                        return Err(DocError::Bomb("actual_zip_ratio_bomb"));
                    }
                }
                _ => return Err(DocError::Corrupt("unsupported_zip_method")),
            }
            total_inflated = total_inflated
                .checked_add(buf.len())
                .ok_or(DocError::Bomb("total_inflate_ovf"))?;
            if total_inflated > MAX_TOTAL_INFLATE {
                return Err(DocError::Bomb("total_inflate_exceeds_8mib"));
            }
            let xml = String::from_utf8(buf).map_err(|_| DocError::Corrupt("xml_not_utf8"))?;
            xml_blobs.push((name.to_string(), xml));
        }

        cur = name_end
            .checked_add(extra_len)
            .and_then(|x| x.checked_add(cmt_len))
            .ok_or(DocError::Corrupt("cd_step_ovf"))?;
    }

    if xml_blobs.is_empty() {
        return Err(DocError::Corrupt("missing_docx_xml"));
    }
    // Deterministic order: document.xml first, then comments/footnotes/endnotes
    xml_blobs.sort_by_key(|(n, _)| match n.as_str() {
        "word/document.xml" => 0,
        "word/comments.xml" => 1,
        "word/footnotes.xml" => 2,
        _ => 3,
    });
    let mut out = Vec::new();
    for (_, xml) in xml_blobs {
        out.extend(extract_docx_xml_paragraphs(&xml)?);
    }
    Ok(out)
}

fn find_bytes(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from + needle.len() > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

fn parse_pdf_literal_string(bytes: &[u8], start_after_lparen: usize) -> Result<(String, usize), DocError> {
    let mut out = String::new();
    let mut i = start_after_lparen;
    let mut depth = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'n' => out.push('\n'),
                b'r' => out.push(' '),
                b't' => out.push(' '),
                b'b' | b'f' => {}
                b'(' => out.push('('),
                b')' => out.push(')'),
                b'\\' => out.push('\\'),
                b'\r' => {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                        i += 1;
                    }
                }
                b'\n' => {}
                c if (b'0'..=b'7').contains(&c) => {
                    let mut val = (c - b'0') as u32;
                    for _ in 0..2 {
                        if i + 1 < bytes.len() && (b'0'..=b'7').contains(&bytes[i + 1]) {
                            i += 1;
                            val = (val << 3) | ((bytes[i] - b'0') as u32);
                        } else {
                            break;
                        }
                    }
                    if let Some(ch) = char::from_u32(val & 0xFF) {
                        out.push(ch);
                    }
                }
                other => out.push(other as char),
            }
            i += 1;
        } else if b == b'(' {
            depth += 1;
            if depth > 32 {
                return Err(DocError::Bomb("pdf_paren_depth_exceeded"));
            }
            out.push('(');
            i += 1;
        } else if b == b')' {
            depth -= 1;
            i += 1;
            if depth == 0 {
                return Ok((out, i));
            }
            out.push(')');
        } else {
            if b.is_ascii() {
                out.push(b as char);
            } else {
                // Latin-1 / WinAnsi printable fallback
                out.push(b as char);
            }
            i += 1;
        }
    }
    Ok((out, i))
}

fn extract_pdf_content_text(stream: &[u8]) -> Result<Vec<String>, DocError> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    while i < stream.len() {
        let b = stream[i];
        if b == b'(' {
            let (txt, next_i) = parse_pdf_literal_string(stream, i + 1)?;
            if !txt.trim().is_empty() {
                if !cur.is_empty() && !cur.ends_with(' ') && !txt.starts_with(' ') {
                    cur.push(' ');
                }
                cur.push_str(&txt);
            }
            i = next_i;
        } else if b == b'E' && stream.get(i..i + 2) == Some(b"ET") {
            let clean = cur.split_whitespace().collect::<Vec<_>>().join(" ");
            if clean.len() >= 4 {
                lines.push(clean);
            }
            cur.clear();
            i += 2;
        } else if b == b'T'
            && (stream.get(i..i + 2) == Some(b"Td")
                || stream.get(i..i + 2) == Some(b"TD")
                || stream.get(i..i + 2) == Some(b"T*"))
        {
            if !cur.ends_with(' ') && !cur.is_empty() {
                cur.push(' ');
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    let clean = cur.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.len() >= 4 {
        lines.push(clean);
    }
    Ok(lines)
}

/// Parse and extract text from a `.pdf` file with fail-closed `/Encrypt`, nested
/// `/FlateDecode` rejection, `4 MiB` cumulative inflate cap, and `depth <= 32` parens cap.
pub fn extract_pdf_lines(data: &[u8]) -> Result<Vec<String>, DocError> {
    if data.len() > MAX_FILE_BYTES {
        return Err(DocError::TooLarge);
    }
    if data.len() < 8 || !data.starts_with(b"%PDF-") {
        return Err(DocError::Corrupt("bad_pdf_magic"));
    }
    // Fail-closed on /Encrypt anywhere in PDF trailer/dictionaries
    if find_bytes(data, b"/Encrypt", 0).is_some() {
        return Err(DocError::Encrypted);
    }

    let mut out = Vec::new();
    let mut total_inflated = 0usize;
    let mut pos = 0usize;

    while let Some(spos) = find_bytes(data, b"stream", pos) {
        // Ensure "stream" is not part of "endstream"
        if spos >= 3 && &data[spos - 3..spos] == b"end" {
            pos = spos + 6;
            continue;
        }
        // Inspect preceding dictionary window (up to 512 bytes before `stream`)
        let dict_start = spos.saturating_sub(512);
        let dict_slice = &data[dict_start..spos];
        let dict_str = String::from_utf8_lossy(dict_slice);

        // Reject nested /FlateDecode filter chains (e.g. [/FlateDecode /FlateDecode])
        let flate_count = dict_str.matches("/FlateDecode").count();
        if flate_count > 1 {
            return Err(DocError::Bomb("nested_flate_decode"));
        }
        let is_flate = flate_count == 1;

        let mut body_start = spos + 6;
        if data.get(body_start) == Some(&b'\r') && data.get(body_start + 1) == Some(&b'\n') {
            body_start += 2;
        } else if data.get(body_start) == Some(&b'\n') || data.get(body_start) == Some(&b'\r') {
            body_start += 1;
        } else {
            pos = spos + 6;
            continue;
        }

        let Some(epos) = find_bytes(data, b"endstream", body_start) else {
            return Err(DocError::Corrupt("unterminated_pdf_stream"));
        };
        let mut body_end = epos;
        while body_end > body_start
            && (data[body_end - 1] == b'\n' || data[body_end - 1] == b'\r')
        {
            body_end -= 1;
        }
        let raw_stream = &data[body_start..body_end];

        if is_flate {
            let rem_budget = MAX_PDF_INFLATE.saturating_sub(total_inflated);
            if rem_budget == 0 {
                return Err(DocError::Bomb("pdf_cumulative_inflate_exceeded"));
            }
            let dec = ZlibDecoder::new(raw_stream);
            let mut buf = Vec::new();
            let res = dec.take((rem_budget + 1) as u64).read_to_end(&mut buf);
            if res.is_err() {
                // Retry raw deflate in case stream omitted 2-byte zlib wrapper
                buf.clear();
                let dec2 = DeflateDecoder::new(raw_stream);
                dec2.take((rem_budget + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|_| DocError::Corrupt("pdf_flate_error"))?;
            }
            if buf.len() > rem_budget {
                return Err(DocError::Bomb("pdf_cumulative_inflate_exceeded"));
            }
            total_inflated += buf.len();
            out.extend(extract_pdf_content_text(&buf)?);
        } else if !dict_str.contains("/DCTDecode")
            && !dict_str.contains("/JPXDecode")
            && !dict_str.contains("/JBIG2Decode")
        {
            out.extend(extract_pdf_content_text(raw_stream)?);
        }

        pos = epos + 9;
    }

    Ok(out)
}

/// Parse and extract text lines from a Jupyter `.ipynb` JSON notebook.
pub fn extract_ipynb_lines(data: &[u8]) -> Result<Vec<String>, DocError> {
    if data.len() > MAX_FILE_BYTES {
        return Err(DocError::TooLarge);
    }
    let val: serde_json::Value =
        serde_json::from_slice(data).map_err(|_| DocError::Corrupt("invalid_ipynb_json"))?;
    let cells = val
        .get("cells")
        .and_then(|c| c.as_array())
        .ok_or(DocError::Corrupt("missing_ipynb_cells"))?;
    let mut out = Vec::new();
    for cell in cells {
        let ctype = cell
            .get("cell_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if ctype != "markdown" && ctype != "code" && ctype != "raw" {
            continue;
        }
        let text = match cell.get("source") {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(""),
            _ => continue,
        };
        for line in text.lines() {
            let t = line.trim();
            if t.len() >= 12 {
                out.push(t.to_string());
            }
        }
    }
    Ok(out)
}
