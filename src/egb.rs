use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;

use memmap2::Mmap;
use sha2::{Digest, Sha256};

use crate::egb1::{format_egb1_query, tokenize_wordpiece};
use crate::egb2::tokenize_sentencepiece;
use crate::hash::fp16_to_fp32;

pub const MAGIC_BERT_EGB1: u32 = 0x3142_4745; // "EGB1"
pub const MAGIC_BERT_EGB2: u32 = 0x3242_4745; // "EGB2"

/// Fast deterministic 32-byte model fingerprint over file length + 64 KiB head (incl. BertHeader)
/// + 64 KiB tail (< 0.1 ms, zero full-file scan).
pub fn compute_model_fingerprint(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"MDL1_FP_V1");
    h.update((bytes.len() as u64).to_le_bytes());
    let head = bytes.len().min(65_536);
    h.update(&bytes[..head]);
    if bytes.len() > 65_536 {
        let tail_start = bytes.len().saturating_sub(65_536);
        h.update(&bytes[tail_start..]);
    }
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Read only header + head/tail 64 KiB of an EGB1/EGB2 model file to compute its (magic, fingerprint)
/// in < 0.1 ms without mmap'ing or loading model weights.
pub fn model_file_fingerprint(path: &Path) -> Option<(u32, [u8; 32])> {
    let mut f = File::open(path).ok()?;
    let file_len = f.metadata().ok()?.len();
    if file_len < 80 {
        return None;
    }
    let head_len = (file_len as usize).min(65_536);
    let mut head = vec![0u8; head_len];
    f.read_exact(&mut head).ok()?;
    let magic = u32::from_le_bytes(head[0..4].try_into().ok()?);
    if magic != MAGIC_BERT_EGB1 && magic != MAGIC_BERT_EGB2 {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"MDL1_FP_V1");
    h.update(file_len.to_le_bytes());
    h.update(&head);
    if file_len > 65_536 {
        let mut tail = vec![0u8; 65_536];
        f.seek(SeekFrom::Start(file_len - 65_536)).ok()?;
        f.read_exact(&mut tail).ok()?;
        h.update(&tail);
    }
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Some((magic, arr))
}
pub const BERT_MAX_SEQ: usize = 4096;
pub const BERT_POOL_MEAN: u32 = 0;
pub const BERT_POOL_CLS: u32 = 1;
pub const BERT_FLAG_L2: u32 = 1;
pub const BERT_FLAG_DB: u32 = 2;
pub const BERT_FLAG_POS_OFF2: u32 = 4;

#[derive(Debug, Clone, Copy)]
pub struct BertHeader {
    pub magic: u32,
    pub version: u32,
    pub vocab_size: u32,
    pub hidden_size: u32,
    pub intermediate_size: u32,
    pub n_layers: u32,
    pub n_heads: u32,
    pub max_pos: u32,
    pub embed_bits: u32,
    pub linear_bits: u32,
    pub pooling_mode: u32,
    pub dense_out_dim: u32,
    pub cls_id: u32,
    pub sep_id: u32,
    pub unk_id: u32,
    pub do_lower_case: u32,
    pub layer_norm_eps: f32,
    pub wp_ht_mask: u32,
    pub wp_str_bytes: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct QMatSpan {
    pub q_off: usize,
    pub q_len: usize,
    pub s_off: usize,
    pub s_len: usize,
    pub out_dim: usize,
    pub in_dim: usize,
    pub bits: u32,
}

#[derive(Debug, Clone, Copy)]
struct F32Span {
    off: usize,
    len: usize,
}

#[derive(Debug, Clone, Copy)]
struct LayerSpans {
    q_w: QMatSpan,
    q_b: F32Span,
    k_w: QMatSpan,
    k_b: F32Span,
    v_w: QMatSpan,
    v_b: F32Span,
    o_w: QMatSpan,
    o_b: F32Span,
    attn_ln_w: F32Span,
    attn_ln_b: F32Span,
    inter_w: QMatSpan,
    inter_b: F32Span,
    out_w: QMatSpan,
    out_b: F32Span,
    ffn_ln_w: F32Span,
    ffn_ln_b: F32Span,
}

enum Backing {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl Backing {
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match self {
            Backing::Mmap(m) => m.as_ref(),
            Backing::Owned(v) => v.as_slice(),
        }
    }
}

pub struct BertModel {
    backing: Backing,
    pub hdr: BertHeader,
    pub fingerprint: [u8; 32],
    ht_off: usize,
    ht_len: usize,
    str_off: usize,
    str_len: usize,
    sp_scores_off: Option<usize>,
    pub sp_unk_score: f32,
    word_emb: QMatSpan,
    pos_emb: F32Span,
    tok_type_emb0: F32Span,
    emb_ln_w: F32Span,
    emb_ln_b: F32Span,
    layers: Vec<LayerSpans>,
    dense_w: Option<QMatSpan>,
    dense_b: Option<F32Span>,
    #[cfg(target_arch = "x86_64")]
    has_avx2_fma_f16c: bool,
}

#[derive(Default)]
pub struct BertScratch {
    x: Vec<f32>,
    q: Vec<f32>,
    k: Vec<f32>,
    v: Vec<f32>,
    ao: Vec<f32>,
    tmp: Vec<f32>,
    ffn: Vec<f32>,
}

impl BertScratch {
    fn resize(&mut self, t: usize, h: usize, inter: usize) {
        let th = t * h;
        let ti = t * inter;
        if self.x.len() < th {
            self.x.resize(th, 0.0);
        }
        if self.q.len() < th {
            self.q.resize(th, 0.0);
        }
        if self.k.len() < th {
            self.k.resize(th, 0.0);
        }
        if self.v.len() < th {
            self.v.resize(th, 0.0);
        }
        if self.ao.len() < th {
            self.ao.resize(th, 0.0);
        }
        if self.tmp.len() < th {
            self.tmp.resize(th, 0.0);
        }
        if self.ffn.len() < ti {
            self.ffn.resize(ti, 0.0);
        }
    }
}

fn qmat_bytes(out_d: u32, in_d: u32, bits: u32) -> u64 {
    let elems = (out_d as u64) * (in_d as u64);
    let q_bytes = if bits == 8 { elems } else { elems >> 1 };
    let s_bytes = (elems >> 5) * 2;
    q_bytes + s_bytes
}

fn bind_qmat(p: &mut usize, out_d: u32, in_d: u32, bits: u32) -> QMatSpan {
    let elems = (out_d as usize) * (in_d as usize);
    let q_len = if bits == 8 { elems } else { elems >> 1 };
    let s_len = (elems >> 5) * 2;
    let q_off = *p;
    let s_off = q_off + q_len;
    *p = s_off + s_len;
    QMatSpan {
        q_off,
        q_len,
        s_off,
        s_len,
        out_dim: out_d as usize,
        in_dim: in_d as usize,
        bits,
    }
}

fn bind_f32(p: &mut usize, n: usize) -> F32Span {
    let off = *p;
    *p += n * 4;
    F32Span { off, len: n }
}

impl BertModel {
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let f = File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
        let mmap = unsafe { Mmap::map(&f) }
            .map_err(|e| format!("mmap {}: {}", path.display(), e))?;
        Self::from_backing(Backing::Mmap(mmap))
    }

    pub fn load_bytes(data: Vec<u8>) -> Result<Self, String> {
        Self::from_backing(Backing::Owned(data))
    }

    fn from_backing(backing: Backing) -> Result<Self, String> {
        let base = backing.as_bytes();
        if base.len() < 80 {
            return Err("file smaller than 80-byte EGB header".into());
        }
        let u32_at = |o: usize| u32::from_le_bytes(base[o..o + 4].try_into().unwrap());
        let f32_at = |o: usize| f32::from_le_bytes(base[o..o + 4].try_into().unwrap());
        let hdr = BertHeader {
            magic: u32_at(0),
            version: u32_at(4),
            vocab_size: u32_at(8),
            hidden_size: u32_at(12),
            intermediate_size: u32_at(16),
            n_layers: u32_at(20),
            n_heads: u32_at(24),
            max_pos: u32_at(28),
            embed_bits: u32_at(32),
            linear_bits: u32_at(36),
            pooling_mode: u32_at(40),
            dense_out_dim: u32_at(44),
            cls_id: u32_at(48),
            sep_id: u32_at(52),
            unk_id: u32_at(56),
            do_lower_case: u32_at(60),
            layer_norm_eps: f32_at(64),
            wp_ht_mask: u32_at(68),
            wp_str_bytes: u32_at(72),
            flags: u32_at(76),
        };
        if (hdr.magic != MAGIC_BERT_EGB1 && hdr.magic != MAGIC_BERT_EGB2) || hdr.version != 1 {
            return Err("invalid EGB1/EGB2 magic or version".into());
        }
        let is_sp = hdr.magic == MAGIC_BERT_EGB2;
        if !(4..=300_000).contains(&hdr.vocab_size) {
            return Err("invalid vocab_size".into());
        }
        if !(32..=1024).contains(&hdr.hidden_size) || (hdr.hidden_size & 31) != 0 {
            return Err("invalid hidden_size".into());
        }
        if !(32..=8192).contains(&hdr.intermediate_size) || (hdr.intermediate_size & 31) != 0 {
            return Err("invalid intermediate_size".into());
        }
        if !(1..=24).contains(&hdr.n_layers) {
            return Err("invalid n_layers".into());
        }
        if !(1..=32).contains(&hdr.n_heads) || !hdr.hidden_size.is_multiple_of(hdr.n_heads) {
            return Err("invalid n_heads".into());
        }
        if !(8..=4096).contains(&hdr.max_pos) {
            return Err("invalid max_pos".into());
        }
        if (hdr.flags & BERT_FLAG_POS_OFF2) != 0 && hdr.max_pos < 10 {
            return Err("invalid max_pos for POS_OFF2".into());
        }
        if hdr.embed_bits != 4 && hdr.embed_bits != 8 {
            return Err("invalid embed_bits".into());
        }
        if hdr.linear_bits != 4 && hdr.linear_bits != 8 {
            return Err("invalid linear_bits".into());
        }
        if hdr.pooling_mode > 1 {
            return Err("invalid pooling_mode".into());
        }
        if hdr.dense_out_dim > 2048 || (hdr.dense_out_dim & 31) != 0 {
            return Err("invalid dense_out_dim".into());
        }
        if hdr.cls_id >= hdr.vocab_size || hdr.sep_id >= hdr.vocab_size || hdr.unk_id >= hdr.vocab_size
        {
            return Err("invalid special token IDs".into());
        }
        if !hdr.layer_norm_eps.is_finite()
            || hdr.layer_norm_eps <= 0.0
            || hdr.layer_norm_eps > 1e-2
        {
            return Err("invalid layer_norm_eps".into());
        }
        if hdr.wp_ht_mask == 0
            || hdr.wp_ht_mask > 1_048_575
            || (hdr.wp_ht_mask & (hdr.wp_ht_mask + 1)) != 0
        {
            return Err("invalid wp_ht_mask".into());
        }
        if hdr.wp_str_bytes < 4
            || hdr.wp_str_bytes > 16_777_216
            || (hdr.wp_str_bytes & 3) != 0
        {
            return Err("invalid wp_str_bytes".into());
        }

        let ht_slots = hdr.wp_ht_mask as u64 + 1;
        let entry_sz: u64 = if is_sp { 12 } else { 16 };
        let mut need: u64 = 80;
        need += ht_slots * entry_sz;
        need += hdr.wp_str_bytes as u64;
        if is_sp {
            need += (hdr.vocab_size as u64) * 4;
        }
        need += qmat_bytes(hdr.vocab_size, hdr.hidden_size, hdr.embed_bits);
        need += (hdr.max_pos as u64) * (hdr.hidden_size as u64) * 4;
        need += (hdr.hidden_size as u64) * 4;
        need += (hdr.hidden_size as u64) * 8;

        let mut per_layer: u64 = 0;
        per_layer += 4 * (qmat_bytes(hdr.hidden_size, hdr.hidden_size, hdr.linear_bits)
            + (hdr.hidden_size as u64) * 4);
        per_layer += (hdr.hidden_size as u64) * 8;
        per_layer += qmat_bytes(hdr.intermediate_size, hdr.hidden_size, hdr.linear_bits)
            + (hdr.intermediate_size as u64) * 4;
        per_layer += qmat_bytes(hdr.hidden_size, hdr.intermediate_size, hdr.linear_bits)
            + (hdr.hidden_size as u64) * 4;
        per_layer += (hdr.hidden_size as u64) * 8;
        need += (hdr.n_layers as u64) * per_layer;

        if hdr.dense_out_dim > 0 {
            need += qmat_bytes(hdr.dense_out_dim, hdr.hidden_size, hdr.linear_bits);
            if (hdr.flags & BERT_FLAG_DB) != 0 {
                need += (hdr.dense_out_dim as u64) * 4;
            }
        }
        if need > base.len() as u64 {
            return Err(format!("truncated EGB file: need {} > {}", need, base.len()));
        }

        let mut p = 80usize;
        let ht_off = p;
        let ht_len = (ht_slots * entry_sz) as usize;
        p += ht_len;
        let str_off = p;
        let str_len = hdr.wp_str_bytes as usize;
        if base[str_off + str_len - 1] != 0 {
            return Err("string pool not NUL-terminated".into());
        }
        p += str_len;

        let (sp_scores_off, sp_unk_score) = if is_sp {
            let so = p;
            let mut min_sc = 0.0f32;
            for vi in 0..hdr.vocab_size as usize {
                let sv = f32::from_le_bytes(base[so + vi * 4..so + vi * 4 + 4].try_into().unwrap());
                if sv.is_finite() && sv < min_sc {
                    min_sc = sv;
                }
            }
            p += (hdr.vocab_size as usize) * 4;
            (Some(so), min_sc - 10.0)
        } else {
            (None, -10.0)
        };

        let h = hdr.hidden_size as usize;
        let inter = hdr.intermediate_size as usize;
        let word_emb = bind_qmat(&mut p, hdr.vocab_size, hdr.hidden_size, hdr.embed_bits);
        let pos_emb = bind_f32(&mut p, (hdr.max_pos as usize) * h);
        let tok_type_emb0 = bind_f32(&mut p, h);
        let emb_ln_w = bind_f32(&mut p, h);
        let emb_ln_b = bind_f32(&mut p, h);

        let mut layers = Vec::with_capacity(hdr.n_layers as usize);
        for _ in 0..hdr.n_layers {
            let q_w = bind_qmat(&mut p, hdr.hidden_size, hdr.hidden_size, hdr.linear_bits);
            let q_b = bind_f32(&mut p, h);
            let k_w = bind_qmat(&mut p, hdr.hidden_size, hdr.hidden_size, hdr.linear_bits);
            let k_b = bind_f32(&mut p, h);
            let v_w = bind_qmat(&mut p, hdr.hidden_size, hdr.hidden_size, hdr.linear_bits);
            let v_b = bind_f32(&mut p, h);
            let o_w = bind_qmat(&mut p, hdr.hidden_size, hdr.hidden_size, hdr.linear_bits);
            let o_b = bind_f32(&mut p, h);
            let attn_ln_w = bind_f32(&mut p, h);
            let attn_ln_b = bind_f32(&mut p, h);
            let inter_w = bind_qmat(
                &mut p,
                hdr.intermediate_size,
                hdr.hidden_size,
                hdr.linear_bits,
            );
            let inter_b = bind_f32(&mut p, inter);
            let out_w = bind_qmat(
                &mut p,
                hdr.hidden_size,
                hdr.intermediate_size,
                hdr.linear_bits,
            );
            let out_b = bind_f32(&mut p, h);
            let ffn_ln_w = bind_f32(&mut p, h);
            let ffn_ln_b = bind_f32(&mut p, h);
            layers.push(LayerSpans {
                q_w,
                q_b,
                k_w,
                k_b,
                v_w,
                v_b,
                o_w,
                o_b,
                attn_ln_w,
                attn_ln_b,
                inter_w,
                inter_b,
                out_w,
                out_b,
                ffn_ln_w,
                ffn_ln_b,
            });
        }

        let (dense_w, dense_b) = if hdr.dense_out_dim > 0 {
            let dw = bind_qmat(&mut p, hdr.dense_out_dim, hdr.hidden_size, hdr.linear_bits);
            let db = if (hdr.flags & BERT_FLAG_DB) != 0 {
                Some(bind_f32(&mut p, hdr.dense_out_dim as usize))
            } else {
                None
            };
            (Some(dw), db)
        } else {
            (None, None)
        };

        #[cfg(target_arch = "x86_64")]
        let has_avx2_fma_f16c = is_x86_feature_detected!("avx2")
            && is_x86_feature_detected!("fma")
            && is_x86_feature_detected!("f16c");

        let fingerprint = compute_model_fingerprint(base);

        Ok(Self {
            backing,
            hdr,
            fingerprint,
            ht_off,
            ht_len,
            str_off,
            str_len,
            sp_scores_off,
            sp_unk_score,
            word_emb,
            pos_emb,
            tok_type_emb0,
            emb_ln_w,
            emb_ln_b,
            layers,
            dense_w,
            dense_b,
            #[cfg(target_arch = "x86_64")]
            has_avx2_fma_f16c,
        })
    }

    #[inline]
    pub fn out_dim(&self) -> usize {
        if self.hdr.dense_out_dim > 0 {
            self.hdr.dense_out_dim as usize
        } else {
            self.hdr.hidden_size as usize
        }
    }

    #[inline]
    pub fn is_egb1(&self) -> bool {
        self.hdr.magic == MAGIC_BERT_EGB1
    }

    #[inline]
    pub fn is_egb2(&self) -> bool {
        self.hdr.magic == MAGIC_BERT_EGB2
    }

    #[inline]
    pub(crate) fn wp_ht_bytes(&self) -> &[u8] {
        &self.backing.as_bytes()[self.ht_off..self.ht_off + self.ht_len]
    }

    #[inline]
    pub(crate) fn sp_ht_bytes(&self) -> Option<&[u8]> {
        if self.is_egb2() {
            Some(&self.backing.as_bytes()[self.ht_off..self.ht_off + self.ht_len])
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn wp_str_bytes(&self) -> &[u8] {
        &self.backing.as_bytes()[self.str_off..self.str_off + self.str_len]
    }

    #[inline]
    pub(crate) fn sp_score(&self, tok_id: u32) -> Option<f32> {
        let so = self.sp_scores_off?;
        let off = so + (tok_id as usize) * 4;
        let b = self.backing.as_bytes();
        Some(f32::from_le_bytes(b[off..off + 4].try_into().ok()?))
    }

    #[inline]
    fn f32_slice(&self, sp: F32Span) -> &[f32] {
        let b = &self.backing.as_bytes()[sp.off..sp.off + sp.len * 4];
        // Safe: all f32 spans in EGB1/EGB2 are 4-byte aligned (verified by header + qmat geometry).
        // Still guard alignment cleanly.
        let ptr = b.as_ptr();
        debug_assert!((ptr as usize).is_multiple_of(4));
        unsafe { std::slice::from_raw_parts(ptr as *const f32, sp.len) }
    }

    #[inline]
    fn qmat_slices(&self, qm: QMatSpan) -> (&[u8], &[u16]) {
        let b = self.backing.as_bytes();
        let q = &b[qm.q_off..qm.q_off + qm.q_len];
        let sb = &b[qm.s_off..qm.s_off + qm.s_len];
        debug_assert!((sb.as_ptr() as usize).is_multiple_of(2));
        let scales = unsafe { std::slice::from_raw_parts(sb.as_ptr() as *const u16, qm.s_len / 2) };
        (q, scales)
    }

    pub fn tokenize(&self, text: &str, max_len: usize) -> Vec<i32> {
        if self.is_egb2() {
            tokenize_sentencepiece(self, text, max_len)
        } else {
            tokenize_wordpiece(self, text, max_len)
        }
    }

    /// Maximum token sequence length supported by this loaded model (up to `BERT_MAX_SEQ` = 4096).
    pub fn max_seq_len(&self) -> usize {
        let pos_off = if (self.hdr.flags & BERT_FLAG_POS_OFF2) != 0 {
            2usize
        } else {
            0usize
        };
        (self.hdr.max_pos as usize)
            .saturating_sub(pos_off)
            .min(BERT_MAX_SEQ)
    }

    /// Encode a document / raw text (no EGB1 query prefix), using 2-thread fast path.
    pub fn encode(&self, text: &str) -> (Vec<f32>, usize) {
        let ids = self.tokenize(text, self.max_seq_len());
        let t = ids.len();
        let mut scratch = BertScratch::default();
        let vec = self.forward_ids_impl(&ids, &mut scratch, true);
        (vec, t)
    }

    /// Encode a query text: applies the LEAF query prefix on EGB1, raw on EGB2.
    pub fn encode_query(&self, text: &str) -> (Vec<f32>, usize) {
        if self.is_egb1() {
            let prefixed = format_egb1_query(text);
            self.encode(&prefixed)
        } else {
            self.encode(text)
        }
    }

    /// Single-threaded zero-allocation encode (for batch parallel loops like `dotengram compile`).
    pub fn encode_with_scratch(&self, text: &str, scratch: &mut BertScratch) -> (Vec<f32>, usize) {
        let ids = self.tokenize(text, self.max_seq_len());
        let t = ids.len();
        let vec = self.forward_ids_impl(&ids, scratch, false);
        (vec, t)
    }

    pub fn forward_ids(&self, token_ids: &[i32]) -> Vec<f32> {
        let mut scratch = BertScratch::default();
        self.forward_ids_impl(token_ids, &mut scratch, true)
    }

    fn embed_lookup(&self, tid: usize, dst: &mut [f32]) {
        let (q, scales) = self.qmat_slices(self.word_emb);
        let d = self.word_emb.in_dim;
        let ng = d >> 5;
        let srow = &scales[tid * ng..(tid + 1) * ng];
        if self.word_emb.bits == 8 {
            let qrow = &q[tid * d..(tid + 1) * d];
            for (g, &sh) in srow.iter().enumerate() {
                let sc = fp16_to_fp32(sh);
                let base = g << 5;
                for i in 0..32 {
                    dst[base + i] = (qrow[base + i] as i8 as f32) * sc;
                }
            }
        } else {
            let rb = d >> 1;
            let qrow = &q[tid * rb..(tid + 1) * rb];
            for (g, &sh) in srow.iter().enumerate() {
                let sc = fp16_to_fp32(sh);
                let qp = &qrow[g << 4..(g << 4) + 16];
                let base = g << 5;
                for (b, &byte) in qp.iter().enumerate() {
                    dst[base + 2 * b] = (((byte & 0x0F) as i32) - 8) as f32 * sc;
                    dst[base + 2 * b + 1] = ((((byte >> 4) & 0x0F) as i32) - 8) as f32 * sc;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn matmat_range(
        &self,
        qm: QMatSpan,
        bias: Option<&[f32]>,
        x: &[f32],
        t_len: usize,
        y: &mut [f32],
        r0: usize,
        r1: usize,
    ) {
        let (q, scales) = self.qmat_slices(qm);
        #[cfg(target_arch = "x86_64")]
        if self.has_avx2_fma_f16c {
            unsafe {
                matmat_q_bias_range_avx2(
                    q,
                    scales,
                    qm.out_dim,
                    qm.in_dim,
                    qm.bits,
                    bias,
                    x,
                    t_len,
                    y,
                    r0,
                    r1,
                );
            }
            return;
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            matmat_q_bias_range_neon(
                q,
                scales,
                qm.out_dim,
                qm.in_dim,
                qm.bits,
                bias,
                x,
                t_len,
                y,
                r0,
                r1,
            );
        }
        #[cfg(not(target_arch = "aarch64"))]
        matmat_q_bias_range_scalar(
            q, scales, qm.out_dim, qm.in_dim, qm.bits, bias, x, t_len, y, r0, r1,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn attn_heads_range(
        &self,
        q: &[f32],
        k: &[f32],
        v: &[f32],
        ao: &mut [f32],
        t_len: usize,
        h_dim: usize,
        hd: usize,
        inv_sqrt_hd: f32,
        h0: usize,
        h1: usize,
    ) {
        #[cfg(target_arch = "x86_64")]
        if self.has_avx2_fma_f16c {
            unsafe {
                attn_heads_range_avx2(q, k, v, ao, t_len, h_dim, hd, inv_sqrt_hd, h0, h1);
            }
            return;
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            attn_heads_range_neon(q, k, v, ao, t_len, h_dim, hd, inv_sqrt_hd, h0, h1);
        }
        #[cfg(not(target_arch = "aarch64"))]
        attn_heads_range_scalar(q, k, v, ao, t_len, h_dim, hd, inv_sqrt_hd, h0, h1);
    }

    fn forward_ids_impl(
        &self,
        token_ids: &[i32],
        scratch: &mut BertScratch,
        allow_mt: bool,
    ) -> Vec<f32> {
        let h = self.hdr.hidden_size as usize;
        let inter = self.hdr.intermediate_size as usize;
        let n_layers = self.hdr.n_layers as usize;
        let n_h = self.hdr.n_heads as usize;
        let hd = h / n_h;
        let out_dim = self.out_dim();
        let pos_off = if (self.hdr.flags & BERT_FLAG_POS_OFF2) != 0 {
            2usize
        } else {
            0usize
        };
        let max_seq = (self.hdr.max_pos as usize).saturating_sub(pos_off);
        if token_ids.is_empty() || max_seq == 0 {
            return vec![0.0; out_dim];
        }
        let t_len = token_ids.len().min(max_seq).min(BERT_MAX_SEQ);
        scratch.resize(t_len, h, inter);

        let pos_emb = self.f32_slice(self.pos_emb);
        let tok_type_emb0 = self.f32_slice(self.tok_type_emb0);
        let emb_ln_w = self.f32_slice(self.emb_ln_w);
        let emb_ln_b = self.f32_slice(self.emb_ln_b);
        let eps = self.hdr.layer_norm_eps;

        // 1. Embeddings + LayerNorm
        for (t, &raw_tid) in token_ids[..t_len].iter().enumerate() {
            let tid = if raw_tid >= 0 && (raw_tid as u32) < self.hdr.vocab_size {
                raw_tid as usize
            } else {
                self.hdr.unk_id as usize
            };
            let xt = &mut scratch.tmp[t * h..(t + 1) * h];
            self.embed_lookup(tid, xt);
            let pe = &pos_emb[(t + pos_off) * h..(t + pos_off + 1) * h];
            for d in 0..h {
                xt[d] += pe[d] + tok_type_emb0[d];
            }
            self.layernorm_dispatch(xt, emb_ln_w, emb_ln_b, eps, &mut scratch.x[t * h..(t + 1) * h]);
        }

        let use_mt = allow_mt && h >= 128 && n_layers >= 2;
        let inv_sqrt_hd = 1.0f32 / (hd as f32).sqrt();

        if use_mt {
            return self.run_layers_and_pool_mt(scratch, t_len, h, inter, n_h, hd, inv_sqrt_hd, eps);
        }
        self.run_layers_st(scratch, t_len, h, inter, n_h, hd, inv_sqrt_hd, eps);

        // 3. Pooling (MEAN or CLS)
        let mut pooled = vec![0.0f32; h];
        if self.hdr.pooling_mode == BERT_POOL_CLS {
            pooled.copy_from_slice(&scratch.x[..h]);
        } else {
            let inv_t = 1.0f32 / (t_len as f32);
            for t in 0..t_len {
                let xt = &scratch.x[t * h..(t + 1) * h];
                for d in 0..h {
                    pooled[d] += xt[d];
                }
            }
            for v in &mut pooled {
                *v *= inv_t;
            }
        }

        // 4. Optional 2_Dense projection
        let mut out_vec = vec![0.0f32; out_dim];
        if let Some(dw) = self.dense_w {
            let db = self.dense_b.map(|sp| self.f32_slice(sp));
            self.matmat_range(dw, db, &pooled, 1, &mut out_vec, 0, dw.out_dim);
        } else {
            out_vec.copy_from_slice(&pooled);
        }

        // 5. Optional L2 normalization (eps = 1e-6)
        if (self.hdr.flags & BERT_FLAG_L2) != 0 {
            let n2: f32 = out_vec.iter().map(|&v| v * v).sum();
            let norm = n2.sqrt();
            let inv = 1.0f32 / norm.max(1e-6);
            for v in &mut out_vec {
                *v *= inv;
            }
        }

        out_vec
    }

    #[inline]
    fn layernorm_dispatch(&self, x: &[f32], w: &[f32], b: &[f32], eps: f32, y: &mut [f32]) {
        #[cfg(target_arch = "x86_64")]
        if self.has_avx2_fma_f16c {
            unsafe {
                layernorm_avx2(x, w, b, eps, y);
            }
            return;
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            layernorm_neon(x, w, b, eps, y);
        }
        #[cfg(not(target_arch = "aarch64"))]
        layernorm(x, w, b, eps, y);
    }

    #[inline]
    fn gelu_dispatch(&self, buf: &mut [f32]) {
        #[cfg(target_arch = "x86_64")]
        if self.has_avx2_fma_f16c {
            unsafe {
                gelu_erf_range_avx2(buf);
            }
            return;
        }
        gelu_erf_range(buf);
    }

    #[allow(clippy::too_many_arguments)]
    fn run_layers_st(
        &self,
        scratch: &mut BertScratch,
        t_len: usize,
        h: usize,
        inter: usize,
        n_h: usize,
        hd: usize,
        inv_sqrt_hd: f32,
        eps: f32,
    ) {
        let th = t_len * h;
        let ti = t_len * inter;
        for ly in &self.layers {
            self.matmat_range(
                ly.q_w,
                Some(self.f32_slice(ly.q_b)),
                &scratch.x[..th],
                t_len,
                &mut scratch.q[..th],
                0,
                h,
            );
            self.matmat_range(
                ly.k_w,
                Some(self.f32_slice(ly.k_b)),
                &scratch.x[..th],
                t_len,
                &mut scratch.k[..th],
                0,
                h,
            );
            self.matmat_range(
                ly.v_w,
                Some(self.f32_slice(ly.v_b)),
                &scratch.x[..th],
                t_len,
                &mut scratch.v[..th],
                0,
                h,
            );

            scratch.ao[..th].fill(0.0);
            self.attn_heads_range(
                &scratch.q[..th],
                &scratch.k[..th],
                &scratch.v[..th],
                &mut scratch.ao[..th],
                t_len,
                h,
                hd,
                inv_sqrt_hd,
                0,
                n_h,
            );

            self.matmat_range(
                ly.o_w,
                Some(self.f32_slice(ly.o_b)),
                &scratch.ao[..th],
                t_len,
                &mut scratch.tmp[..th],
                0,
                h,
            );
            let attn_w = self.f32_slice(ly.attn_ln_w);
            let attn_b = self.f32_slice(ly.attn_ln_b);
            for t in 0..t_len {
                let off = t * h;
                for d in 0..h {
                    scratch.tmp[off + d] += scratch.x[off + d];
                }
                self.layernorm_dispatch(
                    &scratch.tmp[off..off + h],
                    attn_w,
                    attn_b,
                    eps,
                    &mut scratch.x[off..off + h],
                );
            }

            self.matmat_range(
                ly.inter_w,
                Some(self.f32_slice(ly.inter_b)),
                &scratch.x[..th],
                t_len,
                &mut scratch.ffn[..ti],
                0,
                inter,
            );
            self.gelu_dispatch(&mut scratch.ffn[..ti]);
            self.matmat_range(
                ly.out_w,
                Some(self.f32_slice(ly.out_b)),
                &scratch.ffn[..ti],
                t_len,
                &mut scratch.tmp[..th],
                0,
                h,
            );
            let ffn_w = self.f32_slice(ly.ffn_ln_w);
            let ffn_b = self.f32_slice(ly.ffn_ln_b);
            for t in 0..t_len {
                let off = t * h;
                for d in 0..h {
                    scratch.tmp[off + d] += scratch.x[off + d];
                }
                self.layernorm_dispatch(
                    &scratch.tmp[off..off + h],
                    ffn_w,
                    ffn_b,
                    eps,
                    &mut scratch.x[off..off + h],
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_layers_and_pool_mt(
        &self,
        scratch: &mut BertScratch,
        t_len: usize,
        h: usize,
        inter: usize,
        n_h: usize,
        hd: usize,
        inv_sqrt_hd: f32,
        eps: f32,
    ) -> Vec<f32> {
        // Scoped 2-thread lock-free spin worker (zero leaks, zero mutexes)
        struct SharedJob {
            state: AtomicI32, // 0=idle, 1=work, 2=stop
            kind: i32,        // 0=matmul, 1=attn, 2=gelu
            qm: QMatSpan,
            bias_ptr: *const f32,
            bias_len: usize,
            x_ptr: *const f32,
            x_len: usize,
            y_ptr: *mut f32,
            y_len: usize,
            t_len: usize,
            r0: usize,
            r1: usize,
            q_ptr: *const f32,
            k_ptr: *const f32,
            v_ptr: *const f32,
            ao_ptr: *mut f32,
            h_dim: usize,
            hd: usize,
            inv_sqrt_hd: f32,
            h0: usize,
            h1: usize,
            gelu_ptr: *mut f32,
            g0: usize,
            g1: usize,
        }
        unsafe impl Sync for SharedJob {}

        let dummy_qm = self.layers[0].q_w;
        let job = SharedJob {
            state: AtomicI32::new(0),
            kind: 0,
            qm: dummy_qm,
            bias_ptr: std::ptr::null(),
            bias_len: 0,
            x_ptr: std::ptr::null(),
            x_len: 0,
            y_ptr: std::ptr::null_mut(),
            y_len: 0,
            t_len: 0,
            r0: 0,
            r1: 0,
            q_ptr: std::ptr::null(),
            k_ptr: std::ptr::null(),
            v_ptr: std::ptr::null(),
            ao_ptr: std::ptr::null_mut(),
            h_dim: 0,
            hd: 0,
            inv_sqrt_hd: 0.0,
            h0: 0,
            h1: 0,
            gelu_ptr: std::ptr::null_mut(),
            g0: 0,
            g1: 0,
        };
        let job_cell = std::cell::UnsafeCell::new(job);
        struct JobSync(*const std::cell::UnsafeCell<SharedJob>);
        unsafe impl Sync for JobSync {}
        unsafe impl Send for JobSync {}
        let job_sync = JobSync(&job_cell as *const _);

        let wait_idle = |ptr: *const SharedJob| {
            let mut spins = 0u32;
            while unsafe { (*ptr).state.load(Ordering::Acquire) } != 0 {
                spins += 1;
                if spins > 4000 {
                    thread::yield_now();
                } else {
                    std::hint::spin_loop();
                }
            }
        };

        let th = t_len * h;
        let ti = t_len * inter;

        thread::scope(|s| {
            let worker_handle = s.spawn(move || {
                let job_sync = job_sync;
                let jp = job_sync.0;
                loop {
                    let st = unsafe { (*(*jp).get()).state.load(Ordering::Acquire) };
                    let st = if st == 0 {
                        let mut spins = 0u32;
                        loop {
                            let cur = unsafe { (*(*jp).get()).state.load(Ordering::Acquire) };
                            if cur != 0 {
                                break cur;
                            }
                            spins += 1;
                            if spins > 2000 {
                                thread::yield_now();
                            } else {
                                std::hint::spin_loop();
                            }
                        }
                    } else {
                        st
                    };
                    if st == 2 {
                        break;
                    }
                    unsafe {
                        let j = &*(*jp).get();
                        if j.kind == 0 {
                            let bias = if j.bias_ptr.is_null() {
                                None
                            } else {
                                Some(std::slice::from_raw_parts(j.bias_ptr, j.bias_len))
                            };
                            let x = std::slice::from_raw_parts(j.x_ptr, j.x_len);
                            let y = std::slice::from_raw_parts_mut(j.y_ptr, j.y_len);
                            self.matmat_range(j.qm, bias, x, j.t_len, y, j.r0, j.r1);
                        } else if j.kind == 1 {
                            let q = std::slice::from_raw_parts(j.q_ptr, j.t_len * j.h_dim);
                            let k = std::slice::from_raw_parts(j.k_ptr, j.t_len * j.h_dim);
                            let v = std::slice::from_raw_parts(j.v_ptr, j.t_len * j.h_dim);
                            let ao = std::slice::from_raw_parts_mut(j.ao_ptr, j.t_len * j.h_dim);
                            self.attn_heads_range(
                                q,
                                k,
                                v,
                                ao,
                                j.t_len,
                                j.h_dim,
                                j.hd,
                                j.inv_sqrt_hd,
                                j.h0,
                                j.h1,
                            );
                        } else {
                            let g = std::slice::from_raw_parts_mut(j.gelu_ptr.add(j.g0), j.g1 - j.g0);
                            self.gelu_dispatch(g);
                        }
                        (*(*jp).get()).state.store(0, Ordering::Release);
                    }
                }
            });

            let dispatch_mm = |qm: QMatSpan, bias: &[f32], x: &[f32], y: &mut [f32]| {
                let out_d = qm.out_dim;
                if out_d < 128 {
                    self.matmat_range(qm, Some(bias), x, t_len, y, 0, out_d);
                    return;
                }
                let mid = (out_d >> 1) & !3;
                let jp = job_cell.get();
                unsafe {
                    let j = &mut *jp;
                    j.kind = 0;
                    j.qm = qm;
                    j.bias_ptr = bias.as_ptr();
                    j.bias_len = bias.len();
                    j.x_ptr = x.as_ptr();
                    j.x_len = x.len();
                    j.y_ptr = y.as_mut_ptr();
                    j.y_len = y.len();
                    j.t_len = t_len;
                    j.r0 = 0;
                    j.r1 = mid;
                    j.state.store(1, Ordering::Release);
                }
                self.matmat_range(qm, Some(bias), x, t_len, y, mid, out_d);
                wait_idle(jp);
            };

            for ly in &self.layers {
                dispatch_mm(ly.q_w, self.f32_slice(ly.q_b), &scratch.x[..th], &mut scratch.q[..th]);
                dispatch_mm(ly.k_w, self.f32_slice(ly.k_b), &scratch.x[..th], &mut scratch.k[..th]);
                dispatch_mm(ly.v_w, self.f32_slice(ly.v_b), &scratch.x[..th], &mut scratch.v[..th]);

                scratch.ao[..th].fill(0.0);
                if n_h >= 2 && t_len >= 16 {
                    let mid = n_h >> 1;
                    let jp = job_cell.get();
                    unsafe {
                        let j = &mut *jp;
                        j.kind = 1;
                        j.q_ptr = scratch.q.as_ptr();
                        j.k_ptr = scratch.k.as_ptr();
                        j.v_ptr = scratch.v.as_ptr();
                        j.ao_ptr = scratch.ao.as_mut_ptr();
                        j.t_len = t_len;
                        j.h_dim = h;
                        j.hd = hd;
                        j.inv_sqrt_hd = inv_sqrt_hd;
                        j.h0 = 0;
                        j.h1 = mid;
                        j.state.store(1, Ordering::Release);
                    }
                    self.attn_heads_range(
                        &scratch.q[..th],
                        &scratch.k[..th],
                        &scratch.v[..th],
                        &mut scratch.ao[..th],
                        t_len,
                        h,
                        hd,
                        inv_sqrt_hd,
                        mid,
                        n_h,
                    );
                    wait_idle(jp);
                } else {
                    self.attn_heads_range(
                        &scratch.q[..th],
                        &scratch.k[..th],
                        &scratch.v[..th],
                        &mut scratch.ao[..th],
                        t_len,
                        h,
                        hd,
                        inv_sqrt_hd,
                        0,
                        n_h,
                    );
                }

                dispatch_mm(
                    ly.o_w,
                    self.f32_slice(ly.o_b),
                    &scratch.ao[..th],
                    &mut scratch.tmp[..th],
                );
                let attn_w = self.f32_slice(ly.attn_ln_w);
                let attn_b = self.f32_slice(ly.attn_ln_b);
                for t in 0..t_len {
                    let off = t * h;
                    for d in 0..h {
                        scratch.tmp[off + d] += scratch.x[off + d];
                    }
                    self.layernorm_dispatch(
                        &scratch.tmp[off..off + h],
                        attn_w,
                        attn_b,
                        eps,
                        &mut scratch.x[off..off + h],
                    );
                }

                dispatch_mm(
                    ly.inter_w,
                    self.f32_slice(ly.inter_b),
                    &scratch.x[..th],
                    &mut scratch.ffn[..ti],
                );
                if ti >= 4096 {
                    let mid = ti >> 1;
                    let jp = job_cell.get();
                    unsafe {
                        let j = &mut *jp;
                        j.kind = 2;
                        j.gelu_ptr = scratch.ffn.as_mut_ptr();
                        j.g0 = 0;
                        j.g1 = mid;
                        j.state.store(1, Ordering::Release);
                    }
                    self.gelu_dispatch(&mut scratch.ffn[mid..ti]);
                    wait_idle(jp);
                } else {
                    self.gelu_dispatch(&mut scratch.ffn[..ti]);
                }

                dispatch_mm(
                    ly.out_w,
                    self.f32_slice(ly.out_b),
                    &scratch.ffn[..ti],
                    &mut scratch.tmp[..th],
                );
                let ffn_w = self.f32_slice(ly.ffn_ln_w);
                let ffn_b = self.f32_slice(ly.ffn_ln_b);
                for t in 0..t_len {
                    let off = t * h;
                    for d in 0..h {
                        scratch.tmp[off + d] += scratch.x[off + d];
                    }
                    self.layernorm_dispatch(
                        &scratch.tmp[off..off + h],
                        ffn_w,
                        ffn_b,
                        eps,
                        &mut scratch.x[off..off + h],
                    );
                }
            }

            // 3. Pooling (MEAN or CLS) + 4. Parallel 2_Dense projection using the live worker!
            let mut pooled = vec![0.0f32; h];
            if self.hdr.pooling_mode == BERT_POOL_CLS {
                pooled.copy_from_slice(&scratch.x[..h]);
            } else {
                let inv_t = 1.0f32 / (t_len as f32);
                for t in 0..t_len {
                    let xt = &scratch.x[t * h..(t + 1) * h];
                    for d in 0..h {
                        pooled[d] += xt[d];
                    }
                }
                for v in &mut pooled {
                    *v *= inv_t;
                }
            }

            let out_dim = self.out_dim();
            let mut out_vec = vec![0.0f32; out_dim];
            if let Some(dw) = self.dense_w {
                let db = self.dense_b.map(|sp| self.f32_slice(sp));
                if dw.out_dim >= 128 {
                    let mid = (dw.out_dim >> 1) & !3;
                    let jp = job_cell.get();
                    unsafe {
                        let j = &mut *jp;
                        j.kind = 0;
                        j.qm = dw;
                        j.bias_ptr = db.map_or(std::ptr::null(), |b| b.as_ptr());
                        j.bias_len = db.map_or(0, |b| b.len());
                        j.x_ptr = pooled.as_ptr();
                        j.x_len = pooled.len();
                        j.y_ptr = out_vec.as_mut_ptr();
                        j.y_len = out_vec.len();
                        j.t_len = 1;
                        j.r0 = 0;
                        j.r1 = mid;
                        j.state.store(1, Ordering::Release);
                    }
                    self.matmat_range(dw, db, &pooled, 1, &mut out_vec, mid, dw.out_dim);
                    wait_idle(jp);
                } else {
                    self.matmat_range(dw, db, &pooled, 1, &mut out_vec, 0, dw.out_dim);
                }
            } else {
                out_vec.copy_from_slice(&pooled);
            }

            unsafe {
                (*job_cell.get()).state.store(2, Ordering::Release);
            }
            let _ = worker_handle.join();

            if (self.hdr.flags & BERT_FLAG_L2) != 0 {
                let n2: f32 = out_vec.iter().map(|&v| v * v).sum();
                let norm = n2.sqrt();
                let inv = 1.0f32 / norm.max(1e-6);
                for v in &mut out_vec {
                    *v *= inv;
                }
            }
            out_vec
        })
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn layernorm(x: &[f32], w: &[f32], b: &[f32], eps: f32, y: &mut [f32]) {
    let h = x.len();
    let mut mean = 0.0f32;
    for &v in x {
        mean += v;
    }
    mean /= h as f32;
    let mut var = 0.0f32;
    for &v in x {
        let df = v - mean;
        var += df * df;
    }
    var /= h as f32;
    let inv = 1.0f32 / (var + eps).sqrt();
    for d in 0..h {
        y[d] = (x[d] - mean) * inv * w[d] + b[d];
    }
}

#[inline]
fn gelu_erf_range(buf: &mut [f32]) {
    const INV_SQRT2: f32 = std::f32::consts::FRAC_1_SQRT_2;
    for v in buf.iter_mut() {
        let x = *v;
        *v = 0.5 * x * (1.0 + libm::erff(x * INV_SQRT2));
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn dot_q4_g32_scalar(qrow: &[u8], srow: &[u16], x: &[f32], in_dim: usize) -> f32 {
    let ng = in_dim >> 5;
    let mut acc = 0.0f32;
    for g in 0..ng {
        let qp = &qrow[g << 4..(g << 4) + 16];
        let xp = &x[g << 5..(g << 5) + 32];
        let sc = fp16_to_fp32(srow[g]);
        let mut gacc = 0.0f32;
        for b in 0..16 {
            let byte = qp[b];
            gacc += (((byte & 0x0F) as i32) - 8) as f32 * xp[2 * b]
                + ((((byte >> 4) & 0x0F) as i32) - 8) as f32 * xp[2 * b + 1];
        }
        acc += gacc * sc;
    }
    acc
}

#[cfg(not(target_arch = "aarch64"))]
fn dot_q8_g32_scalar(qrow: &[u8], srow: &[u16], x: &[f32], in_dim: usize) -> f32 {
    let ng = in_dim >> 5;
    let mut acc = 0.0f32;
    for g in 0..ng {
        let qp = &qrow[g << 5..(g << 5) + 32];
        let xp = &x[g << 5..(g << 5) + 32];
        let sc = fp16_to_fp32(srow[g]);
        let mut gacc = 0.0f32;
        for i in 0..32 {
            gacc += (qp[i] as i8 as f32) * xp[i];
        }
        acc += gacc * sc;
    }
    acc
}

#[cfg(not(target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
fn matmat_q_bias_range_scalar(
    q: &[u8],
    scales: &[u16],
    out_d: usize,
    in_d: usize,
    bits: u32,
    bias: Option<&[f32]>,
    x: &[f32],
    t_len: usize,
    y: &mut [f32],
    r0: usize,
    r1: usize,
) {
    let ng = in_d >> 5;
    let rb = if bits == 8 { in_d } else { in_d >> 1 };
    for r in r0..r1 {
        let qrow = &q[r * rb..(r + 1) * rb];
        let srow = &scales[r * ng..(r + 1) * ng];
        let bv = bias.map_or(0.0, |b| b[r]);
        for t in 0..t_len {
            let xt = &x[t * in_d..(t + 1) * in_d];
            let d = if bits == 8 {
                dot_q8_g32_scalar(qrow, srow, xt, in_d)
            } else {
                dot_q4_g32_scalar(qrow, srow, xt, in_d)
            };
            y[t * out_d + r] = bv + d;
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
fn attn_heads_range_scalar(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    ao: &mut [f32],
    t_len: usize,
    h_dim: usize,
    hd: usize,
    inv_sqrt_hd: f32,
    h0: usize,
    h1: usize,
) {
    let mut sc = [0.0f32; BERT_MAX_SEQ];
    for h in h0..h1 {
        let hoff = h * hd;
        for t in 0..t_len {
            let qh = &q[t * h_dim + hoff..t * h_dim + hoff + hd];
            let mut mx = -1e30f32;
            for j in 0..t_len {
                let kh = &k[j * h_dim + hoff..j * h_dim + hoff + hd];
                let mut s = 0.0f32;
                for d in 0..hd {
                    s += qh[d] * kh[d];
                }
                s *= inv_sqrt_hd;
                sc[j] = s;
                if s > mx {
                    mx = s;
                }
            }
            let mut sum = 0.0f32;
            for s in sc[..t_len].iter_mut() {
                *s = (*s - mx).exp();
                sum += *s;
            }
            let inv_s = 1.0f32 / sum;
            let aoh = &mut ao[t * h_dim + hoff..t * h_dim + hoff + hd];
            for (j, &w_raw) in sc[..t_len].iter().enumerate() {
                let w = w_raw * inv_s;
                let vh = &v[j * h_dim + hoff..j * h_dim + hoff + hd];
                for d in 0..hd {
                    aoh[d] += w * vh[d];
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
#[inline]
unsafe fn hsum256_ps(v: std::arch::x86_64::__m256) -> f32 {
    use std::arch::x86_64::*;
    let lo = _mm256_castps256_ps128(v);
    let hi = _mm256_extractf128_ps(v, 1);
    let s4 = _mm_add_ps(lo, hi);
    let sh = _mm_movehdup_ps(s4);
    let s2 = _mm_add_ps(s4, sh);
    let sh2 = _mm_movehl_ps(sh, s2);
    _mm_cvtss_f32(_mm_add_ss(s2, sh2))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn layernorm_avx2(x: &[f32], w: &[f32], b: &[f32], eps: f32, y: &mut [f32]) {
    use std::arch::x86_64::*;
    let h = x.len();
    let xp = x.as_ptr();
    let wp = w.as_ptr();
    let bp = b.as_ptr();
    let yp = y.as_mut_ptr();
    let mut sum_v = _mm256_setzero_ps();
    let mut i = 0usize;
    while i + 8 <= h {
        sum_v = _mm256_add_ps(sum_v, _mm256_loadu_ps(xp.add(i)));
        i += 8;
    }
    let mut mean = hsum256_ps(sum_v);
    while i < h {
        mean += *xp.add(i);
        i += 1;
    }
    mean /= h as f32;
    let vmean = _mm256_set1_ps(mean);
    let mut var_v = _mm256_setzero_ps();
    i = 0;
    while i + 8 <= h {
        let df = _mm256_sub_ps(_mm256_loadu_ps(xp.add(i)), vmean);
        var_v = _mm256_fmadd_ps(df, df, var_v);
        i += 8;
    }
    let mut var = hsum256_ps(var_v);
    while i < h {
        let df = *xp.add(i) - mean;
        var += df * df;
        i += 1;
    }
    var /= h as f32;
    let inv = 1.0f32 / (var + eps).sqrt();
    let vinv = _mm256_set1_ps(inv);
    i = 0;
    while i + 8 <= h {
        let df = _mm256_sub_ps(_mm256_loadu_ps(xp.add(i)), vmean);
        let nw = _mm256_mul_ps(_mm256_mul_ps(df, vinv), _mm256_loadu_ps(wp.add(i)));
        _mm256_storeu_ps(yp.add(i), _mm256_add_ps(nw, _mm256_loadu_ps(bp.add(i))));
        i += 8;
    }
    while i < h {
        *yp.add(i) = (*xp.add(i) - mean) * inv * *wp.add(i) + *bp.add(i);
        i += 1;
    }
}

/// 8-wide AVX2+FMA fast `exp(-x)` for `x >= 0` (Cephes-style degree-5 minimax, max rel err < 3e-7)
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
#[inline]
unsafe fn exp_neg_avx2(x_nonneg: std::arch::x86_64::__m256) -> std::arch::x86_64::__m256 {
    use std::arch::x86_64::*;
    // Clamp input to [0, 88.0] so exp(-x) never underflows IEEE exponent bits
    let x = _mm256_min_ps(x_nonneg, _mm256_set1_ps(88.0));
    let neg_x = _mm256_sub_ps(_mm256_setzero_ps(), x);
    let log2e = _mm256_set1_ps(std::f32::consts::LOG2_E);
    let ln2_hi = _mm256_set1_ps(0.693_359_4_f32);
    let ln2_lo = _mm256_set1_ps(-2.121_944_4e-4_f32);
    let n = _mm256_round_ps(_mm256_mul_ps(neg_x, log2e), _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC);
    // r = neg_x - n * ln2
    let r = _mm256_fnmadd_ps(n, ln2_lo, _mm256_fnmadd_ps(n, ln2_hi, neg_x));
    let mut p = _mm256_set1_ps(1.388_888_9e-3_f32);
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(8.333_334e-3_f32));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(4.166_666_8e-2_f32));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(1.666_666_7e-1_f32));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(5.0e-1_f32));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(1.0_f32));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(1.0_f32));
    let ni = _mm256_cvtps_epi32(n);
    let pow2n = _mm256_castsi256_ps(_mm256_slli_epi32(_mm256_add_epi32(ni, _mm256_set1_epi32(127)), 23));
    _mm256_mul_ps(p, pow2n)
}

/// 8-wide AVX2+FMA exact-erf GELU (Abramowitz & Stegun 7.1.26, max abs err <= 1.5e-7!)
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn gelu_erf_range_avx2(buf: &mut [f32]) {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    let inv_sqrt2 = _mm256_set1_ps(std::f32::consts::FRAC_1_SQRT_2);
    let half = _mm256_set1_ps(0.5);
    let one = _mm256_set1_ps(1.0);
    let sign_mask = _mm256_set1_ps(-0.0);
    let p_c = _mm256_set1_ps(0.327_591_1_f32);
    let a1 = _mm256_set1_ps(0.254_829_6_f32);
    let a2 = _mm256_set1_ps(-0.284_496_74_f32);
    let a3 = _mm256_set1_ps(1.421_413_7_f32);
    let a4 = _mm256_set1_ps(-1.453_152_1_f32);
    let a5 = _mm256_set1_ps(1.061_405_4_f32);
    let mut i = 0usize;
    while i + 8 <= len {
        let v = _mm256_loadu_ps(ptr.add(i));
        let z = _mm256_mul_ps(v, inv_sqrt2);
        let sign = _mm256_and_ps(z, sign_mask);
        let az = _mm256_andnot_ps(sign_mask, z);
        let t = _mm256_div_ps(one, _mm256_fmadd_ps(p_c, az, one));
        let mut poly = _mm256_fmadd_ps(a5, t, a4);
        poly = _mm256_fmadd_ps(poly, t, a3);
        poly = _mm256_fmadd_ps(poly, t, a2);
        poly = _mm256_fmadd_ps(poly, t, a1);
        poly = _mm256_mul_ps(poly, t);
        let em = exp_neg_avx2(_mm256_mul_ps(az, az));
        let erf_abs = _mm256_fnmadd_ps(poly, em, one);
        let erf_v = _mm256_or_ps(erf_abs, sign);
        let out = _mm256_mul_ps(_mm256_mul_ps(half, v), _mm256_add_ps(one, erf_v));
        _mm256_storeu_ps(ptr.add(i), out);
        i += 8;
    }
    if i < len {
        gelu_erf_range(&mut buf[i..]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
#[inline]
unsafe fn fp16_to_fp32_f16c(h: u16) -> f32 {
    use std::arch::x86_64::*;
    let v = _mm_cvtsi32_si128(h as i32);
    let f = _mm_cvtph_ps(v);
    _mm_cvtss_f32(f)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn dot_q4_g32_avx2(qrow: *const u8, srow: *const u16, x: *const f32, in_dim: usize) -> f32 {
    use std::arch::x86_64::*;
    let ng = in_dim >> 5;
    let mut total = _mm256_setzero_ps();
    let mask_lo = _mm_set1_epi8(0x0F);
    let bias8 = _mm_set1_epi8(8);
    for g in 0..ng {
        let qp = qrow.add(g << 4);
        let xp = x.add(g << 5);
        let sc = fp16_to_fp32_f16c(*srow.add(g));
        let packed = _mm_loadu_si128(qp as *const __m128i);
        let lo = _mm_sub_epi8(_mm_and_si128(packed, mask_lo), bias8);
        let hi = _mm_sub_epi8(_mm_and_si128(_mm_srli_epi16(packed, 4), mask_lo), bias8);
        let v0_15 = _mm_unpacklo_epi8(lo, hi);
        let v16_31 = _mm_unpackhi_epi8(lo, hi);
        let mut gs = _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0_15)), _mm256_loadu_ps(xp));
        gs = _mm256_fmadd_ps(
            _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v0_15, 8))),
            _mm256_loadu_ps(xp.add(8)),
            gs,
        );
        gs = _mm256_fmadd_ps(
            _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v16_31)),
            _mm256_loadu_ps(xp.add(16)),
            gs,
        );
        gs = _mm256_fmadd_ps(
            _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v16_31, 8))),
            _mm256_loadu_ps(xp.add(24)),
            gs,
        );
        total = _mm256_fmadd_ps(gs, _mm256_set1_ps(sc), total);
    }
    hsum256_ps(total)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn dot_q8_g32_avx2(qrow: *const u8, srow: *const u16, x: *const f32, in_dim: usize) -> f32 {
    use std::arch::x86_64::*;
    let ng = in_dim >> 5;
    let mut total = _mm256_setzero_ps();
    for g in 0..ng {
        let qp = qrow.add(g << 5);
        let xp = x.add(g << 5);
        let sc = fp16_to_fp32_f16c(*srow.add(g));
        let v0_15 = _mm_loadu_si128(qp as *const __m128i);
        let v16_31 = _mm_loadu_si128(qp.add(16) as *const __m128i);
        let mut gs = _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0_15)), _mm256_loadu_ps(xp));
        gs = _mm256_fmadd_ps(
            _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v0_15, 8))),
            _mm256_loadu_ps(xp.add(8)),
            gs,
        );
        gs = _mm256_fmadd_ps(
            _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v16_31)),
            _mm256_loadu_ps(xp.add(16)),
            gs,
        );
        gs = _mm256_fmadd_ps(
            _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v16_31, 8))),
            _mm256_loadu_ps(xp.add(24)),
            gs,
        );
        total = _mm256_fmadd_ps(gs, _mm256_set1_ps(sc), total);
    }
    hsum256_ps(total)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn unpack_row_avx2(
    q: *const u8,
    scales: *const u16,
    in_d: usize,
    bits: u32,
    r: usize,
    w_row: *mut f32,
) {
    use std::arch::x86_64::*;
    let ng = in_d >> 5;
    let rb = if bits == 8 { in_d } else { in_d >> 1 };
    let qrow = q.add(r * rb);
    let srow = scales.add(r * ng);
    if bits == 8 {
        for g in 0..ng {
            let qp = qrow.add(g << 5);
            let wp = w_row.add(g << 5);
            let vsc = _mm256_set1_ps(fp16_to_fp32_f16c(*srow.add(g)));
            let v0_15 = _mm_loadu_si128(qp as *const __m128i);
            let v16_31 = _mm_loadu_si128(qp.add(16) as *const __m128i);
            _mm256_storeu_ps(wp, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0_15)), vsc));
            _mm256_storeu_ps(
                wp.add(8),
                _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v0_15, 8))), vsc),
            );
            _mm256_storeu_ps(
                wp.add(16),
                _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v16_31)), vsc),
            );
            _mm256_storeu_ps(
                wp.add(24),
                _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v16_31, 8))), vsc),
            );
        }
    } else {
        let mask_lo = _mm_set1_epi8(0x0F);
        let bias8 = _mm_set1_epi8(8);
        for g in 0..ng {
            let qp = qrow.add(g << 4);
            let wp = w_row.add(g << 5);
            let vsc = _mm256_set1_ps(fp16_to_fp32_f16c(*srow.add(g)));
            let packed = _mm_loadu_si128(qp as *const __m128i);
            let lo = _mm_sub_epi8(_mm_and_si128(packed, mask_lo), bias8);
            let hi = _mm_sub_epi8(_mm_and_si128(_mm_srli_epi16(packed, 4), mask_lo), bias8);
            let v0_15 = _mm_unpacklo_epi8(lo, hi);
            let v16_31 = _mm_unpackhi_epi8(lo, hi);
            _mm256_storeu_ps(wp, _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0_15)), vsc));
            _mm256_storeu_ps(
                wp.add(8),
                _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v0_15, 8))), vsc),
            );
            _mm256_storeu_ps(
                wp.add(16),
                _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v16_31)), vsc),
            );
            _mm256_storeu_ps(
                wp.add(24),
                _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128(v16_31, 8))), vsc),
            );
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
#[allow(clippy::too_many_arguments)]
unsafe fn matmat_q_bias_range_avx2(
    q: &[u8],
    scales: &[u16],
    out_d: usize,
    in_d: usize,
    bits: u32,
    bias: Option<&[f32]>,
    x: &[f32],
    t_len: usize,
    y: &mut [f32],
    r0: usize,
    r1: usize,
) {
    use std::arch::x86_64::*;
    let ng = in_d >> 5;
    let rb = if bits == 8 { in_d } else { in_d >> 1 };
    let qp = q.as_ptr();
    let sp = scales.as_ptr();
    let xp = x.as_ptr();
    let yp = y.as_mut_ptr();

    if t_len == 1 {
        for r in r0..r1 {
            let bv = bias.map_or(0.0, |b| b[r]);
            let d = if bits == 8 {
                dot_q8_g32_avx2(qp.add(r * rb), sp.add(r * ng), xp, in_d)
            } else {
                dot_q4_g32_avx2(qp.add(r * rb), sp.add(r * ng), xp, in_d)
            };
            *yp.add(r) = bv + d;
        }
        return;
    }

    let mut r = r0;
    if in_d <= 2048 {
        let mut w4_uninit = std::mem::MaybeUninit::<[[f32; 2048]; 4]>::uninit();
        let w4_base = w4_uninit.as_mut_ptr() as *mut f32;
        let w0p = w4_base;
        let w1p = w4_base.add(2048);
        let w2p = w4_base.add(4096);
        let w3p = w4_base.add(6144);
        while r + 3 < r1 {
            unpack_row_avx2(qp, sp, in_d, bits, r, w0p);
            unpack_row_avx2(qp, sp, in_d, bits, r + 1, w1p);
            unpack_row_avx2(qp, sp, in_d, bits, r + 2, w2p);
            unpack_row_avx2(qp, sp, in_d, bits, r + 3, w3p);
            let (b0, b1, b2, b3) = match bias {
                Some(b) => (b[r], b[r + 1], b[r + 2], b[r + 3]),
                None => (0.0, 0.0, 0.0, 0.0),
            };
            let mut t = 0usize;
            while t + 1 < t_len {
                let x0 = xp.add(t * in_d);
                let x1 = xp.add((t + 1) * in_d);
                let mut c00 = _mm256_setzero_ps();
                let mut c01 = _mm256_setzero_ps();
                let mut c02 = _mm256_setzero_ps();
                let mut c03 = _mm256_setzero_ps();
                let mut c10 = _mm256_setzero_ps();
                let mut c11 = _mm256_setzero_ps();
                let mut c12 = _mm256_setzero_ps();
                let mut c13 = _mm256_setzero_ps();
                let mut k = 0usize;
                while k < in_d {
                    let vx0 = _mm256_loadu_ps(x0.add(k));
                    let vx1 = _mm256_loadu_ps(x1.add(k));
                    let vw0 = _mm256_loadu_ps(w0p.add(k));
                    let vw1 = _mm256_loadu_ps(w1p.add(k));
                    let vw2 = _mm256_loadu_ps(w2p.add(k));
                    let vw3 = _mm256_loadu_ps(w3p.add(k));
                    c00 = _mm256_fmadd_ps(vw0, vx0, c00);
                    c01 = _mm256_fmadd_ps(vw1, vx0, c01);
                    c02 = _mm256_fmadd_ps(vw2, vx0, c02);
                    c03 = _mm256_fmadd_ps(vw3, vx0, c03);
                    c10 = _mm256_fmadd_ps(vw0, vx1, c10);
                    c11 = _mm256_fmadd_ps(vw1, vx1, c11);
                    c12 = _mm256_fmadd_ps(vw2, vx1, c12);
                    c13 = _mm256_fmadd_ps(vw3, vx1, c13);
                    k += 8;
                }
                let y0 = yp.add(t * out_d + r);
                let y1 = yp.add((t + 1) * out_d + r);
                *y0 = b0 + hsum256_ps(c00);
                *y0.add(1) = b1 + hsum256_ps(c01);
                *y0.add(2) = b2 + hsum256_ps(c02);
                *y0.add(3) = b3 + hsum256_ps(c03);
                *y1 = b0 + hsum256_ps(c10);
                *y1.add(1) = b1 + hsum256_ps(c11);
                *y1.add(2) = b2 + hsum256_ps(c12);
                *y1.add(3) = b3 + hsum256_ps(c13);
                t += 2;
            }
            while t < t_len {
                let xt = xp.add(t * in_d);
                let mut c0 = _mm256_setzero_ps();
                let mut c1 = _mm256_setzero_ps();
                let mut c2 = _mm256_setzero_ps();
                let mut c3 = _mm256_setzero_ps();
                let mut k = 0usize;
                while k < in_d {
                    let vx = _mm256_loadu_ps(xt.add(k));
                    c0 = _mm256_fmadd_ps(_mm256_loadu_ps(w0p.add(k)), vx, c0);
                    c1 = _mm256_fmadd_ps(_mm256_loadu_ps(w1p.add(k)), vx, c1);
                    c2 = _mm256_fmadd_ps(_mm256_loadu_ps(w2p.add(k)), vx, c2);
                    c3 = _mm256_fmadd_ps(_mm256_loadu_ps(w3p.add(k)), vx, c3);
                    k += 8;
                }
                let yt = yp.add(t * out_d + r);
                *yt = b0 + hsum256_ps(c0);
                *yt.add(1) = b1 + hsum256_ps(c1);
                *yt.add(2) = b2 + hsum256_ps(c2);
                *yt.add(3) = b3 + hsum256_ps(c3);
                t += 1;
            }
            r += 4;
        }
    }
    if r < r1 {
        let mut w_row_uninit = std::mem::MaybeUninit::<[f32; 8192]>::uninit();
        let wp = w_row_uninit.as_mut_ptr() as *mut f32;
        while r < r1 {
            unpack_row_avx2(qp, sp, in_d, bits, r, wp);
            let bv = bias.map_or(0.0, |b| b[r]);
            for t in 0..t_len {
                let xt = xp.add(t * in_d);
                let mut a0 = _mm256_setzero_ps();
                let mut a1 = _mm256_setzero_ps();
                let mut k = 0usize;
                while k < in_d {
                    a0 = _mm256_fmadd_ps(_mm256_loadu_ps(wp.add(k)), _mm256_loadu_ps(xt.add(k)), a0);
                    a1 = _mm256_fmadd_ps(
                        _mm256_loadu_ps(wp.add(k + 8)),
                        _mm256_loadu_ps(xt.add(k + 8)),
                        a1,
                    );
                    k += 16;
                }
                *yp.add(t * out_d + r) = bv + hsum256_ps(_mm256_add_ps(a0, a1));
            }
            r += 1;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
#[inline]
unsafe fn dot_f32_avx2(a: *const f32, b: *const f32, n: usize) -> f32 {
    use std::arch::x86_64::*;
    let mut acc = _mm256_setzero_ps();
    let mut i = 0usize;
    while i + 8 <= n {
        acc = _mm256_fmadd_ps(_mm256_loadu_ps(a.add(i)), _mm256_loadu_ps(b.add(i)), acc);
        i += 8;
    }
    let mut s = hsum256_ps(acc);
    while i < n {
        s += *a.add(i) * *b.add(i);
        i += 1;
    }
    s
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
#[inline]
unsafe fn axpy_f32_avx2(dst: *mut f32, src: *const f32, w: f32, n: usize) {
    use std::arch::x86_64::*;
    let vw = _mm256_set1_ps(w);
    let mut i = 0usize;
    while i + 8 <= n {
        _mm256_storeu_ps(
            dst.add(i),
            _mm256_fmadd_ps(vw, _mm256_loadu_ps(src.add(i)), _mm256_loadu_ps(dst.add(i))),
        );
        i += 8;
    }
    while i < n {
        *dst.add(i) += w * *src.add(i);
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
#[allow(clippy::too_many_arguments)]
unsafe fn attn_heads_range_avx2(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    ao: &mut [f32],
    t_len: usize,
    h_dim: usize,
    hd: usize,
    inv_sqrt_hd: f32,
    h0: usize,
    h1: usize,
) {
    let mut sc_uninit = std::mem::MaybeUninit::<[f32; BERT_MAX_SEQ]>::uninit();
    let sc = sc_uninit.as_mut_ptr() as *mut f32;
    let qp = q.as_ptr();
    let kp = k.as_ptr();
    let vp = v.as_ptr();
    let aop = ao.as_mut_ptr();
    for h in h0..h1 {
        let hoff = h * hd;
        for t in 0..t_len {
            let qh = qp.add(t * h_dim + hoff);
            let mut mx = -1e30f32;
            for j in 0..t_len {
                let s = dot_f32_avx2(qh, kp.add(j * h_dim + hoff), hd) * inv_sqrt_hd;
                *sc.add(j) = s;
                if s > mx {
                    mx = s;
                }
            }
            let mut sum = 0.0f32;
            for j in 0..t_len {
                let ev = (*sc.add(j) - mx).exp();
                *sc.add(j) = ev;
                sum += ev;
            }
            let inv_s = 1.0f32 / sum;
            let aoh = aop.add(t * h_dim + hoff);
            for j in 0..t_len {
                axpy_f32_avx2(aoh, vp.add(j * h_dim + hoff), *sc.add(j) * inv_s, hd);
            }
        }
    }
}

// =========================================================================
// ARM64 NEON SIMD kernels (Apple Silicon M1-M4 & Linux aarch64)
// =========================================================================

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn layernorm_neon(x: &[f32], w: &[f32], b: &[f32], eps: f32, y: &mut [f32]) {
    use std::arch::aarch64::*;
    let h = x.len();
    let xp = x.as_ptr();
    let wp = w.as_ptr();
    let bp = b.as_ptr();
    let yp = y.as_mut_ptr();
    let mut s_v = vdupq_n_f32(0.0);
    let mut i = 0usize;
    while i + 4 <= h {
        s_v = vaddq_f32(s_v, vld1q_f32(xp.add(i)));
        i += 4;
    }
    let mut mean = vaddvq_f32(s_v);
    while i < h {
        mean += *xp.add(i);
        i += 1;
    }
    mean /= h as f32;

    let vmean = vdupq_n_f32(mean);
    let mut var_v = vdupq_n_f32(0.0);
    i = 0;
    while i + 4 <= h {
        let df = vsubq_f32(vld1q_f32(xp.add(i)), vmean);
        var_v = vfmaq_f32(var_v, df, df);
        i += 4;
    }
    let mut var = vaddvq_f32(var_v);
    while i < h {
        let df = *xp.add(i) - mean;
        var += df * df;
        i += 1;
    }
    let inv = 1.0f32 / (var / (h as f32) + eps).sqrt();
    let vinv = vdupq_n_f32(inv);
    i = 0;
    while i + 4 <= h {
        let norm = vmulq_f32(vsubq_f32(vld1q_f32(xp.add(i)), vmean), vinv);
        let out = vfmaq_f32(vld1q_f32(bp.add(i)), norm, vld1q_f32(wp.add(i)));
        vst1q_f32(yp.add(i), out);
        i += 4;
    }
    while i < h {
        *yp.add(i) = (*xp.add(i) - mean) * inv * *wp.add(i) + *bp.add(i);
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn store_i8x16_scaled_neon(v: std::arch::aarch64::int8x16_t, vsc: std::arch::aarch64::float32x4_t, dst: *mut f32) {
    use std::arch::aarch64::*;
    let lo16 = vmovl_s8(vget_low_s8(v));
    let hi16 = vmovl_s8(vget_high_s8(v));
    vst1q_f32(dst, vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo16))), vsc));
    vst1q_f32(dst.add(4), vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo16))), vsc));
    vst1q_f32(dst.add(8), vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi16))), vsc));
    vst1q_f32(dst.add(12), vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi16))), vsc));
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn dot_i8x16_f32_neon(v: std::arch::aarch64::int8x16_t, x: *const f32, acc: std::arch::aarch64::float32x4_t) -> std::arch::aarch64::float32x4_t {
    use std::arch::aarch64::*;
    let lo16 = vmovl_s8(vget_low_s8(v));
    let hi16 = vmovl_s8(vget_high_s8(v));
    let mut a = vfmaq_f32(acc, vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo16))), vld1q_f32(x));
    a = vfmaq_f32(a, vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo16))), vld1q_f32(x.add(4)));
    a = vfmaq_f32(a, vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi16))), vld1q_f32(x.add(8)));
    vfmaq_f32(a, vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi16))), vld1q_f32(x.add(12)))
}

#[cfg(target_arch = "aarch64")]
unsafe fn dot_q4_g32_neon(qrow: *const u8, srow: *const u16, x: *const f32, in_dim: usize) -> f32 {
    use std::arch::aarch64::*;
    let ng = in_dim >> 5;
    let mask_lo = vdupq_n_u8(0x0F);
    let bias8 = vdupq_n_s8(8);
    let mut total = vdupq_n_f32(0.0);
    for g in 0..ng {
        let qp = qrow.add(g << 4);
        let xp = x.add(g << 5);
        let vsc = vdupq_n_f32(fp16_to_fp32(*srow.add(g)));
        let packed = vld1q_u8(qp);
        let lo = vsubq_s8(vreinterpretq_s8_u8(vandq_u8(packed, mask_lo)), bias8);
        let hi = vsubq_s8(vreinterpretq_s8_u8(vshrq_n_u8::<4>(packed)), bias8);
        let v0_15 = vzip1q_s8(lo, hi);
        let v16_31 = vzip2q_s8(lo, hi);
        let gs = dot_i8x16_f32_neon(v16_31, xp.add(16), dot_i8x16_f32_neon(v0_15, xp, vdupq_n_f32(0.0)));
        total = vfmaq_f32(total, gs, vsc);
    }
    vaddvq_f32(total)
}

#[cfg(target_arch = "aarch64")]
unsafe fn dot_q8_g32_neon(qrow: *const u8, srow: *const u16, x: *const f32, in_dim: usize) -> f32 {
    use std::arch::aarch64::*;
    let ng = in_dim >> 5;
    let mut total = vdupq_n_f32(0.0);
    for g in 0..ng {
        let qp = qrow.add(g << 5) as *const i8;
        let xp = x.add(g << 5);
        let vsc = vdupq_n_f32(fp16_to_fp32(*srow.add(g)));
        let v0_15 = vld1q_s8(qp);
        let v16_31 = vld1q_s8(qp.add(16));
        let gs = dot_i8x16_f32_neon(v16_31, xp.add(16), dot_i8x16_f32_neon(v0_15, xp, vdupq_n_f32(0.0)));
        total = vfmaq_f32(total, gs, vsc);
    }
    vaddvq_f32(total)
}

#[cfg(target_arch = "aarch64")]
unsafe fn unpack_row_neon(
    q: *const u8,
    scales: *const u16,
    in_d: usize,
    bits: u32,
    r: usize,
    w_row: *mut f32,
) {
    use std::arch::aarch64::*;
    let ng = in_d >> 5;
    let rb = if bits == 8 { in_d } else { in_d >> 1 };
    let qrow = q.add(r * rb);
    let srow = scales.add(r * ng);
    if bits == 8 {
        for g in 0..ng {
            let qp = qrow.add(g << 5) as *const i8;
            let wp = w_row.add(g << 5);
            let vsc = vdupq_n_f32(fp16_to_fp32(*srow.add(g)));
            store_i8x16_scaled_neon(vld1q_s8(qp), vsc, wp);
            store_i8x16_scaled_neon(vld1q_s8(qp.add(16)), vsc, wp.add(16));
        }
    } else {
        let mask_lo = vdupq_n_u8(0x0F);
        let bias8 = vdupq_n_s8(8);
        for g in 0..ng {
            let qp = qrow.add(g << 4);
            let wp = w_row.add(g << 5);
            let vsc = vdupq_n_f32(fp16_to_fp32(*srow.add(g)));
            let packed = vld1q_u8(qp);
            let lo = vsubq_s8(vreinterpretq_s8_u8(vandq_u8(packed, mask_lo)), bias8);
            let hi = vsubq_s8(vreinterpretq_s8_u8(vshrq_n_u8::<4>(packed)), bias8);
            store_i8x16_scaled_neon(vzip1q_s8(lo, hi), vsc, wp);
            store_i8x16_scaled_neon(vzip2q_s8(lo, hi), vsc, wp.add(16));
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(clippy::too_many_arguments)]
unsafe fn matmat_q_bias_range_neon(
    q: &[u8],
    scales: &[u16],
    out_d: usize,
    in_d: usize,
    bits: u32,
    bias: Option<&[f32]>,
    x: &[f32],
    t_len: usize,
    y: &mut [f32],
    r0: usize,
    r1: usize,
) {
    use std::arch::aarch64::*;
    let ng = in_d >> 5;
    let rb = if bits == 8 { in_d } else { in_d >> 1 };
    let qp = q.as_ptr();
    let sp = scales.as_ptr();
    let xp = x.as_ptr();
    let yp = y.as_mut_ptr();

    if t_len == 1 {
        for r in r0..r1 {
            let bv = bias.map_or(0.0, |b| b[r]);
            let d = if bits == 8 {
                dot_q8_g32_neon(qp.add(r * rb), sp.add(r * ng), xp, in_d)
            } else {
                dot_q4_g32_neon(qp.add(r * rb), sp.add(r * ng), xp, in_d)
            };
            *yp.add(r) = bv + d;
        }
        return;
    }

    let mut r = r0;
    if in_d <= 2048 {
        let mut w4_uninit = std::mem::MaybeUninit::<[[f32; 2048]; 4]>::uninit();
        let w4_base = w4_uninit.as_mut_ptr() as *mut f32;
        let w0p = w4_base;
        let w1p = w4_base.add(2048);
        let w2p = w4_base.add(4096);
        let w3p = w4_base.add(6144);
        while r + 3 < r1 {
            unpack_row_neon(qp, sp, in_d, bits, r, w0p);
            unpack_row_neon(qp, sp, in_d, bits, r + 1, w1p);
            unpack_row_neon(qp, sp, in_d, bits, r + 2, w2p);
            unpack_row_neon(qp, sp, in_d, bits, r + 3, w3p);
            let (b0, b1, b2, b3) = match bias {
                Some(b) => (b[r], b[r + 1], b[r + 2], b[r + 3]),
                None => (0.0, 0.0, 0.0, 0.0),
            };
            let mut t = 0usize;
            while t + 1 < t_len {
                let x0 = xp.add(t * in_d);
                let x1 = xp.add((t + 1) * in_d);
                let mut c00 = vdupq_n_f32(0.0);
                let mut c01 = vdupq_n_f32(0.0);
                let mut c02 = vdupq_n_f32(0.0);
                let mut c03 = vdupq_n_f32(0.0);
                let mut c10 = vdupq_n_f32(0.0);
                let mut c11 = vdupq_n_f32(0.0);
                let mut c12 = vdupq_n_f32(0.0);
                let mut c13 = vdupq_n_f32(0.0);
                let mut k = 0usize;
                while k < in_d {
                    let vx0 = vld1q_f32(x0.add(k));
                    let vx1 = vld1q_f32(x1.add(k));
                    let vw0 = vld1q_f32(w0p.add(k));
                    let vw1 = vld1q_f32(w1p.add(k));
                    let vw2 = vld1q_f32(w2p.add(k));
                    let vw3 = vld1q_f32(w3p.add(k));
                    c00 = vfmaq_f32(c00, vw0, vx0);
                    c01 = vfmaq_f32(c01, vw1, vx0);
                    c02 = vfmaq_f32(c02, vw2, vx0);
                    c03 = vfmaq_f32(c03, vw3, vx0);
                    c10 = vfmaq_f32(c10, vw0, vx1);
                    c11 = vfmaq_f32(c11, vw1, vx1);
                    c12 = vfmaq_f32(c12, vw2, vx1);
                    c13 = vfmaq_f32(c13, vw3, vx1);
                    k += 4;
                }
                let y0 = yp.add(t * out_d + r);
                let y1 = yp.add((t + 1) * out_d + r);
                *y0 = b0 + vaddvq_f32(c00);
                *y0.add(1) = b1 + vaddvq_f32(c01);
                *y0.add(2) = b2 + vaddvq_f32(c02);
                *y0.add(3) = b3 + vaddvq_f32(c03);
                *y1 = b0 + vaddvq_f32(c10);
                *y1.add(1) = b1 + vaddvq_f32(c11);
                *y1.add(2) = b2 + vaddvq_f32(c12);
                *y1.add(3) = b3 + vaddvq_f32(c13);
                t += 2;
            }
            while t < t_len {
                let xt = xp.add(t * in_d);
                let mut c0 = vdupq_n_f32(0.0);
                let mut c1 = vdupq_n_f32(0.0);
                let mut c2 = vdupq_n_f32(0.0);
                let mut c3 = vdupq_n_f32(0.0);
                let mut k = 0usize;
                while k < in_d {
                    let vx = vld1q_f32(xt.add(k));
                    c0 = vfmaq_f32(c0, vld1q_f32(w0p.add(k)), vx);
                    c1 = vfmaq_f32(c1, vld1q_f32(w1p.add(k)), vx);
                    c2 = vfmaq_f32(c2, vld1q_f32(w2p.add(k)), vx);
                    c3 = vfmaq_f32(c3, vld1q_f32(w3p.add(k)), vx);
                    k += 4;
                }
                let yt = yp.add(t * out_d + r);
                *yt = b0 + vaddvq_f32(c0);
                *yt.add(1) = b1 + vaddvq_f32(c1);
                *yt.add(2) = b2 + vaddvq_f32(c2);
                *yt.add(3) = b3 + vaddvq_f32(c3);
                t += 1;
            }
            r += 4;
        }
    }

    while r < r1 {
        let bv = bias.map_or(0.0, |b| b[r]);
        let qr = qp.add(r * rb);
        let sr = sp.add(r * ng);
        for t in 0..t_len {
            let xt = xp.add(t * in_d);
            let d = if bits == 8 {
                dot_q8_g32_neon(qr, sr, xt, in_d)
            } else {
                dot_q4_g32_neon(qr, sr, xt, in_d)
            };
            *yp.add(t * out_d + r) = bv + d;
        }
        r += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn dot_f32_neon_egb(a: *const f32, b: *const f32, n: usize) -> f32 {
    use std::arch::aarch64::*;
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let mut i = 0usize;
    while i + 8 <= n {
        acc0 = vfmaq_f32(acc0, vld1q_f32(a.add(i)), vld1q_f32(b.add(i)));
        acc1 = vfmaq_f32(acc1, vld1q_f32(a.add(i + 4)), vld1q_f32(b.add(i + 4)));
        i += 8;
    }
    let mut sum = vaddvq_f32(vaddq_f32(acc0, acc1));
    while i < n {
        sum += *a.add(i) * *b.add(i);
        i += 1;
    }
    sum
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn axpy_f32_neon_egb(dst: *mut f32, src: *const f32, w: f32, n: usize) {
    use std::arch::aarch64::*;
    let vw = vdupq_n_f32(w);
    let mut i = 0usize;
    while i + 4 <= n {
        vst1q_f32(dst.add(i), vfmaq_f32(vld1q_f32(dst.add(i)), vw, vld1q_f32(src.add(i))));
        i += 4;
    }
    while i < n {
        *dst.add(i) += w * *src.add(i);
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(clippy::too_many_arguments)]
unsafe fn attn_heads_range_neon(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    ao: &mut [f32],
    t_len: usize,
    h_dim: usize,
    hd: usize,
    inv_sqrt_hd: f32,
    h0: usize,
    h1: usize,
) {
    let mut sc_uninit = std::mem::MaybeUninit::<[f32; BERT_MAX_SEQ]>::uninit();
    let sc = sc_uninit.as_mut_ptr() as *mut f32;
    let qp = q.as_ptr();
    let kp = k.as_ptr();
    let vp = v.as_ptr();
    let aop = ao.as_mut_ptr();
    for h in h0..h1 {
        let hoff = h * hd;
        for t in 0..t_len {
            let qh = qp.add(t * h_dim + hoff);
            let mut mx = -1e30f32;
            for j in 0..t_len {
                let s = dot_f32_neon_egb(qh, kp.add(j * h_dim + hoff), hd) * inv_sqrt_hd;
                *sc.add(j) = s;
                if s > mx {
                    mx = s;
                }
            }
            let mut sum = 0.0f32;
            for j in 0..t_len {
                let ev = (*sc.add(j) - mx).exp();
                *sc.add(j) = ev;
                sum += ev;
            }
            let inv_s = 1.0f32 / sum;
            let aoh = aop.add(t * h_dim + hoff);
            for j in 0..t_len {
                axpy_f32_neon_egb(aoh, vp.add(j * h_dim + hoff), *sc.add(j) * inv_s, hd);
            }
        }
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
mod neon_parity_tests {
    use super::*;

    #[test]
    fn neon_kernels_match_scalar_reference() {
        let in_d = 64usize;
        let out_d = 8usize;
        let t_len = 5usize;
        let ng = in_d >> 5;
        let scales: Vec<u16> = (0..out_d * ng)
            .map(|i| if i % 2 == 0 { 0x3C00 } else { 0x3800 }) // 1.0 and 0.5 in fp16
            .collect();
        let x: Vec<f32> = (0..t_len * in_d)
            .map(|i| ((i as f32 * 0.137).sin()) * 0.7)
            .collect();
        let bias: Vec<f32> = (0..out_d).map(|i| (i as f32 - 3.5) * 0.1).collect();

        // Q4 parity
        let q4: Vec<u8> = (0..out_d * (in_d >> 1))
            .map(|i| ((i * 7 + 3) & 0xFF) as u8)
            .collect();
        let mut y_neon = vec![0.0f32; t_len * out_d];
        unsafe {
            matmat_q_bias_range_neon(&q4, &scales, out_d, in_d, 4, Some(&bias), &x, t_len, &mut y_neon, 0, out_d);
        }
        for r in 0..out_d {
            for t in 0..t_len {
                let mut ref_acc = bias[r];
                for g in 0..ng {
                    let sc = fp16_to_fp32(scales[r * ng + g]);
                    let mut gacc = 0.0f32;
                    for b in 0..16 {
                        let byte = q4[r * (in_d >> 1) + (g << 4) + b];
                        gacc += (((byte & 0x0F) as i32) - 8) as f32 * x[t * in_d + (g << 5) + 2 * b]
                            + ((((byte >> 4) & 0x0F) as i32) - 8) as f32 * x[t * in_d + (g << 5) + 2 * b + 1];
                    }
                    ref_acc += gacc * sc;
                }
                assert!(
                    (y_neon[t * out_d + r] - ref_acc).abs() < 1e-4,
                    "Q4 mismatch at ({t},{r}): neon={} ref={}",
                    y_neon[t * out_d + r],
                    ref_acc
                );
            }
        }

        // Q8 parity
        let q8: Vec<u8> = (0..out_d * in_d)
            .map(|i| ((i * 19 + 5) & 0xFF) as u8)
            .collect();
        let mut y8_neon = vec![0.0f32; t_len * out_d];
        unsafe {
            matmat_q_bias_range_neon(&q8, &scales, out_d, in_d, 8, Some(&bias), &x, t_len, &mut y8_neon, 0, out_d);
        }
        for r in 0..out_d {
            for t in 0..t_len {
                let mut ref_acc = bias[r];
                for g in 0..ng {
                    let sc = fp16_to_fp32(scales[r * ng + g]);
                    let mut gacc = 0.0f32;
                    for i in 0..32 {
                        gacc += (q8[r * in_d + (g << 5) + i] as i8 as f32) * x[t * in_d + (g << 5) + i];
                    }
                    ref_acc += gacc * sc;
                }
                assert!(
                    (y8_neon[t * out_d + r] - ref_acc).abs() < 1e-3,
                    "Q8 mismatch at ({t},{r}): neon={} ref={}",
                    y8_neon[t * out_d + r],
                    ref_acc
                );
            }
        }

        // LayerNorm parity
        let ln_w: Vec<f32> = (0..in_d).map(|i| 0.8 + (i as f32) * 0.01).collect();
        let ln_b: Vec<f32> = (0..in_d).map(|i| -0.2 + (i as f32) * 0.005).collect();
        let mut ln_y = vec![0.0f32; in_d];
        unsafe {
            layernorm_neon(&x[..in_d], &ln_w, &ln_b, 1e-5, &mut ln_y);
        }
        let mean = x[..in_d].iter().sum::<f32>() / (in_d as f32);
        let var = x[..in_d].iter().map(|&v| (v - mean) * (v - mean)).sum::<f32>() / (in_d as f32);
        let inv = 1.0f32 / (var + 1e-5).sqrt();
        for d in 0..in_d {
            let ref_v = (x[d] - mean) * inv * ln_w[d] + ln_b[d];
            assert!((ln_y[d] - ref_v).abs() < 1e-5, "LN mismatch at {d}");
        }
    }
}

#[cfg(test)]
mod egb_4k_tests {
    use super::*;

    #[test]
    fn test_bert_max_seq_4k_ceiling() {
        assert_eq!(BERT_MAX_SEQ, 4096);
        let make_hdr = |max_pos: u32| {
            let mut h = vec![0u8; 88];
            h[0..4].copy_from_slice(&MAGIC_BERT_EGB1.to_le_bytes());
            h[4..8].copy_from_slice(&1u32.to_le_bytes());
            h[8..12].copy_from_slice(&100u32.to_le_bytes());
            h[12..16].copy_from_slice(&32u32.to_le_bytes());
            h[16..20].copy_from_slice(&64u32.to_le_bytes());
            h[20..24].copy_from_slice(&1u32.to_le_bytes());
            h[24..28].copy_from_slice(&2u32.to_le_bytes());
            h[28..32].copy_from_slice(&max_pos.to_le_bytes());
            h[32..36].copy_from_slice(&8u32.to_le_bytes());
            h[36..40].copy_from_slice(&8u32.to_le_bytes());
            h
        };
        let err_4k = BertModel::load_bytes(make_hdr(4096)).err().unwrap();
        assert!(
            !err_4k.contains("max_pos"),
            "max_pos=4096 should be accepted, got: {err_4k}"
        );
        let err_over = BertModel::load_bytes(make_hdr(4097)).err().unwrap();
        assert!(
            err_over.contains("max_pos"),
            "max_pos=4097 should be rejected, got: {err_over}"
        );
    }
}
