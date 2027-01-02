use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::thread;

use memmap2::Mmap;
use sha2::{Digest, Sha256};

use crate::audit::{audit_auto_log, ed25519_read_hex_file, ed25519_verify};
use crate::contradict::{find_potential_conflicts, kvec_encode_text_det};
use crate::egb::{BertModel, BertScratch, MAGIC_BERT_EGB1, MAGIC_BERT_EGB2};
use crate::hash::{fnv1a_64, sha256_file_bytes, sha256_hex, to_hex_lower};
use crate::model_mgr::find_default_model_path;
use crate::norm::{extract_explicit_ids, norm_extract, utf8_fold};
use crate::os::{gen_publish, now_epoch, now_ms, write_atomic_durable};
use crate::security::sanitize_text;
use crate::temporal::{
    format_epoch_utc_iso, normalize_scope_tags, parse_time_utc, QueryFilter,
};

pub const MAGIC_CART: u32 = 0x4352_5432; // "CRT2"
pub const MAGIC_CART_V3: u32 = 0x4352_5433; // "CRT3"
pub const MAGIC_NFL1: u32 = 0x4E46_4C31; // "NFL1"
pub const MAGIC_PRV1: u32 = 0x5052_5631; // "PRV1"
pub const MAGIC_MDL1: u32 = u32::from_le_bytes(*b"MDL1"); // "MDL1" (40-byte model trailer)
pub const MAGIC_KVC2: u32 = 0x4B56_4332; // "KVC2"
pub const PROJ_DIM_INT8_FLAG: u32 = 0x8000_0000;
pub const PROJ_DIM_MASK: u32 = 0x0000_FFFF;
pub const KVEC_Q8_DIM_MAX: usize = 1024;
pub const MAX_BLOCK_BYTES: usize = 2048;

#[inline]
pub fn cart_proj_dim(raw: u32) -> usize {
    (raw & PROJ_DIM_MASK) as usize
}

#[inline]
pub fn cart_is_kvec_int8(raw: u32) -> bool {
    (raw & PROJ_DIM_INT8_FLAG) != 0
}

#[inline]
pub fn cart_kvec_slot_bytes(raw: u32) -> usize {
    let p = cart_proj_dim(raw);
    if p == 0 {
        0
    } else if cart_is_kvec_int8(raw) {
        4 + p
    } else {
        p * 4
    }
}

pub fn kvec_quantize_i8(src: &[f32], dst: &mut [u8]) {
    let dim = src.len();
    let mut max_abs = 0.0f32;
    for &v in src {
        let a = v.abs();
        if a > max_abs {
            max_abs = a;
        }
    }
    let scale = if max_abs > 1e-12 {
        max_abs / 127.0
    } else {
        1.0
    };
    let inv_s = if max_abs > 1e-12 {
        127.0 / max_abs
    } else {
        0.0
    };
    dst[0..4].copy_from_slice(&scale.to_le_bytes());
    for i in 0..dim {
        let v = src[i] * inv_s;
        let iv = (if v >= 0.0 { v + 0.5 } else { v - 0.5 }) as i32;
        dst[4 + i] = iv.clamp(-127, 127) as i8 as u8;
    }
}

pub fn kvec_dequantize_i8(src: &[u8], dim: usize, dst: &mut [f32]) {
    let scale = f32::from_le_bytes(src[0..4].try_into().unwrap());
    if !scale.is_finite() {
        dst[..dim].fill(0.0);
        return;
    }
    for i in 0..dim {
        dst[i] = (src[4 + i] as i8 as f32) * scale;
    }
}

#[inline]
pub fn kvec_dot_f32_i8(q: &[f32], k_slot: &[u8], dim: usize) -> f32 {
    let scale = f32::from_le_bytes(k_slot[0..4].try_into().unwrap());
    if !scale.is_finite() {
        return 0.0;
    }
    let kb = &k_slot[4..4 + dim];
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("fma") {
        return unsafe { kvec_dot_f32_i8_avx2(q.as_ptr(), kb.as_ptr() as *const i8, dim) } * scale;
    }
    #[cfg(target_arch = "aarch64")]
    {
        (unsafe { kvec_dot_f32_i8_neon(q.as_ptr(), kb.as_ptr() as *const i8, dim) }) * scale
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut sum = 0.0f32;
        for i in 0..dim {
            sum += q[i] * (kb[i] as i8 as f32);
        }
        sum * scale
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn kvec_dot_f32_i8_avx2(q: *const f32, kb: *const i8, dim: usize) -> f32 {
    use std::arch::x86_64::*;
    let mut acc0 = _mm256_setzero_ps();
    let mut acc1 = _mm256_setzero_ps();
    let mut i = 0usize;
    while i + 16 <= dim {
        let b0 = _mm_loadl_epi64(kb.add(i) as *const __m128i);
        let b1 = _mm_loadl_epi64(kb.add(i + 8) as *const __m128i);
        let f0 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(b0));
        let f1 = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(b1));
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(q.add(i)), f0, acc0);
        acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(q.add(i + 8)), f1, acc1);
        i += 16;
    }
    let acc = _mm256_add_ps(acc0, acc1);
    let lo = _mm256_castps256_ps128(acc);
    let hi = _mm256_extractf128_ps(acc, 1);
    let s4 = _mm_add_ps(lo, hi);
    let sh = _mm_movehdup_ps(s4);
    let s2 = _mm_add_ps(s4, sh);
    let sh2 = _mm_movehl_ps(sh, s2);
    let mut sum = _mm_cvtss_f32(_mm_add_ss(s2, sh2));
    while i < dim {
        sum += *q.add(i) * (*kb.add(i) as f32);
        i += 1;
    }
    sum
}

#[cfg(target_arch = "aarch64")]
unsafe fn kvec_dot_f32_i8_neon(q: *const f32, kb: *const i8, dim: usize) -> f32 {
    use std::arch::aarch64::*;
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let mut acc2 = vdupq_n_f32(0.0);
    let mut acc3 = vdupq_n_f32(0.0);
    let mut i = 0usize;
    while i + 16 <= dim {
        let b = vld1q_s8(kb.add(i));
        let lo16 = vmovl_s8(vget_low_s8(b));
        let hi16 = vmovl_s8(vget_high_s8(b));
        acc0 = vfmaq_f32(acc0, vld1q_f32(q.add(i)), vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo16))));
        acc1 = vfmaq_f32(acc1, vld1q_f32(q.add(i + 4)), vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo16))));
        acc2 = vfmaq_f32(acc2, vld1q_f32(q.add(i + 8)), vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi16))));
        acc3 = vfmaq_f32(acc3, vld1q_f32(q.add(i + 12)), vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi16))));
        i += 16;
    }
    let mut sum = vaddvq_f32(vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3)));
    while i < dim {
        sum += *q.add(i) * (*kb.add(i) as f32);
        i += 1;
    }
    sum
}

#[inline]
pub fn dot_f32_slice(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    #[cfg(target_arch = "x86_64")]
    if n >= 8 && is_x86_feature_detected!("avx2") && is_x86_feature_detected!("fma") {
        return unsafe { dot_f32_avx2(a.as_ptr(), b.as_ptr(), n) };
    }
    #[cfg(target_arch = "aarch64")]
    if n >= 4 {
        return unsafe { dot_f32_neon(a.as_ptr(), b.as_ptr(), n) };
    }
    let mut s = 0.0f32;
    for i in 0..n {
        s += a[i] * b[i];
    }
    s
}

#[cfg(target_arch = "aarch64")]
unsafe fn dot_f32_neon(a: *const f32, b: *const f32, n: usize) -> f32 {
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn dot_f32_avx2(a: *const f32, b: *const f32, n: usize) -> f32 {
    use std::arch::x86_64::*;
    let mut acc = _mm256_setzero_ps();
    let mut i = 0usize;
    while i + 8 <= n {
        acc = _mm256_fmadd_ps(_mm256_loadu_ps(a.add(i)), _mm256_loadu_ps(b.add(i)), acc);
        i += 8;
    }
    let lo = _mm256_castps256_ps128(acc);
    let hi = _mm256_extractf128_ps(acc, 1);
    let s4 = _mm_add_ps(lo, hi);
    let sh = _mm_movehdup_ps(s4);
    let s2 = _mm_add_ps(s4, sh);
    let sh2 = _mm_movehl_ps(sh, s2);
    let mut sum = _mm_cvtss_f32(_mm_add_ss(s2, sh2));
    while i < n {
        sum += *a.add(i) * *b.add(i);
        i += 1;
    }
    sum
}

// =========================================================================
// Binary CRT2 / CRT3 Cartridge Structures (Zero-Copy Mmap)
// =========================================================================

#[derive(Debug, Clone, Copy)]
pub struct CartHeader {
    pub magic: u32,
    pub n_slots: u32,
    pub proj_dim: u32,
    pub n_vocab: u32,
    pub n_postings: u32,
    pub strings_bytes: u32,
    pub avg_dl: f32,
    pub oov_idf: f32,
    pub thr_fast: f32,
    pub thr_margin: f32,
    pub csls_beta: f32,
    pub csls_mean_hub: f32,
    pub bloom_bits: [u64; 4],
}

#[derive(Debug, Clone, Copy)]
pub struct CartSlotMetaV3 {
    pub slot_id: u32,
    pub alive: u32,
    pub dir_scope_hash: u64,
    pub branch_hash: u64,
    pub valid_from_epoch: i64,
    pub valid_until_epoch: i64,
    pub scope_bloom: u64,
    pub dl: f32,
    pub single_lex_norm: f32,
    pub csls_hub: f32,
    pub text_off: u32,
    pub text_len: u32,
    pub sym_off: u32,
    pub sym_len: u32,
    pub scope_off: u32,
    pub scope_len: u32,
    pub reserved: u32, // created_epoch_u32
}

#[derive(Debug, Clone, Copy)]
pub struct CartTerm {
    pub hash: u64,
    pub str_off: u32,
    pub str_len: u16,
    pub is_concept: u8,
    pub is_single: u8,
    pub idf: f32,
    pub post_off: u32,
    pub post_cnt: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct CartPosting {
    pub slot_idx: u32,
    pub tf: f32,
}

#[derive(Debug, Clone, Copy)]
pub struct NoiseStats {
    pub bg_mean: f32,
    pub bg_std: f32,
    pub noise_floor: f32,
    pub calibrated: bool,
}

enum CartBacking {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl CartBacking {
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match self {
            CartBacking::Mmap(m) => m.as_ref(),
            CartBacking::Owned(v) => v.as_slice(),
        }
    }
}

pub struct Cartridge {
    backing: CartBacking,
    pub is_v3: bool,
    pub k_is_int8: bool,
    pub k_dim: usize,
    pub k_stride: usize,
    pub hdr: CartHeader,
    meta_off: usize,
    k_off: usize,
    terms_off: usize,
    posts_off: usize,
    strings_off: usize,
    core_end: usize,
    pub noise: NoiseStats,
    prv_off: Option<usize>,
    prv_str_off: Option<usize>,
    prv_str_len: usize,
    pub model_magic: u32,
    pub model_sha256: [u8; 32],
    pub has_model_meta: bool,
    #[cfg(target_arch = "x86_64")]
    has_avx2_fma: bool,
}

impl Cartridge {
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let f = File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
        let mmap = unsafe { Mmap::map(&f) }
            .map_err(|e| format!("mmap {}: {}", path.display(), e))?;
        Self::from_backing(CartBacking::Mmap(mmap))
    }

    pub fn load_bytes(data: Vec<u8>) -> Result<Self, String> {
        Self::from_backing(CartBacking::Owned(data))
    }

    fn from_backing(backing: CartBacking) -> Result<Self, String> {
        let b = backing.as_bytes();
        if b.len() < 80 {
            return Err("cartridge smaller than 80-byte header".into());
        }
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let f32_at = |o: usize| f32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());

        let hdr = CartHeader {
            magic: u32_at(0),
            n_slots: u32_at(4),
            proj_dim: u32_at(8),
            n_vocab: u32_at(12),
            n_postings: u32_at(16),
            strings_bytes: u32_at(20),
            avg_dl: f32_at(24),
            oov_idf: f32_at(28),
            thr_fast: f32_at(32),
            thr_margin: f32_at(36),
            csls_beta: f32_at(40),
            csls_mean_hub: f32_at(44),
            bloom_bits: [u64_at(48), u64_at(56), u64_at(64), u64_at(72)],
        };
        let is_v3 = match hdr.magic {
            MAGIC_CART => false,
            MAGIC_CART_V3 => true,
            _ => return Err("invalid CRT2/CRT3 magic".into()),
        };
        if hdr.n_slots > 2_000_000
            || hdr.n_vocab > 10_000_000
            || hdr.n_postings > 50_000_000
            || hdr.strings_bytes > 512 * 1024 * 1024
        {
            return Err("cartridge header counts out of bounds".into());
        }
        if !hdr.avg_dl.is_finite()
            || hdr.avg_dl <= 0.0
            || !hdr.oov_idf.is_finite()
            || hdr.oov_idf < 0.0
        {
            return Err("cartridge header float invalid".into());
        }
        let k_is_int8 = cart_is_kvec_int8(hdr.proj_dim);
        let k_dim = cart_proj_dim(hdr.proj_dim);
        if k_dim > KVEC_Q8_DIM_MAX || (k_is_int8 && k_dim == 0) {
            return Err("invalid k_dim".into());
        }
        let k_stride = cart_kvec_slot_bytes(hdr.proj_dim);
        let meta_stride = if is_v3 { 88usize } else { 56usize };
        let meta_sz = (hdr.n_slots as u64) * (meta_stride as u64);
        let k_sz = (hdr.n_slots as u64) * (k_stride as u64);
        let term_sz = (hdr.n_vocab as u64) * 32;
        let post_sz = (hdr.n_postings as u64) * 8;
        let need64 = 80 + meta_sz + k_sz + term_sz + post_sz + hdr.strings_bytes as u64;
        if need64 > b.len() as u64 {
            return Err("truncated cartridge".into());
        }
        let meta_off = 80usize;
        let k_off = meta_off + meta_sz as usize;
        let terms_off = k_off + k_sz as usize;
        let posts_off = terms_off + term_sz as usize;
        let strings_off = posts_off + post_sz as usize;
        let core_end = need64 as usize;

        // Validate edge vocab terms
        if hdr.n_vocab > 0 {
            let check_term = |ti: u32| -> Result<(), String> {
                let off = terms_off + (ti as usize) * 32;
                let str_off = u32_at(off + 8) as u64;
                let str_len = u16::from_le_bytes(b[off + 12..off + 14].try_into().unwrap()) as u64;
                let post_off = u32_at(off + 20) as u64;
                let post_cnt = u32_at(off + 24) as u64;
                if str_off + str_len > hdr.strings_bytes as u64
                    || post_off + post_cnt > hdr.n_postings as u64
                {
                    return Err("corrupt term offsets".into());
                }
                Ok(())
            };
            let lim = if hdr.n_vocab <= 64 { hdr.n_vocab } else { 4 };
            for ti in 0..lim {
                check_term(ti)?;
            }
            check_term(hdr.n_vocab - 1)?;
        }

        // Read optional NFL1 trailer
        let def_floor = (if hdr.oov_idf > 1.0 {
            0.32 * hdr.oov_idf
        } else {
            1.40
        })
        .clamp(1.35, 4.20);
        let mut noise = NoiseStats {
            bg_mean: def_floor * 0.35,
            bg_std: def_floor * 0.25,
            noise_floor: def_floor,
            calibrated: false,
        };
        let mut tail_pos = core_end;
        if b.len() >= core_end + 16 {
            let m0 = u32_at(core_end);
            if m0 == MAGIC_NFL1 {
                let bg_mean = f32_at(core_end + 4);
                let bg_std = f32_at(core_end + 8);
                let nf = f32_at(core_end + 12);
                if bg_mean.is_finite()
                    && bg_std.is_finite()
                    && nf.is_finite()
                    && (0.25..=40.0).contains(&nf)
                {
                    noise = NoiseStats {
                        bg_mean,
                        bg_std,
                        noise_floor: nf,
                        calibrated: true,
                    };
                }
                tail_pos = core_end + 16;
            }
        }

        // Read optional PRV1 trailer
        let mut prv_off = None;
        let mut prv_str_off = None;
        let mut prv_str_len = 0usize;
        if b.len() >= tail_pos + 16 && u32_at(tail_pos) == MAGIC_PRV1 {
            let pn = u32_at(tail_pos + 4);
            let ps = u32_at(tail_pos + 8) as usize;
            let entries_start = tail_pos + 16;
            let str_start = entries_start + (pn as usize) * 12;
            if pn == hdr.n_slots && str_start + ps <= b.len() {
                prv_off = Some(entries_start);
                prv_str_off = Some(str_start);
                prv_str_len = ps;
                tail_pos = str_start + ps;
            }
        }

        // Read optional MDL1 model-identity trailer (40 bytes: b"MDL1" + u32 magic + [u8; 32] fingerprint)
        let mut model_magic = 0u32;
        let mut model_sha256 = [0u8; 32];
        let mut has_model_meta = false;
        if b.len() >= tail_pos + 40 && u32_at(tail_pos) == MAGIC_MDL1 {
            model_magic = u32_at(tail_pos + 4);
            model_sha256.copy_from_slice(&b[tail_pos + 8..tail_pos + 40]);
            has_model_meta = true;
        }

        #[cfg(target_arch = "x86_64")]
        let has_avx2_fma = is_x86_feature_detected!("avx2") && is_x86_feature_detected!("fma");

        Ok(Self {
            backing,
            is_v3,
            k_is_int8,
            k_dim,
            k_stride,
            hdr,
            meta_off,
            k_off,
            terms_off,
            posts_off,
            strings_off,
            core_end,
            noise,
            prv_off,
            prv_str_off,
            prv_str_len,
            model_magic,
            model_sha256,
            has_model_meta,
            #[cfg(target_arch = "x86_64")]
            has_avx2_fma,
        })
    }

    #[inline]
    pub fn model_format_str(&self) -> &'static str {
        if !self.has_model_meta {
            return "none";
        }
        match self.model_magic {
            MAGIC_BERT_EGB1 => "EGB1",
            MAGIC_BERT_EGB2 => "EGB2",
            _ => "none",
        }
    }

    #[inline]
    pub fn matches_model(&self, bm: &BertModel) -> bool {
        self.matches_model_fingerprint(bm.hdr.magic, &bm.fingerprint)
    }

    #[inline]
    pub fn matches_model_fingerprint(&self, magic: u32, fp: &[u8; 32]) -> bool {
        if !self.has_model_meta || self.k_dim == 0 {
            return true;
        }
        if self.model_magic != magic {
            return false;
        }
        if self.model_sha256 != [0u8; 32] && &self.model_sha256 != fp {
            return false;
        }
        true
    }

    #[inline]
    pub fn raw_bytes(&self) -> &[u8] {
        self.backing.as_bytes()
    }

    #[inline]
    pub fn n_slots(&self) -> usize {
        self.hdr.n_slots as usize
    }

    #[inline]
    pub fn slot_meta(&self, si: usize) -> CartSlotMetaV3 {
        let b = self.backing.as_bytes();
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let f32_at = |o: usize| f32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let i64_at = |o: usize| i64::from_le_bytes(b[o..o + 8].try_into().unwrap());

        if self.is_v3 {
            let o = self.meta_off + si * 88;
            CartSlotMetaV3 {
                slot_id: u32_at(o),
                alive: u32_at(o + 4),
                dir_scope_hash: u64_at(o + 8),
                branch_hash: u64_at(o + 16),
                valid_from_epoch: i64_at(o + 24),
                valid_until_epoch: i64_at(o + 32),
                scope_bloom: u64_at(o + 40),
                dl: f32_at(o + 48),
                single_lex_norm: f32_at(o + 52),
                csls_hub: f32_at(o + 56),
                text_off: u32_at(o + 60),
                text_len: u32_at(o + 64),
                sym_off: u32_at(o + 68),
                sym_len: u32_at(o + 72),
                scope_off: u32_at(o + 76),
                scope_len: u32_at(o + 80),
                reserved: u32_at(o + 84),
            }
        } else {
            let o = self.meta_off + si * 56;
            CartSlotMetaV3 {
                slot_id: u32_at(o),
                alive: u32_at(o + 4),
                dir_scope_hash: u64_at(o + 8),
                branch_hash: u64_at(o + 16),
                valid_from_epoch: 0,
                valid_until_epoch: 0,
                scope_bloom: 0,
                dl: f32_at(o + 24),
                single_lex_norm: f32_at(o + 28),
                csls_hub: f32_at(o + 32),
                text_off: u32_at(o + 36),
                text_len: u32_at(o + 40),
                sym_off: u32_at(o + 44),
                sym_len: u32_at(o + 48),
                scope_off: 0,
                scope_len: 0,
                reserved: u32_at(o + 52),
            }
        }
    }

    #[inline]
    pub fn strings_blob(&self) -> &[u8] {
        &self.backing.as_bytes()[self.strings_off..self.core_end]
    }

    #[inline]
    pub fn slot_text_bytes(&self, si: usize) -> &[u8] {
        let m = self.slot_meta(si);
        let s = self.strings_blob();
        let off = m.text_off as usize;
        let len = m.text_len as usize;
        if off + len <= s.len() {
            &s[off..off + len]
        } else {
            &[]
        }
    }

    #[inline]
    pub fn slot_text(&self, si: usize) -> &str {
        std::str::from_utf8(self.slot_text_bytes(si)).unwrap_or("")
    }

    #[inline]
    pub fn slot_sym_bytes(&self, si: usize) -> &[u8] {
        let m = self.slot_meta(si);
        if m.sym_len == 0 {
            return &[];
        }
        let s = self.strings_blob();
        let off = m.sym_off as usize;
        let len = m.sym_len as usize;
        if off + len <= s.len() {
            &s[off..off + len]
        } else {
            &[]
        }
    }

    #[inline]
    pub fn slot_sym(&self, si: usize) -> &str {
        std::str::from_utf8(self.slot_sym_bytes(si)).unwrap_or("")
    }

    #[inline]
    pub fn slot_scope(&self, si: usize) -> &str {
        if !self.is_v3 {
            return "";
        }
        let m = self.slot_meta(si);
        if m.scope_len == 0 {
            return "";
        }
        let s = self.strings_blob();
        let off = m.scope_off as usize;
        let len = m.scope_len as usize;
        if off + len <= s.len() {
            std::str::from_utf8(&s[off..off + len]).unwrap_or("")
        } else {
            ""
        }
    }

    pub fn slot_provenance(&self, si: usize) -> (u32, &str) {
        let (Some(po), Some(so)) = (self.prv_off, self.prv_str_off) else {
            return (1, "");
        };
        if si >= self.n_slots() {
            return (1, "");
        }
        let b = self.backing.as_bytes();
        let o = po + si * 12;
        let ver = u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let src_off = u32::from_le_bytes(b[o + 4..o + 8].try_into().unwrap()) as usize;
        let src_len = u32::from_le_bytes(b[o + 8..o + 12].try_into().unwrap()) as usize;
        let src = if src_len > 0 && src_off + src_len <= self.prv_str_len {
            std::str::from_utf8(&b[so + src_off..so + src_off + src_len]).unwrap_or("")
        } else {
            ""
        };
        (if ver == 0 { 1 } else { ver }, src)
    }

    #[inline]
    pub fn slot_is_eligible(
        &self,
        si: usize,
        dir_hash: u64,
        branch_hash: u64,
        qf: Option<&QueryFilter>,
    ) -> bool {
        let m = self.slot_meta(si);
        if m.alive == 0 {
            return false;
        }
        if dir_hash != 0 && m.dir_scope_hash != 0 && m.dir_scope_hash != dir_hash {
            return false;
        }
        if branch_hash != 0 && m.branch_hash != 0 && m.branch_hash != branch_hash {
            return false;
        }
        if self.is_v3 {
            if let Some(f) = qf {
                let sc = if m.scope_len > 0 {
                    self.slot_scope(si)
                } else {
                    ""
                };
                if !f.matches_slot(m.valid_from_epoch, m.valid_until_epoch, m.scope_bloom, sc) {
                    return false;
                }
            }
        }
        true
    }

    #[inline]
    pub fn slot_kvec_dot(&self, si: usize, q: &[f32]) -> f32 {
        if self.k_dim == 0 || si >= self.n_slots() {
            return 0.0;
        }
        let b = self.backing.as_bytes();
        let off = self.k_off + si * self.k_stride;
        if self.k_is_int8 {
            let k_slot = &b[off..off + self.k_stride];
            let scale = f32::from_le_bytes(k_slot[0..4].try_into().unwrap());
            if !scale.is_finite() {
                return 0.0;
            }
            #[cfg(target_arch = "x86_64")]
            if self.has_avx2_fma {
                return unsafe {
                    kvec_dot_f32_i8_avx2(q.as_ptr(), k_slot.as_ptr().add(4) as *const i8, self.k_dim)
                } * scale;
            }
            #[cfg(target_arch = "aarch64")]
            {
                (unsafe {
                    kvec_dot_f32_i8_neon(q.as_ptr(), k_slot.as_ptr().add(4) as *const i8, self.k_dim)
                }) * scale
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                let kb = &k_slot[4..4 + self.k_dim];
                let mut sum = 0.0f32;
                for i in 0..self.k_dim {
                    sum += q[i] * (kb[i] as i8 as f32);
                }
                sum * scale
            }
        } else {
            let ptr = unsafe { b.as_ptr().add(off) as *const f32 };
            #[cfg(target_arch = "x86_64")]
            if self.has_avx2_fma && self.k_dim >= 8 {
                return unsafe { dot_f32_avx2(q.as_ptr(), ptr, self.k_dim) };
            }
            #[cfg(target_arch = "aarch64")]
            if self.k_dim >= 4 {
                return unsafe { dot_f32_neon(q.as_ptr(), ptr, self.k_dim) };
            }
            let ks = unsafe { std::slice::from_raw_parts(ptr, self.k_dim) };
            let mut s = 0.0f32;
            for i in 0..self.k_dim {
                s += q[i] * ks[i];
            }
            s
        }
    }

    #[inline]
    pub fn term(&self, ti: u32) -> CartTerm {
        let b = self.backing.as_bytes();
        let o = self.terms_off + (ti as usize) * 32;
        CartTerm {
            hash: u64::from_le_bytes(b[o..o + 8].try_into().unwrap()),
            str_off: u32::from_le_bytes(b[o + 8..o + 12].try_into().unwrap()),
            str_len: u16::from_le_bytes(b[o + 12..o + 14].try_into().unwrap()),
            is_concept: b[o + 14],
            is_single: b[o + 15],
            idf: f32::from_le_bytes(b[o + 16..o + 20].try_into().unwrap()),
            post_off: u32::from_le_bytes(b[o + 20..o + 24].try_into().unwrap()),
            post_cnt: u32::from_le_bytes(b[o + 24..o + 28].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn term_bytes(&self, tm: &CartTerm) -> &[u8] {
        let s = self.strings_blob();
        let off = tm.str_off as usize;
        let len = tm.str_len as usize;
        if off + len <= s.len() {
            &s[off..off + len]
        } else {
            &[]
        }
    }

    #[inline]
    pub fn posting(&self, pi: u32) -> CartPosting {
        let b = self.backing.as_bytes();
        let o = self.posts_off + (pi as usize) * 8;
        CartPosting {
            slot_idx: u32::from_le_bytes(b[o..o + 4].try_into().unwrap()),
            tf: f32::from_le_bytes(b[o + 4..o + 8].try_into().unwrap()),
        }
    }

    pub fn lower_bound_term_hash(&self, h: u64) -> u32 {
        let mut lo = 0u32;
        let mut hi = self.hdr.n_vocab;
        let b = self.backing.as_bytes();
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let o = self.terms_off + (mid as usize) * 32;
            let mh = u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
            if mh < h {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    pub fn find_term(&self, s: &[u8]) -> Option<CartTerm> {
        let h = fnv1a_64(s);
        let mut lo = self.lower_bound_term_hash(h);
        while lo < self.hdr.n_vocab {
            let tm = self.term(lo);
            if tm.hash != h {
                break;
            }
            if tm.str_len as usize == s.len() && self.term_bytes(&tm) == s {
                return Some(tm);
            }
            lo += 1;
        }
        None
    }
}

// =========================================================================
// Incremental FIPS 180-4 SHA-256 `KVC2` Embedding Cache
// =========================================================================

pub struct KvecCache {
    pub proj_dim: u32,
    entries: Vec<([u8; 32], f32, [i8; KVEC_Q8_DIM_MAX])>,
    index: HashMap<[u8; 32], usize>,
}

impl KvecCache {
    pub fn load(path: &Path, proj_dim: u32) -> Self {
        let mut out = Self {
            proj_dim,
            entries: Vec::new(),
            index: HashMap::new(),
        };
        let Ok(mut f) = File::open(path) else {
            return out;
        };
        let mut hdr = [0u8; 16];
        if f.read_exact(&mut hdr).is_err() {
            return out;
        }
        let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let pdim = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let count = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        if magic != MAGIC_KVC2
            || pdim == 0
            || pdim as usize > KVEC_Q8_DIM_MAX
            || pdim != proj_dim
            || count > 500_000
        {
            return out;
        }
        let entry_sz = 32 + 4 + KVEC_Q8_DIM_MAX;
        let mut raw = vec![0u8; count * entry_sz];
        if f.read_exact(&mut raw).is_err() {
            return out;
        }
        out.entries.reserve(count);
        out.index.reserve(count);
        for i in 0..count {
            let e = &raw[i * entry_sz..(i + 1) * entry_sz];
            let mut sha = [0u8; 32];
            sha.copy_from_slice(&e[0..32]);
            let scale = f32::from_le_bytes(e[32..36].try_into().unwrap());
            if !scale.is_finite() {
                continue;
            }
            let mut q = [0i8; KVEC_Q8_DIM_MAX];
            for d in 0..KVEC_Q8_DIM_MAX {
                q[d] = e[36 + d] as i8;
            }
            let idx = out.entries.len();
            out.entries.push((sha, scale, q));
            out.index.insert(sha, idx);
        }
        out
    }

    pub fn get(&self, sha: &[u8; 32]) -> Option<(f32, &[i8])> {
        let &idx = self.index.get(sha)?;
        let (_, sc, ref q) = self.entries[idx];
        Some((sc, &q[..self.proj_dim as usize]))
    }

    pub fn put(&mut self, sha: [u8; 32], packed_i8: &[u8]) {
        if self.index.contains_key(&sha) {
            return;
        }
        let dim = self.proj_dim as usize;
        if packed_i8.len() < 4 + dim {
            return;
        }
        let scale = f32::from_le_bytes(packed_i8[0..4].try_into().unwrap());
        let mut q = [0i8; KVEC_Q8_DIM_MAX];
        for d in 0..dim {
            q[d] = packed_i8[4 + d] as i8;
        }
        let idx = self.entries.len();
        self.entries.push((sha, scale, q));
        self.index.insert(sha, idx);
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let entry_sz = 32 + 4 + KVEC_Q8_DIM_MAX;
        let mut buf = Vec::with_capacity(16 + self.entries.len() * entry_sz);
        buf.extend_from_slice(&MAGIC_KVC2.to_le_bytes());
        buf.extend_from_slice(&self.proj_dim.to_le_bytes());
        buf.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        for (sha, scale, q) in &self.entries {
            buf.extend_from_slice(sha);
            buf.extend_from_slice(&scale.to_le_bytes());
            for &v in q {
                buf.push(v as u8);
            }
        }
        write_atomic_durable(path, &buf)
    }
}

// =========================================================================
// JSONL Block Model (`blocks.jsonl` Read/Write)
// =========================================================================

#[derive(Debug, Clone, Default)]
pub struct JsonlBlock {
    pub key: String,
    pub source_file: String,
    pub dir_scope: String,
    pub branch: String,
    pub text: String,
    pub rhs_expected: String,
    pub supersedes: String,
    pub scope_tags: String,
    pub valid_from_epoch: i64,
    pub valid_until_epoch: i64,
    pub created_epoch: i64,
    pub alive: bool,
    pub version: i32,
}

fn json_val_time(obj: &serde_json::Map<String, serde_json::Value>, str_k: &str, ep_k: &str, day_mode: i32) -> i64 {
    if let Some(v) = obj.get(ep_k) {
        if let Some(n) = v.as_i64() {
            if n > 0 {
                return n;
            }
        }
    }
    if let Some(v) = obj.get(str_k) {
        if let Some(s) = v.as_str() {
            if let Some(ep) = parse_time_utc(s, day_mode) {
                return ep;
            }
        } else if let Some(n) = v.as_i64() {
            if n > 0 {
                return n;
            }
        }
    }
    0
}

fn json_val_scope(obj: &serde_json::Map<String, serde_json::Value>) -> String {
    for k in ["scope_tags", "scope"] {
        if let Some(v) = obj.get(k) {
            if let Some(s) = v.as_str() {
                if !s.is_empty() {
                    return s.to_string();
                }
            } else if let Some(arr) = v.as_array() {
                let parts: Vec<&str> = arr.iter().filter_map(|x| x.as_str()).collect();
                if !parts.is_empty() {
                    return parts.join(",");
                }
            }
        }
    }
    String::new()
}

pub fn load_jsonl_blocks(path: &Path) -> Vec<JsonlBlock> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::with_capacity(65536, f);
    let mut out = Vec::new();
    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            continue;
        };
        let t = line.trim();
        if !t.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(t) else {
            continue;
        };
        let Some(obj) = v.as_object() else {
            continue;
        };
        let text = obj
            .get("text")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        if text.is_empty() {
            continue;
        }
        let key = obj
            .get("key")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| obj.get("symbol").and_then(|x| x.as_str()))
            .unwrap_or("")
            .to_string();
        let alive = match obj.get("alive") {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(1) != 0,
            _ => true,
        };
        let version = obj
            .get("version")
            .and_then(|x| x.as_i64())
            .map(|x| x as i32)
            .unwrap_or(1);
        let raw_sc = json_val_scope(obj);
        let scope_tags = if !raw_sc.is_empty() {
            normalize_scope_tags(&raw_sc).0
        } else {
            String::new()
        };
        out.push(JsonlBlock {
            key,
            source_file: obj
                .get("source_file")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            dir_scope: obj
                .get("dir_scope")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            branch: obj
                .get("branch")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            text,
            rhs_expected: obj
                .get("rhs_expected")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            supersedes: obj
                .get("supersedes")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            scope_tags,
            valid_from_epoch: json_val_time(obj, "valid_from", "valid_from_epoch", 0),
            valid_until_epoch: json_val_time(obj, "valid_until", "valid_until_epoch", 1),
            created_epoch: json_val_time(obj, "created_at", "created_epoch", 0),
            alive,
            version,
        });
    }
    out
}

pub fn save_jsonl_blocks(path: &Path, blocks: &[JsonlBlock]) -> io::Result<()> {
    let mut out = String::with_capacity(blocks.len() * 192);
    for b in blocks {
        let mut map = serde_json::Map::new();
        map.insert("key".into(), serde_json::Value::String(b.key.clone()));
        map.insert("symbol".into(), serde_json::Value::String(b.key.clone()));
        map.insert("text".into(), serde_json::Value::String(b.text.clone()));
        map.insert(
            "char_len".into(),
            serde_json::Value::Number((b.text.chars().count() as u64).into()),
        );
        map.insert("alive".into(), serde_json::Value::Number((if b.alive { 1 } else { 0 }).into()));
        map.insert("version".into(), serde_json::Value::Number(b.version.max(1).into()));
        if !b.source_file.is_empty() {
            map.insert(
                "source_file".into(),
                serde_json::Value::String(b.source_file.clone()),
            );
        }
        if !b.dir_scope.is_empty() {
            map.insert(
                "dir_scope".into(),
                serde_json::Value::String(b.dir_scope.clone()),
            );
        }
        if !b.branch.is_empty() {
            map.insert("branch".into(), serde_json::Value::String(b.branch.clone()));
        }
        if !b.rhs_expected.is_empty() {
            map.insert(
                "rhs_expected".into(),
                serde_json::Value::String(b.rhs_expected.clone()),
            );
        }
        if !b.supersedes.is_empty() {
            map.insert(
                "supersedes".into(),
                serde_json::Value::String(b.supersedes.clone()),
            );
        }
        if !b.scope_tags.is_empty() {
            map.insert(
                "scope_tags".into(),
                serde_json::Value::String(b.scope_tags.clone()),
            );
        }
        if b.valid_from_epoch > 0 {
            map.insert(
                "valid_from_epoch".into(),
                serde_json::Value::Number(b.valid_from_epoch.into()),
            );
        }
        if b.valid_until_epoch > 0 {
            map.insert(
                "valid_until_epoch".into(),
                serde_json::Value::Number(b.valid_until_epoch.into()),
            );
        }
        if b.created_epoch > 0 {
            map.insert(
                "created_epoch".into(),
                serde_json::Value::Number(b.created_epoch.into()),
            );
        }
        out.push_str(&serde_json::to_string(&serde_json::Value::Object(map)).unwrap());
        out.push('\n');
    }
    write_atomic_durable(path, out.as_bytes())
}

// =========================================================================
// O(N) CRT3 + NFL1 + PRV1 Compiler (Parallel EGB1/EGB2 + KVC2 Cache!)
// =========================================================================

#[derive(Debug, Clone, Default)]
pub struct CompileStats {
    pub proj_dim: u32,
    pub quant_int8: bool,
    pub kvec_bytes: usize,
    pub kv_cache_hits: usize,
    pub kv_cache_misses: usize,
    pub active_slots: usize,
    pub vocab_terms: usize,
    pub postings: usize,
    pub cart_bytes: usize,
    pub bg_mean: f32,
    pub bg_std: f32,
    pub noise_floor: f32,
    pub published_gen: u64,
    pub wall_ms: f64,
}

#[allow(clippy::too_many_arguments)]
pub fn compile_jsonl_ex(
    jsonl_path: &Path,
    out_cart: &Path,
    genswap_dir: Option<&Path>,
    genswap_prefix: Option<&str>,
    mut proj_dim: u32,
    quant_int8: bool,
    kvec_cache_path: Option<&Path>,
    egb_model_path: Option<&Path>,
    quiet: bool,
) -> Result<CompileStats, String> {
    let t0 = now_ms();

    let compile_bm = if let Some(mp) = egb_model_path {
        let bm = BertModel::load_file(mp)
            .map_err(|e| format!("compile: failed to load model {}: {}", mp.display(), e))?;
        let mdim = bm.out_dim() as u32;
        if proj_dim == 0 || proj_dim > mdim {
            proj_dim = mdim;
        }
        Some(bm)
    } else {
        None
    };
    if proj_dim as usize > KVEC_Q8_DIM_MAX {
        proj_dim = KVEC_Q8_DIM_MAX as u32;
    }

    let f = File::open(jsonl_path)
        .map_err(|e| format!("compile: cannot open {}: {}", jsonl_path.display(), e))?;
    let reader = BufReader::with_capacity(65536, f);

    struct SlotRec {
        text: String,
        sym: String,
        scope: String,
        src: String,
        dir_hash: u64,
        branch_hash: u64,
        valid_from: i64,
        valid_until: i64,
        scope_bloom: u64,
        created_u32: u32,
        version: u32,
        dl_cnt: u32,
    }
    struct TermRec {
        hash: u64,
        word: Vec<u8>,
        orig_idx: u32,
        df: u32,
    }

    let mut slots: Vec<SlotRec> = Vec::with_capacity(1024);
    let mut terms: Vec<TermRec> = Vec::with_capacity(4096);
    let mut term_map: HashMap<(u64, Vec<u8>), u32> = HashMap::with_capacity(4096);
    let mut pairs: Vec<(u32, u32)> = Vec::with_capacity(8192);
    let mut need_prv1 = false;

    let mut seen_tab = [0u64; 1024];
    let mut seen_used = [0u16; 512];

    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            continue;
        };
        if !line.contains('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let Some(obj) = v.as_object() else {
            continue;
        };
        let alive = match obj.get("alive") {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(1) != 0,
            _ => true,
        };
        if !alive {
            continue;
        }
        let Some(raw_text) = obj.get("text").and_then(|x| x.as_str()) else {
            continue;
        };
        if raw_text.is_empty() {
            continue;
        }
        let text = if raw_text.len() >= MAX_BLOCK_BYTES {
            let mut e = MAX_BLOCK_BYTES - 1;
            while e > 0 && !raw_text.is_char_boundary(e) {
                e -= 1;
            }
            raw_text[..e].to_string()
        } else {
            raw_text.to_string()
        };

        let sym = obj
            .get("symbol")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| obj.get("key").and_then(|x| x.as_str()))
            .unwrap_or("")
            .chars()
            .take(127)
            .collect::<String>();
        let dir_s = obj.get("dir_scope").and_then(|x| x.as_str()).unwrap_or("");
        let br_s = obj.get("branch").and_then(|x| x.as_str()).unwrap_or("");
        let src = obj
            .get("source_file")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let ver_i = obj.get("version").and_then(|x| x.as_i64()).unwrap_or(1);
        let version = if ver_i > 0 { ver_i as u32 } else { 1 };
        if version != 1 || !src.is_empty() {
            need_prv1 = true;
        }
        let raw_sc = json_val_scope(obj);
        let (scope, scope_bloom) = if !raw_sc.is_empty() {
            normalize_scope_tags(&raw_sc)
        } else {
            (String::new(), 0)
        };
        let valid_from = json_val_time(obj, "valid_from", "valid_from_epoch", 0);
        let valid_until = json_val_time(obj, "valid_until", "valid_until_epoch", 1);
        let cep = json_val_time(obj, "created_at", "created_epoch", 0);
        let created_u32 = if cep > 0 && cep <= u32::MAX as i64 {
            cep as u32
        } else {
            0
        };

        let slot_id = slots.len() as u32;
        let mut dl_cnt = 0u32;
        let mut n_seen = 0usize;

        let mut add_term = |w: &[u8], count_dl: bool| {
            if w.len() < 2 || w.len() >= 63 {
                return;
            }
            let mut h = fnv1a_64(w);
            if h == 0 {
                h = 1;
            }
            let mut sidx = (h & 1023) as usize;
            for _ in 0..1024 {
                if seen_tab[sidx] == h {
                    return;
                }
                if seen_tab[sidx] == 0 {
                    if n_seen < 512 {
                        seen_tab[sidx] = h;
                        seen_used[n_seen] = sidx as u16;
                        n_seen += 1;
                    }
                    break;
                }
                sidx = (sidx + 1) & 1023;
            }
            if count_dl {
                dl_cnt += 1;
            }
            let key_pair = (h, w.to_vec());
            let tid = if let Some(&existing) = term_map.get(&key_pair) {
                existing
            } else {
                let id = terms.len() as u32;
                terms.push(TermRec {
                    hash: h,
                    word: w.to_vec(),
                    orig_idx: id,
                    df: 0,
                });
                term_map.insert(key_pair, id);
                id
            };
            terms[tid as usize].df += 1;
            pairs.push((tid, slot_id));
        };

        let folded = utf8_fold(&text);
        let fb = folded.as_bytes();
        let mut i = 0usize;
        while i < fb.len() {
            if fb[i].is_ascii_alphanumeric() || fb[i] == b'_' {
                let mut w = [0u8; 64];
                let mut wl = 0usize;
                while i < fb.len() && (fb[i].is_ascii_alphanumeric() || fb[i] == b'_') {
                    if wl < 63 {
                        w[wl] = fb[i].to_ascii_lowercase();
                        wl += 1;
                    }
                    i += 1;
                }
                add_term(&w[..wl], true);
            } else {
                i += 1;
            }
        }
        // Explicit structured alphanumeric IDs
        for eid in extract_explicit_ids(&folded) {
            add_term(eid.joined.as_bytes(), false);
        }
        // Canonical normalizer tokens
        for nt in norm_extract(&text) {
            add_term(nt.tok.as_bytes(), false);
        }
        if folded != text {
            for nt in norm_extract(&folded) {
                add_term(nt.tok.as_bytes(), false);
            }
        }
        for &u in &seen_used[..n_seen] {
            seen_tab[u as usize] = 0;
        }

        slots.push(SlotRec {
            text,
            sym,
            scope,
            src,
            dir_hash: if dir_s.is_empty() {
                0
            } else {
                fnv1a_64(dir_s.as_bytes())
            },
            branch_hash: if br_s.is_empty() {
                0
            } else {
                fnv1a_64(br_s.as_bytes())
            },
            valid_from,
            valid_until,
            scope_bloom,
            created_u32,
            version,
            dl_cnt,
        });
    }

    let n_act = slots.len();
    let n_terms = terms.len();
    let n_pairs = pairs.len();

    // Deterministic sort over unique vocabulary by (hash, word)
    terms.sort_by(|a, b| a.hash.cmp(&b.hash).then_with(|| a.word.cmp(&b.word)));
    let mut old_to_new = vec![0u32; n_terms];
    let mut post_cursor = vec![0u32; n_terms];
    let mut run_off = 0u32;
    for (nt, t) in terms.iter().enumerate() {
        old_to_new[t.orig_idx as usize] = nt as u32;
        post_cursor[nt] = run_off;
        run_off += t.df;
    }

    // String blob size
    let mut str_tot = 0usize;
    for s in &slots {
        str_tot += s.text.len() + 1;
        if !s.sym.is_empty() {
            str_tot += s.sym.len() + 1;
        }
        if !s.scope.is_empty() {
            str_tot += s.scope.len() + 1;
        }
    }
    for t in &terms {
        str_tot += t.word.len() + 1;
    }

    // PRV1 provenance dedup table
    let mut prv_strs: Vec<u8> = Vec::new();
    let mut slot_prv_off = vec![0u32; n_act];
    if need_prv1 && n_act > 0 {
        let mut dedup: HashMap<&str, u32> = HashMap::new();
        for (i, s) in slots.iter().enumerate() {
            if s.src.is_empty() {
                continue;
            }
            if let Some(&off) = dedup.get(s.src.as_str()) {
                slot_prv_off[i] = off;
            } else {
                let off = prv_strs.len() as u32;
                prv_strs.extend_from_slice(s.src.as_bytes());
                prv_strs.push(0);
                dedup.insert(s.src.as_str(), off);
                slot_prv_off[i] = off;
            }
        }
    }

    let raw_proj_dim = if proj_dim > 0 {
        proj_dim | if quant_int8 { PROJ_DIM_INT8_FLAG } else { 0 }
    } else {
        0
    };
    let k_stride = cart_kvec_slot_bytes(raw_proj_dim);
    let hdr_sz = 80usize;
    let meta_sz = n_act * 88;
    let k_sz = n_act * k_stride;
    let term_sz = n_terms * 32;
    let post_sz = n_pairs * 8;
    let nfl_sz = 16usize;
    let prv_sz = if need_prv1 && n_act > 0 {
        16 + n_act * 12 + prv_strs.len()
    } else {
        0
    };
    let mdl_sz = if compile_bm.is_some() { 40usize } else { 0 };
    let tot_sz = hdr_sz + meta_sz + k_sz + term_sz + post_sz + str_tot + nfl_sz + prv_sz + mdl_sz;

    let mut blob = vec![0u8; tot_sz];

    let dl_sum: f64 = slots
        .iter()
        .map(|s| if s.dl_cnt > 0 { s.dl_cnt } else { 1 } as f64)
        .sum();
    let avg_dl = if n_act > 0 {
        (dl_sum / n_act as f64) as f32
    } else {
        1.0
    };
    let oov_idf = (1.0 + (n_act as f64 + 1.0) / 0.5).ln() as f32;

    // Populate k_vecs (with KVC2 cache + parallel EGB1/EGB2 encoding on misses!)
    let mut kv_cache_hits = 0usize;
    let mut kv_cache_misses = 0usize;
    let k_base = hdr_sz + meta_sz;

    if proj_dim > 0 && n_act > 0 {
        let pdim = proj_dim as usize;
        let mut kvc = kvec_cache_path.map(|p| KvecCache::load(p, proj_dim));
        let model_sha = if kvc.is_some() {
            compile_bm
                .as_ref()
                .map(|bm| bm.fingerprint)
                .or_else(|| egb_model_path.and_then(|mp| sha256_file_bytes(mp).ok()))
        } else {
            None
        };

        // Step 1: check cache hits sequentially and collect misses
        let mut shas: Vec<[u8; 32]> = Vec::new();
        let mut miss_indices: Vec<usize> = Vec::new();
        if kvc.is_some() {
            shas.resize(n_act, [0u8; 32]);
        }
        for (s, slot) in slots.iter().enumerate() {
            let mut hit = false;
            if let Some(ref cache) = kvc {
                let mut h = Sha256::new();
                if let Some(ref ms) = model_sha {
                    h.update(ms);
                }
                h.update(slot.text.as_bytes());
                let digest: [u8; 32] = h.finalize().into();
                shas[s] = digest;
                if let Some((sc, q)) = cache.get(&digest) {
                    hit = true;
                    kv_cache_hits += 1;
                    let dst = &mut blob[k_base + s * k_stride..k_base + (s + 1) * k_stride];
                    if quant_int8 {
                        dst[0..4].copy_from_slice(&sc.to_le_bytes());
                        for d in 0..pdim {
                            dst[4 + d] = q[d] as u8;
                        }
                    } else {
                        for d in 0..pdim {
                            let fv = (q[d] as f32) * sc;
                            dst[d * 4..d * 4 + 4].copy_from_slice(&fv.to_le_bytes());
                        }
                    }
                }
            }
            if !hit {
                kv_cache_misses += 1;
                miss_indices.push(s);
            }
        }

        // Step 2: encode all misses (multi-threaded when EGB model is active and >= 8 misses!)
        let n_threads = if compile_bm.is_some() && miss_indices.len() >= 8 {
            thread::available_parallelism()
                .map(|n| n.get().clamp(1, 4))
                .unwrap_or(2)
        } else {
            1
        };

        type EncodedSlot = (usize, Vec<f32>, Vec<u8>);
        let mut computed: Vec<EncodedSlot> = Vec::with_capacity(miss_indices.len());
        if n_threads > 1 {
            let bm_ref = compile_bm.as_ref().unwrap();
            let chunk_sz = miss_indices.len().div_ceil(n_threads);
            let slots_ref = &slots;
            let results: Vec<Vec<EncodedSlot>> = thread::scope(|scope| {
                let mut handles = Vec::new();
                for chunk in miss_indices.chunks(chunk_sz) {
                    handles.push(scope.spawn(move || {
                        let mut scratch = BertScratch::default();
                        let mut local = Vec::with_capacity(chunk.len());
                        for &s in chunk {
                            let txt = &slots_ref[s].text;
                            let (mut full_v, _) = bm_ref.encode_with_scratch(txt, &mut scratch);
                            let fvec = if full_v.len() >= pdim {
                                if full_v.len() > pdim {
                                    full_v.truncate(pdim);
                                    let n2: f32 = full_v.iter().map(|&v| v * v).sum();
                                    let inv = 1.0f32 / (n2 + 1e-12).sqrt();
                                    for v in &mut full_v {
                                        *v *= inv;
                                    }
                                }
                                full_v
                            } else {
                                kvec_encode_text_det(txt, pdim)
                            };
                            let mut qslot = vec![0u8; 4 + pdim];
                            kvec_quantize_i8(&fvec, &mut qslot);
                            local.push((s, fvec, qslot));
                        }
                        local
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_default())
                    .collect()
            });
            for part in results {
                computed.extend(part);
            }
        } else {
            let mut scratch = BertScratch::default();
            for &s in &miss_indices {
                let txt = &slots[s].text;
                let fvec = if let Some(ref bm) = compile_bm {
                    let (mut full_v, _) = bm.encode_with_scratch(txt, &mut scratch);
                    if full_v.len() >= pdim {
                        if full_v.len() > pdim {
                            full_v.truncate(pdim);
                            let n2: f32 = full_v.iter().map(|&v| v * v).sum();
                            let inv = 1.0f32 / (n2 + 1e-12).sqrt();
                            for v in &mut full_v {
                                *v *= inv;
                            }
                        }
                        full_v
                    } else {
                        kvec_encode_text_det(txt, pdim)
                    }
                } else {
                    kvec_encode_text_det(txt, pdim)
                };
                let mut qslot = vec![0u8; 4 + pdim];
                kvec_quantize_i8(&fvec, &mut qslot);
                computed.push((s, fvec, qslot));
            }
        }

        for (s, fvec, qslot) in computed {
            if let Some(ref mut cache) = kvc {
                cache.put(shas[s], &qslot);
            }
            let dst = &mut blob[k_base + s * k_stride..k_base + (s + 1) * k_stride];
            if quant_int8 {
                dst.copy_from_slice(&qslot);
            } else {
                for (d, &fv) in fvec.iter().enumerate() {
                    dst[d * 4..d * 4 + 4].copy_from_slice(&fv.to_le_bytes());
                }
            }
        }

        if let (Some(cache), Some(cp)) = (kvc, kvec_cache_path) {
            if kv_cache_misses > 0 {
                let _ = cache.save(cp);
            }
        }
    }

    // Write strings & metadata
    let terms_base = k_base + k_sz;
    let posts_base = terms_base + term_sz;
    let str_base = posts_base + post_sz;
    let mut soff = 0u32;

    let mut slot_dls = vec![1.0f32; n_act];
    for (s, slot) in slots.iter().enumerate() {
        let mo = hdr_sz + s * 88;
        let dl = if slot.dl_cnt > 0 { slot.dl_cnt } else { 1 } as f32;
        slot_dls[s] = dl;
        let text_off = soff;
        let text_len = slot.text.len() as u32;
        blob[str_base + soff as usize..str_base + soff as usize + slot.text.len()]
            .copy_from_slice(slot.text.as_bytes());
        blob[str_base + soff as usize + slot.text.len()] = 0;
        soff += text_len + 1;

        let (sym_off, sym_len) = if !slot.sym.is_empty() {
            let o = soff;
            let l = slot.sym.len() as u32;
            blob[str_base + soff as usize..str_base + soff as usize + slot.sym.len()]
                .copy_from_slice(slot.sym.as_bytes());
            blob[str_base + soff as usize + slot.sym.len()] = 0;
            soff += l + 1;
            (o, l)
        } else {
            (0, 0)
        };

        let (scope_off, scope_len) = if !slot.scope.is_empty() {
            let o = soff;
            let l = slot.scope.len() as u32;
            blob[str_base + soff as usize..str_base + soff as usize + slot.scope.len()]
                .copy_from_slice(slot.scope.as_bytes());
            blob[str_base + soff as usize + slot.scope.len()] = 0;
            soff += l + 1;
            (o, l)
        } else {
            (0, 0)
        };

        blob[mo..mo + 4].copy_from_slice(&(s as u32).to_le_bytes());
        blob[mo + 4..mo + 8].copy_from_slice(&1u32.to_le_bytes());
        blob[mo + 8..mo + 16].copy_from_slice(&slot.dir_hash.to_le_bytes());
        blob[mo + 16..mo + 24].copy_from_slice(&slot.branch_hash.to_le_bytes());
        blob[mo + 24..mo + 32].copy_from_slice(&slot.valid_from.to_le_bytes());
        blob[mo + 32..mo + 40].copy_from_slice(&slot.valid_until.to_le_bytes());
        blob[mo + 40..mo + 48].copy_from_slice(&slot.scope_bloom.to_le_bytes());
        blob[mo + 48..mo + 52].copy_from_slice(&dl.to_le_bytes());
        // single_lex_norm filled after terms
        blob[mo + 56..mo + 60].copy_from_slice(&0.0f32.to_le_bytes());
        blob[mo + 60..mo + 64].copy_from_slice(&text_off.to_le_bytes());
        blob[mo + 64..mo + 68].copy_from_slice(&text_len.to_le_bytes());
        blob[mo + 68..mo + 72].copy_from_slice(&sym_off.to_le_bytes());
        blob[mo + 72..mo + 76].copy_from_slice(&sym_len.to_le_bytes());
        blob[mo + 76..mo + 80].copy_from_slice(&scope_off.to_le_bytes());
        blob[mo + 80..mo + 84].copy_from_slice(&scope_len.to_le_bytes());
        blob[mo + 84..mo + 88].copy_from_slice(&slot.created_u32.to_le_bytes());
    }

    // Counting scatter postings
    let mut post_slots = vec![0u32; n_pairs];
    for &(orig_tid, sid) in &pairs {
        let nt = old_to_new[orig_tid as usize] as usize;
        let dst = post_cursor[nt] as usize;
        post_cursor[nt] += 1;
        post_slots[dst] = sid;
        let po = posts_base + dst * 8;
        blob[po..po + 4].copy_from_slice(&sid.to_le_bytes());
        blob[po + 4..po + 8].copy_from_slice(&1.0f32.to_le_bytes());
    }

    // Terms + Bloom + single_lex_norm
    let mut bloom_bits = [0u64; 4];
    let mut slot_norm2 = vec![0.0f32; n_act];
    let mut term_idfs = vec![0.0f32; n_terms];
    let mut term_poffs = vec![0u32; n_terms];
    let mut cur_off = 0u32;
    for (ti, t) in terms.iter().enumerate() {
        let cnt = t.df;
        let wl = t.word.len() as u16;
        let idf = (1.0 + (n_act as f64 + 1.0) / (cnt as f64 + 0.5)).ln() as f32;
        let is_single: u8 = if t.word.contains(&b'_') { 0 } else { 1 };
        term_idfs[ti] = idf;
        term_poffs[ti] = cur_off;

        let to = terms_base + ti * 32;
        blob[to..to + 8].copy_from_slice(&t.hash.to_le_bytes());
        blob[to + 8..to + 12].copy_from_slice(&soff.to_le_bytes());
        blob[to + 12..to + 14].copy_from_slice(&wl.to_le_bytes());
        blob[to + 14] = 0;
        blob[to + 15] = is_single;
        blob[to + 16..to + 20].copy_from_slice(&idf.to_le_bytes());
        blob[to + 20..to + 24].copy_from_slice(&cur_off.to_le_bytes());
        blob[to + 24..to + 28].copy_from_slice(&cnt.to_le_bytes());
        blob[to + 28..to + 32].copy_from_slice(&0u32.to_le_bytes());

        blob[str_base + soff as usize..str_base + soff as usize + t.word.len()]
            .copy_from_slice(&t.word);
        blob[str_base + soff as usize + t.word.len()] = 0;
        soff += wl as u32 + 1;

        let bbit = (t.hash & 255) as usize;
        bloom_bits[bbit >> 6] |= 1u64 << (bbit & 63);
        if is_single != 0 {
            let idf2 = idf * idf;
            for k in 0..cnt as usize {
                let si = post_slots[cur_off as usize + k] as usize;
                if si < n_act {
                    slot_norm2[si] += idf2;
                }
            }
        }
        cur_off += cnt;
    }

    for (s, &n2) in slot_norm2.iter().enumerate() {
        let norm = n2.sqrt() + 1e-6;
        let mo = hdr_sz + s * 88;
        blob[mo + 52..mo + 56].copy_from_slice(&norm.to_le_bytes());
    }

    // Write CartHeader
    blob[0..4].copy_from_slice(&MAGIC_CART_V3.to_le_bytes());
    blob[4..8].copy_from_slice(&(n_act as u32).to_le_bytes());
    blob[8..12].copy_from_slice(&raw_proj_dim.to_le_bytes());
    blob[12..16].copy_from_slice(&(n_terms as u32).to_le_bytes());
    blob[16..20].copy_from_slice(&(n_pairs as u32).to_le_bytes());
    blob[20..24].copy_from_slice(&(str_tot as u32).to_le_bytes());
    blob[24..28].copy_from_slice(&avg_dl.to_le_bytes());
    blob[28..32].copy_from_slice(&oov_idf.to_le_bytes());
    blob[32..36].copy_from_slice(&1.5f32.to_le_bytes());
    blob[36..40].copy_from_slice(&0.25f32.to_le_bytes());
    blob[40..44].copy_from_slice(&0.0f32.to_le_bytes());
    blob[44..48].copy_from_slice(&0.0f32.to_le_bytes());
    for (i, &bb) in bloom_bits.iter().enumerate() {
        blob[48 + i * 8..56 + i * 8].copy_from_slice(&bb.to_le_bytes());
    }

    // Calibrate NFL1 noise floor trailer
    let mut bg_sum = 0.0f64;
    let mut bg_sum2 = 0.0f64;
    let mut bg_n = 0usize;
    let inv_avgdl = 1.0f32 / avg_dl.max(1.0);
    let sample_stride = if n_terms > 96 { n_terms / 96 } else { 1 };
    let mut ti = 0usize;
    while ti < n_terms && bg_n < 192 {
        let cnt = terms[ti].df as usize;
        if cnt >= 2 {
            let lim_p = cnt.min(4);
            let po = term_poffs[ti] as usize;
            let idf = term_idfs[ti];
            for k in 1..lim_p {
                if bg_n >= 192 {
                    break;
                }
                let si = post_slots[po + k] as usize;
                if si >= n_act {
                    continue;
                }
                let denom = 1.2 * (0.25 + 0.75 * slot_dls[si] * inv_avgdl);
                let sc = idf * (2.2 / (1.0 + denom));
                bg_sum += sc as f64;
                bg_sum2 += (sc as f64) * (sc as f64);
                bg_n += 1;
            }
        }
        ti += sample_stride;
    }
    let bg_mean = if bg_n > 0 {
        (bg_sum / bg_n as f64) as f32
    } else {
        oov_idf * 0.22
    };
    let var = if bg_n > 1 {
        ((bg_sum2 / bg_n as f64) - (bg_mean as f64) * (bg_mean as f64)).max(0.01)
    } else {
        0.04
    };
    let bg_std = var.sqrt() as f32;
    let sz_floor = 0.30 * oov_idf;
    let stat_floor = bg_mean + 0.85 * bg_std;
    let noise_floor = stat_floor.max(sz_floor).clamp(1.35, 4.80);

    let nfl_base = str_base + str_tot;
    blob[nfl_base..nfl_base + 4].copy_from_slice(&MAGIC_NFL1.to_le_bytes());
    blob[nfl_base + 4..nfl_base + 8].copy_from_slice(&bg_mean.to_le_bytes());
    blob[nfl_base + 8..nfl_base + 12].copy_from_slice(&bg_std.to_le_bytes());
    blob[nfl_base + 12..nfl_base + 16].copy_from_slice(&noise_floor.to_le_bytes());

    // Optional PRV1 provenance trailer
    if prv_sz > 0 {
        let pbase = nfl_base + nfl_sz;
        blob[pbase..pbase + 4].copy_from_slice(&MAGIC_PRV1.to_le_bytes());
        blob[pbase + 4..pbase + 8].copy_from_slice(&(n_act as u32).to_le_bytes());
        blob[pbase + 8..pbase + 12].copy_from_slice(&(prv_strs.len() as u32).to_le_bytes());
        blob[pbase + 12..pbase + 16].copy_from_slice(&0u32.to_le_bytes());
        let ent_base = pbase + 16;
        for (s, slot) in slots.iter().enumerate() {
            let eo = ent_base + s * 12;
            let src_len = slot.src.len() as u32;
            let src_off = if src_len > 0 { slot_prv_off[s] } else { 0 };
            blob[eo..eo + 4].copy_from_slice(&slot.version.to_le_bytes());
            blob[eo + 4..eo + 8].copy_from_slice(&src_off.to_le_bytes());
            blob[eo + 8..eo + 12].copy_from_slice(&src_len.to_le_bytes());
        }
        if !prv_strs.is_empty() {
            blob[ent_base + n_act * 12..ent_base + n_act * 12 + prv_strs.len()]
                .copy_from_slice(&prv_strs);
        }
    }

    // Optional MDL1 model-identity trailer (40 bytes: b"MDL1" + u32 model_magic + 32-byte fingerprint)
    if let Some(ref bm) = compile_bm {
        let mbase = nfl_base + nfl_sz + prv_sz;
        blob[mbase..mbase + 4].copy_from_slice(&MAGIC_MDL1.to_le_bytes());
        blob[mbase + 4..mbase + 8].copy_from_slice(&bm.hdr.magic.to_le_bytes());
        blob[mbase + 8..mbase + 40].copy_from_slice(&bm.fingerprint);
    }

    write_atomic_durable(out_cart, &blob)
        .map_err(|e| format!("compile: write {}: {}", out_cart.display(), e))?;

    let mut published_gen = 0u64;
    if let (Some(gdir), Some(gpre)) = (genswap_dir, genswap_prefix) {
        let (ng, _, _) = gen_publish(gdir, gpre, &blob, true)
            .map_err(|e| format!("compile: genswap publish: {}", e))?;
        published_gen = ng;
    }

    if !quiet {
        let det = format!("slots={},vocab={},bytes={}", n_act, n_terms, tot_sz);
        audit_auto_log(out_cart, "compile", &out_cart.display().to_string(), &det);
    }

    let wall_ms = now_ms() - t0;
    let stats = CompileStats {
        proj_dim,
        quant_int8,
        kvec_bytes: k_sz,
        kv_cache_hits,
        kv_cache_misses,
        active_slots: n_act,
        vocab_terms: n_terms,
        postings: n_pairs,
        cart_bytes: tot_sz,
        bg_mean,
        bg_std,
        noise_floor,
        published_gen,
        wall_ms,
    };

    if !quiet {
        let hit_pct = if kv_cache_hits + kv_cache_misses > 0 {
            100.0 * kv_cache_hits as f64 / (kv_cache_hits + kv_cache_misses) as f64
        } else {
            0.0
        };
        let kvq = if proj_dim == 0 {
            "none"
        } else if quant_int8 {
            "int8"
        } else {
            "fp32"
        };
        println!(
            "{{\"cmd\":\"compile\",\"format\":\"CRT3\",\"algo\":\"O(N)_open_addr_ht\",\"proj_dim\":{},\"kvec_quant\":\"{}\",\"kvec_bytes\":{},\"kvec_cache_hits\":{},\"kvec_cache_misses\":{},\"kvec_cache_hit_pct\":{:.2},\"active_slots\":{},\"vocab_terms\":{},\"postings\":{},\"cart_bytes\":{},\"bg_mean\":{:.3},\"bg_std\":{:.3},\"noise_floor\":{:.3},\"published_gen\":{},\"wall_ms\":{:.2},\"ok\":true}}",
            proj_dim, kvq, k_sz, kv_cache_hits, kv_cache_misses, hit_pct,
            n_act, n_terms, n_pairs, tot_sz, bg_mean, bg_std, noise_floor,
            published_gen, wall_ms
        );
    }
    Ok(stats)
}

pub fn compile_jsonl_internal(
    jsonl_path: &Path,
    out_cart: &Path,
    genswap_dir: Option<&Path>,
    genswap_prefix: Option<&str>,
    proj_dim: u32,
    quiet: bool,
) -> Result<CompileStats, String> {
    let auto_m = if proj_dim == 0 {
        find_default_model_path()
    } else {
        None
    };
    let use_i8 = auto_m.is_some();
    let kvc = if auto_m.is_some() {
        Some(Path::new(&format!("{}.kvc", out_cart.display())).to_path_buf())
    } else {
        None
    };
    compile_jsonl_ex(
        jsonl_path,
        out_cart,
        genswap_dir,
        genswap_prefix,
        proj_dim,
        use_i8,
        kvc.as_deref(),
        auto_m.as_deref(),
        quiet,
    )
}

pub fn compile_jsonl_preserving_model(
    jsonl_path: &Path,
    out_cart: &Path,
    explicit_model_opt: Option<&Path>,
) -> Result<CompileStats, String> {
    let auto_m = if explicit_model_opt.is_some() {
        explicit_model_opt.map(|p| p.to_path_buf())
    } else {
        find_default_model_path()
    };
    let use_i8 = auto_m.is_some();
    let kvc = if auto_m.is_some() {
        Some(Path::new(&format!("{}.kvc", out_cart.display())).to_path_buf())
    } else {
        None
    };
    compile_jsonl_ex(
        jsonl_path,
        out_cart,
        None,
        None,
        0,
        use_i8,
        kvc.as_deref(),
        auto_m.as_deref(),
        true,
    )
}

// =========================================================================
// Forensic GDPR Hard-Delete (`dotengram forget <cart.dotengram> <slot_id>`)
// =========================================================================

pub struct ForgetSlotResult {
    pub slot_id: u32,
    pub zeroed_text_bytes: u32,
    pub zeroed_k_bytes: usize,
    pub vocab_terms_scrubbed: u32,
    pub write_ms: f64,
    pub fsync_total_ms: f64,
    pub forgot_key: String,
}

pub fn forget_slot_inplace(cart_path: &Path, target_slot: u32) -> Result<ForgetSlotResult, String> {
    let t0 = now_ms();
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(cart_path)
        .map_err(|e| format!("open cart r+: {}", e))?;
    let orig_sz = f.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;

    let mut hdr_b = [0u8; 80];
    f.read_exact(&mut hdr_b).map_err(|e| e.to_string())?;
    let u32_at = |buf: &[u8], o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
    let magic = u32_at(&hdr_b, 0);
    if magic != MAGIC_CART && magic != MAGIC_CART_V3 {
        return Err("invalid cartridge magic".into());
    }
    let n_slots = u32_at(&hdr_b, 4);
    let proj_dim = u32_at(&hdr_b, 8);
    let n_vocab = u32_at(&hdr_b, 12);
    let n_postings = u32_at(&hdr_b, 16);
    let strings_bytes = u32_at(&hdr_b, 20);
    if target_slot >= n_slots {
        return Err("slot out of range".into());
    }
    let is_v3 = magic == MAGIC_CART_V3;
    let meta_stride = if is_v3 { 88u64 } else { 56u64 };
    let slot_off = 80u64 + (target_slot as u64) * meta_stride;

    let mut sm_b = vec![0u8; meta_stride as usize];
    f.seek(SeekFrom::Start(slot_off)).map_err(|e| e.to_string())?;
    f.read_exact(&mut sm_b).map_err(|e| e.to_string())?;

    let (text_off, text_len, sym_off, sym_len, sc_off, sc_len) = if is_v3 {
        (
            u32_at(&sm_b, 60),
            u32_at(&sm_b, 64),
            u32_at(&sm_b, 68),
            u32_at(&sm_b, 72),
            u32_at(&sm_b, 76),
            u32_at(&sm_b, 80),
        )
    } else {
        (
            u32_at(&sm_b, 36),
            u32_at(&sm_b, 40),
            u32_at(&sm_b, 44),
            u32_at(&sm_b, 48),
            0,
            0,
        )
    };
    sm_b[4..8].copy_from_slice(&0u32.to_le_bytes());
    f.seek(SeekFrom::Start(slot_off)).map_err(|e| e.to_string())?;
    f.write_all(&sm_b).map_err(|e| e.to_string())?;
    let _ = f.sync_data();

    let k_stride = cart_kvec_slot_bytes(proj_dim);
    let k_base = 80u64 + (n_slots as u64) * meta_stride;
    let terms_base = k_base + (n_slots as u64) * (k_stride as u64);
    let posts_base = terms_base + (n_vocab as u64) * 32;
    let str_base = posts_base + (n_postings as u64) * 8;

    if k_stride > 0 {
        let zeros = vec![0u8; k_stride];
        f.seek(SeekFrom::Start(k_base + (target_slot as u64) * (k_stride as u64)))
            .map_err(|e| e.to_string())?;
        f.write_all(&zeros).map_err(|e| e.to_string())?;
    }

    // Read symbol before zeroing (for visibility badge)
    let mut forgot_key = String::new();
    if sym_len > 0 && (sym_off as u64) + (sym_len as u64) <= strings_bytes as u64 {
        let mut sb = vec![0u8; (sym_len as usize).min(127)];
        if f.seek(SeekFrom::Start(str_base + sym_off as u64)).is_ok()
            && f.read_exact(&mut sb).is_ok()
        {
            forgot_key = String::from_utf8_lossy(&sb)
                .chars()
                .map(|c| if (c as u32) < 0x20 || c == '`' { '_' } else { c })
                .collect();
        }
    }

    let mut zeroed_str_bytes = 0u32;
    for (off, len) in [(text_off, text_len), (sym_off, sym_len), (sc_off, sc_len)] {
        if len > 0 && (off as u64) + (len as u64) <= strings_bytes as u64 {
            let z = vec![0u8; len as usize];
            f.seek(SeekFrom::Start(str_base + off as u64))
                .map_err(|e| e.to_string())?;
            f.write_all(&z).map_err(|e| e.to_string())?;
            zeroed_str_bytes += len;
        }
    }

    // Preserve & scrub optional trailing NFL1 + PRV1 sections
    let orig_payload_end = str_base + strings_bytes as u64;
    let mut tail_buf: Vec<u8> = Vec::new();
    if orig_sz > orig_payload_end && (orig_sz - orig_payload_end) <= 64 * 1024 * 1024 {
        tail_buf.resize((orig_sz - orig_payload_end) as usize, 0);
        if f.seek(SeekFrom::Start(orig_payload_end)).is_ok()
            && f.read_exact(&mut tail_buf).is_ok()
        {
            let mut toff = 0usize;
            if tail_buf.len() >= 16 && u32_at(&tail_buf, 0) == MAGIC_NFL1 {
                toff = 16;
            }
            if toff + 16 <= tail_buf.len() {
                let pm = u32_at(&tail_buf, toff);
                let pn = u32_at(&tail_buf, toff + 4);
                let ps = u32_at(&tail_buf, toff + 8) as usize;
                let eo = toff + 16 + (target_slot as usize) * 12;
                if pm == MAGIC_PRV1
                    && pn == n_slots
                    && toff + 16 + (pn as usize) * 12 + ps <= tail_buf.len()
                {
                    tail_buf[eo..eo + 12].fill(0);
                    let _ = f.seek(SeekFrom::Start(orig_payload_end + eo as u64));
                    let _ = f.write_all(&[0u8; 12]);
                }
            }
        } else {
            tail_buf.clear();
        }
    }

    // Forensic Inverted-Index Scrub
    let mut vocab_scrubbed = 0u32;
    if n_vocab > 0 && strings_bytes > 0 {
        let mut slot_alive = vec![false; n_slots as usize];
        let mut mbuf = vec![0u8; (n_slots as usize) * (meta_stride as usize)];
        if f.seek(SeekFrom::Start(80)).is_ok() && f.read_exact(&mut mbuf).is_ok() {
            for (s, alive) in slot_alive.iter_mut().enumerate().take(n_slots as usize) {
                *alive = u32_at(&mbuf, s * meta_stride as usize + 4) != 0;
            }
        }
        let mut terms_raw = vec![0u8; (n_vocab as usize) * 32];
        let mut posts_raw = vec![0u8; (n_postings as usize) * 8];
        let mut sbuf = vec![0u8; strings_bytes as usize];
        let ok_read = f.seek(SeekFrom::Start(terms_base)).is_ok()
            && f.read_exact(&mut terms_raw).is_ok()
            && (n_postings == 0
                || (f.seek(SeekFrom::Start(posts_base)).is_ok()
                    && f.read_exact(&mut posts_raw).is_ok()))
            && f.seek(SeekFrom::Start(str_base)).is_ok()
            && f.read_exact(&mut sbuf).is_ok();
        if ok_read {
            let mut new_terms: Vec<u8> = Vec::with_capacity(terms_raw.len());
            let mut new_nv = 0u32;
            let mut new_bloom = [0u64; 4];
            for v in 0..n_vocab as usize {
                let to = v * 32;
                let thash = u64::from_le_bytes(terms_raw[to..to + 8].try_into().unwrap());
                let t_soff = u32_at(&terms_raw, to + 8) as usize;
                let t_slen =
                    u16::from_le_bytes(terms_raw[to + 12..to + 14].try_into().unwrap()) as usize;
                let t_poff = u32_at(&terms_raw, to + 20) as usize;
                let t_pcnt = u32_at(&terms_raw, to + 24) as usize;
                let mut has_live = false;
                if t_poff + t_pcnt <= n_postings as usize {
                    for k in 0..t_pcnt {
                        let si = u32_at(&posts_raw, (t_poff + k) * 8) as usize;
                        if si < n_slots as usize && slot_alive[si] {
                            has_live = true;
                            break;
                        }
                    }
                }
                if !has_live {
                    if t_slen > 0 && t_soff + t_slen <= sbuf.len() {
                        sbuf[t_soff..t_soff + t_slen].fill(0);
                        zeroed_str_bytes += t_slen as u32;
                    }
                    if t_poff + t_pcnt <= n_postings as usize {
                        posts_raw[t_poff * 8..(t_poff + t_pcnt) * 8].fill(0);
                    }
                    vocab_scrubbed += 1;
                } else {
                    new_terms.extend_from_slice(&terms_raw[to..to + 32]);
                    new_nv += 1;
                    let bbit = (thash & 255) as usize;
                    new_bloom[bbit >> 6] |= 1u64 << (bbit & 63);
                }
            }
            if new_nv < n_vocab {
                hdr_b[12..16].copy_from_slice(&new_nv.to_le_bytes());
                for (i, &bb) in new_bloom.iter().enumerate() {
                    hdr_b[48 + i * 8..56 + i * 8].copy_from_slice(&bb.to_le_bytes());
                }
                f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                f.write_all(&hdr_b).map_err(|e| e.to_string())?;
                f.seek(SeekFrom::Start(terms_base))
                    .map_err(|e| e.to_string())?;
                f.write_all(&new_terms).map_err(|e| e.to_string())?;
                if !posts_raw.is_empty() {
                    f.write_all(&posts_raw).map_err(|e| e.to_string())?;
                }
                f.write_all(&sbuf).map_err(|e| e.to_string())?;
                if !tail_buf.is_empty() {
                    f.write_all(&tail_buf).map_err(|e| e.to_string())?;
                }
                let new_end = f.stream_position().map_err(|e| e.to_string())?;
                if orig_sz > new_end {
                    let rem = (orig_sz - new_end) as usize;
                    let zeros = vec![0u8; rem.min(4096)];
                    let mut left = rem;
                    while left > 0 {
                        let c = left.min(zeros.len());
                        f.write_all(&zeros[..c]).map_err(|e| e.to_string())?;
                        left -= c;
                    }
                    let _ = f.sync_data();
                    f.set_len(new_end).map_err(|e| e.to_string())?;
                }
            }
        }
    }

    let _ = f.flush();
    let write_ms = now_ms() - t0;
    let _ = f.sync_all();
    let fsync_total_ms = now_ms() - t0;
    Ok(ForgetSlotResult {
        slot_id: target_slot,
        zeroed_text_bytes: zeroed_str_bytes,
        zeroed_k_bytes: k_stride,
        vocab_terms_scrubbed: vocab_scrubbed,
        write_ms,
        fsync_total_ms,
        forgot_key,
    })
}

// =========================================================================
// Inspect, Diff, Export, Merge
// =========================================================================

pub fn cmd_inspect(
    cart_path: &Path,
    pubkey_opt: Option<&Path>,
    sig_opt: Option<&Path>,
    as_of_opt: Option<&str>,
    json_mode: bool,
) -> i32 {
    let t0 = now_ms();
    let qf = match QueryFilter::init(as_of_opt, None, true) {
        Some(q) => q,
        None => {
            println!("{{\"cmd\":\"inspect\",\"ok\":false,\"error\":\"invalid_as_of\"}}");
            return 2;
        }
    };
    let cart = match Cartridge::load_file(cart_path) {
        Ok(c) => c,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({"cmd":"inspect","ok":false,"error":e})
            );
            return 1;
        }
    };
    let sha = sha256_hex(cart.raw_bytes());
    let mut active = 0usize;
    let mut dead = 0usize;
    let mut expired = 0usize;
    let mut scheduled = 0usize;
    let mut suspicious = 0usize;
    let mut scopes: BTreeMap<String, usize> = BTreeMap::new();
    let mut max_ver = 1u32;

    for si in 0..cart.n_slots() {
        let m = cart.slot_meta(si);
        if m.alive == 0 {
            dead += 1;
            continue;
        }
        let (ver, _) = cart.slot_provenance(si);
        if ver > max_ver {
            max_ver = ver;
        }
        if m.valid_until_epoch > 0 && qf.as_of_epoch > m.valid_until_epoch {
            expired += 1;
        } else if m.valid_from_epoch > 0 && qf.as_of_epoch < m.valid_from_epoch {
            scheduled += 1;
        } else {
            active += 1;
        }
        let sc = cart.slot_scope(si);
        if !sc.is_empty() {
            for tag in sc.split(',') {
                if !tag.is_empty() {
                    *scopes.entry(tag.to_string()).or_insert(0) += 1;
                }
            }
        }
        let txt = cart.slot_text(si);
        let (sr, _) = sanitize_text(txt);
        if sr.blocked {
            suspicious += 1;
        }
    }

    let mut sig_checked = false;
    let mut sig_valid = false;
    if let Some(pkp) = pubkey_opt {
        sig_checked = true;
        let sp = sig_opt
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| Path::new(&format!("{}.sig", cart_path.display())).to_path_buf());
        if let (Some(pkv), Some(sv)) = (
            ed25519_read_hex_file(pkp, 32),
            ed25519_read_hex_file(&sp, 64),
        ) {
            let pk: [u8; 32] = pkv.try_into().unwrap();
            let sig: [u8; 64] = sv.try_into().unwrap();
            sig_valid = ed25519_verify(&pk, cart.raw_bytes(), &sig);
        }
    }

    let wall_ms = now_ms() - t0;
    let fmt = if cart.is_v3 { "CRT3" } else { "CRT2" };
    let model_fmt = cart.model_format_str();
    if json_mode {
        let mut out = serde_json::json!({
            "cmd": "inspect",
            "ok": true,
            "path": cart_path.display().to_string(),
            "format": fmt,
            "bytes": cart.raw_bytes().len(),
            "sha256": sha,
            "n_slots": cart.n_slots(),
            "active_slots": active,
            "dead_slots": dead,
            "expired_slots": expired,
            "scheduled_slots": scheduled,
            "vocab_terms": cart.hdr.n_vocab,
            "postings": cart.hdr.n_postings,
            "proj_dim": cart.k_dim,
            "kvec_quant": if cart.k_dim == 0 { "none" } else if cart.k_is_int8 { "int8" } else { "fp32" },
            "model_format": model_fmt,
            "noise_floor": cart.noise.noise_floor,
            "max_version": max_ver,
            "suspicious_rules": suspicious,
            "scopes": scopes,
            "ed25519_checked": sig_checked,
            "ed25519_valid": sig_valid,
            "wall_ms": wall_ms,
        });
        if cart.has_model_meta {
            out.as_object_mut().unwrap().insert(
                "model_sha256".into(),
                serde_json::Value::String(to_hex_lower(&cart.model_sha256)),
            );
        }
        println!("{}", out);
    } else {
        println!(
            "Cartridge {} ({}, {} bytes, sha256={}..): active={} dead={} expired={} scheduled={} vocab={} k_dim={} ({}) model={} noise_floor={:.3} ({:.2} ms)",
            cart_path.display(),
            fmt,
            cart.raw_bytes().len(),
            &sha[..16],
            active,
            dead,
            expired,
            scheduled,
            cart.hdr.n_vocab,
            cart.k_dim,
            if cart.k_dim == 0 { "none" } else if cart.k_is_int8 { "int8" } else { "fp32" },
            model_fmt,
            cart.noise.noise_floor,
            wall_ms
        );
    }
    if sig_checked && !sig_valid {
        return 2;
    }
    0
}

pub fn cmd_diff_cart(old_path: &Path, new_path: &Path, json_mode: bool) -> i32 {
    let t0 = now_ms();
    let old_c = match Cartridge::load_file(old_path) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", serde_json::json!({"cmd":"diff","ok":false,"error":e}));
            return 1;
        }
    };
    let new_c = match Cartridge::load_file(new_path) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", serde_json::json!({"cmd":"diff","ok":false,"error":e}));
            return 1;
        }
    };
    let mut old_map: BTreeMap<String, String> = BTreeMap::new();
    for si in 0..old_c.n_slots() {
        if old_c.slot_meta(si).alive == 0 {
            continue;
        }
        let k = old_c.slot_sym(si);
        let key = if k.is_empty() {
            format!("slot_{}", si)
        } else {
            k.to_string()
        };
        old_map.insert(key, old_c.slot_text(si).to_string());
    }
    let mut new_map: BTreeMap<String, String> = BTreeMap::new();
    for si in 0..new_c.n_slots() {
        if new_c.slot_meta(si).alive == 0 {
            continue;
        }
        let k = new_c.slot_sym(si);
        let key = if k.is_empty() {
            format!("slot_{}", si)
        } else {
            k.to_string()
        };
        new_map.insert(key, new_c.slot_text(si).to_string());
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged = 0usize;

    for (k, nv) in &new_map {
        match old_map.get(k) {
            None => added.push(k.clone()),
            Some(ov) if ov != nv => modified.push(k.clone()),
            Some(_) => unchanged += 1,
        }
    }
    for k in old_map.keys() {
        if !new_map.contains_key(k) {
            removed.push(k.clone());
        }
    }

    let wall_ms = now_ms() - t0;
    if json_mode {
        let out = serde_json::json!({
            "cmd": "diff",
            "ok": true,
            "old": old_path.display().to_string(),
            "new": new_path.display().to_string(),
            "added_count": added.len(),
            "removed_count": removed.len(),
            "modified_count": modified.len(),
            "unchanged_count": unchanged,
            "added": added,
            "removed": removed,
            "modified": modified,
            "wall_ms": wall_ms,
        });
        println!("{}", out);
    } else {
        println!(
            "diff {} -> {} (+{} -{} ~{} ={}, {:.2} ms)",
            old_path.display(),
            new_path.display(),
            added.len(),
            removed.len(),
            modified.len(),
            unchanged,
            wall_ms
        );
        for k in &added {
            println!("  + {}", k);
        }
        for k in &removed {
            println!("  - {}", k);
        }
        for k in &modified {
            println!("  ~ {}", k);
        }
    }
    0
}

pub fn cmd_diff_jsonl(old_path: &Path, new_path: &Path, as_of_opt: Option<&str>) -> i32 {
    let t0 = now_ms();
    let qf = match QueryFilter::init(as_of_opt, None, true) {
        Some(q) => q,
        None => {
            println!("{{\"cmd\":\"diff\",\"ok\":false,\"error\":\"invalid_as_of\"}}");
            return 2;
        }
    };
    let collect = |p: &Path| -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        for b in load_jsonl_blocks(p) {
            if !b.alive {
                continue;
            }
            let (_, bloom) = normalize_scope_tags(&b.scope_tags);
            if !qf.matches_slot(
                b.valid_from_epoch,
                b.valid_until_epoch,
                bloom,
                &b.scope_tags,
            ) {
                continue;
            }
            m.insert(b.key, b.text);
        }
        m
    };
    let old_m = collect(old_path);
    let new_m = collect(new_path);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    for (k, nv) in &new_m {
        match old_m.get(k) {
            None => added.push(k.clone()),
            Some(ov) if ov != nv => modified.push(k.clone()),
            _ => {}
        }
    }
    for k in old_m.keys() {
        if !new_m.contains_key(k) {
            removed.push(k.clone());
        }
    }
    let out = serde_json::json!({
        "cmd": "diff",
        "ok": true,
        "added_count": added.len(),
        "removed_count": removed.len(),
        "modified_count": modified.len(),
        "added": added,
        "removed": removed,
        "modified": modified,
        "wall_ms": now_ms() - t0,
    });
    println!("{}", out);
    0
}

pub fn cmd_export(
    cart_path: &Path,
    fmt: &str,
    out_opt: Option<&Path>,
    as_of_opt: Option<&str>,
    scope_opt: Option<&str>,
) -> i32 {
    let t0 = now_ms();
    if fmt != "jsonl" && fmt != "markdown" && fmt != "md" {
        println!("{{\"cmd\":\"export\",\"ok\":false,\"error\":\"unsupported_format\"}}");
        return 2;
    }
    let qf = match QueryFilter::init(as_of_opt, scope_opt, true) {
        Some(q) => q,
        None => {
            println!("{{\"cmd\":\"export\",\"ok\":false,\"error\":\"invalid_as_of\"}}");
            return 2;
        }
    };
    let cart = match Cartridge::load_file(cart_path) {
        Ok(c) => c,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({"cmd":"export","ok":false,"error":e})
            );
            return 1;
        }
    };

    let mut body = String::new();
    let mut exported = 0usize;
    let mut quarantined = 0usize;
    if fmt == "markdown" || fmt == "md" {
        body.push_str(&format!(
            "# DotEngram Export ({})\n\n",
            cart_path.display()
        ));
    }

    for si in 0..cart.n_slots() {
        if !cart.slot_is_eligible(si, 0, 0, Some(&qf)) {
            continue;
        }
        let m = cart.slot_meta(si);
        let raw_txt = cart.slot_text(si);
        let (sr, clean_txt) = sanitize_text(raw_txt);
        if sr.blocked {
            quarantined += 1;
            continue;
        }
        let key = {
            let s = cart.slot_sym(si);
            if s.is_empty() {
                format!("slot_{}", si)
            } else {
                s.to_string()
            }
        };
        let scope = cart.slot_scope(si);
        let (ver, src) = cart.slot_provenance(si);

        if fmt == "jsonl" {
            let mut obj = serde_json::Map::new();
            obj.insert("key".into(), key.into());
            obj.insert("text".into(), clean_txt.into());
            obj.insert("alive".into(), 1.into());
            obj.insert("version".into(), (ver as i64).into());
            if !src.is_empty() {
                obj.insert("source_file".into(), src.into());
            }
            if !scope.is_empty() {
                obj.insert("scope_tags".into(), scope.into());
            }
            if m.valid_from_epoch > 0 {
                obj.insert("valid_from_epoch".into(), m.valid_from_epoch.into());
            }
            if m.valid_until_epoch > 0 {
                obj.insert("valid_until_epoch".into(), m.valid_until_epoch.into());
            }
            body.push_str(&serde_json::to_string(&serde_json::Value::Object(obj)).unwrap());
            body.push('\n');
        } else {
            body.push_str(&format!("- **`{}`** (v{}", key, ver));
            if !scope.is_empty() {
                body.push_str(&format!(", scope: `{}`", scope));
            }
            if m.valid_until_epoch > 0 {
                body.push_str(&format!(
                    ", until {}",
                    format_epoch_utc_iso(m.valid_until_epoch)
                ));
            }
            body.push_str(&format!("): {}\n", clean_txt));
        }
        exported += 1;
    }

    if let Some(op) = out_opt {
        if let Err(e) = write_atomic_durable(op, body.as_bytes()) {
            println!(
                "{}",
                serde_json::json!({"cmd":"export","ok":false,"error":e.to_string()})
            );
            return 1;
        }
        println!(
            "{}",
            serde_json::json!({
                "cmd": "export",
                "ok": true,
                "format": fmt,
                "out": op.display().to_string(),
                "exported": exported,
                "quarantined": quarantined,
                "wall_ms": now_ms() - t0,
            })
        );
    } else {
        print!("{}", body);
    }
    0
}

pub fn cmd_merge(
    left_path: &Path,
    right_path: &Path,
    out_opt: Option<&Path>,
    strategy: &str,
    json_mode: bool,
) -> i32 {
    let t0 = now_ms();
    if !matches!(strategy, "newer" | "left" | "right") {
        println!("{{\"cmd\":\"merge\",\"ok\":false,\"error\":\"invalid_strategy\"}}");
        return 2;
    }
    let Some(out_path) = out_opt else {
        println!("{{\"cmd\":\"merge\",\"ok\":false,\"error\":\"missing_out\"}}");
        return 2;
    };
    let lc = match Cartridge::load_file(left_path) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", serde_json::json!({"cmd":"merge","ok":false,"error":e}));
            return 1;
        }
    };
    let rc = match Cartridge::load_file(right_path) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", serde_json::json!({"cmd":"merge","ok":false,"error":e}));
            return 1;
        }
    };

    let extract = |c: &Cartridge| -> Vec<JsonlBlock> {
        let mut out = Vec::new();
        for si in 0..c.n_slots() {
            let m = c.slot_meta(si);
            if m.alive == 0 {
                continue;
            }
            let (sr, clean) = sanitize_text(c.slot_text(si));
            if sr.blocked {
                continue;
            }
            let sym = c.slot_sym(si);
            let key = if sym.is_empty() {
                format!("slot_{}", si)
            } else {
                sym.to_string()
            };
            let (ver, src) = c.slot_provenance(si);
            out.push(JsonlBlock {
                key,
                source_file: src.to_string(),
                text: clean,
                scope_tags: c.slot_scope(si).to_string(),
                valid_from_epoch: m.valid_from_epoch,
                valid_until_epoch: m.valid_until_epoch,
                created_epoch: m.reserved as i64,
                alive: true,
                version: ver as i32,
                ..Default::default()
            });
        }
        out
    };

    let l_blks = extract(&lc);
    let r_blks = extract(&rc);

    let mut merged: BTreeMap<String, JsonlBlock> = BTreeMap::new();
    for b in l_blks {
        merged.insert(b.key.clone(), b);
    }
    let mut from_right = 0usize;
    let mut locked_kept = 0usize;
    for rb in r_blks {
        match merged.get(&rb.key) {
            None => {
                merged.insert(rb.key.clone(), rb);
                from_right += 1;
            }
            Some(lb) => {
                let l_locked = lb.text.to_ascii_lowercase().contains("[locked:1]");
                if l_locked {
                    locked_kept += 1;
                    continue;
                }
                let take_right = match strategy {
                    "right" => true,
                    "left" => false,
                    _ => {
                        rb.version > lb.version
                            || (rb.version == lb.version && rb.created_epoch > lb.created_epoch)
                    }
                };
                if take_right {
                    merged.insert(rb.key.clone(), rb);
                    from_right += 1;
                }
            }
        }
    }

    let final_blocks: Vec<JsonlBlock> = merged.into_values().collect();
    let mut conflicts = 0usize;
    let mut seen_pairs: HashSet<(usize, usize)> = HashSet::new();
    let keys_t: Vec<(bool, &str, &str)> = final_blocks
        .iter()
        .map(|b| (b.alive, b.key.as_str(), b.text.as_str()))
        .collect();
    for (i, b) in final_blocks.iter().enumerate() {
        let hits = find_potential_conflicts(&keys_t, &b.key, &b.text, 5);
        for h in hits {
            let pair = if i < h.existing_idx {
                (i, h.existing_idx)
            } else {
                (h.existing_idx, i)
            };
            if seen_pairs.insert(pair) {
                conflicts += 1;
            }
        }
    }

    let tmp_jsonl = Path::new(&format!(
        "{}.merge_{}.jsonl.tmp",
        out_path.display(),
        std::process::id()
    ))
    .to_path_buf();
    if let Err(e) = save_jsonl_blocks(&tmp_jsonl, &final_blocks) {
        println!(
            "{}",
            serde_json::json!({"cmd":"merge","ok":false,"error":e.to_string()})
        );
        return 1;
    }
    let comp_res = compile_jsonl_internal(&tmp_jsonl, out_path, None, None, 0, true);
    let _ = std::fs::remove_file(&tmp_jsonl);
    match comp_res {
        Ok(st) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({
                        "cmd": "merge",
                        "ok": true,
                        "strategy": strategy,
                        "out": out_path.display().to_string(),
                        "merged_slots": st.active_slots,
                        "from_right": from_right,
                        "locked_preserved": locked_kept,
                        "potential_conflicts": conflicts,
                        "wall_ms": now_ms() - t0,
                    })
                );
            } else {
                println!(
                    "Merged {} + {} -> {} ({} slots, strategy={}, conflicts={}, {:.2} ms)",
                    left_path.display(),
                    right_path.display(),
                    out_path.display(),
                    st.active_slots,
                    strategy,
                    conflicts,
                    now_ms() - t0
                );
            }
            let _ = now_epoch();
            0
        }
        Err(e) => {
            println!("{}", serde_json::json!({"cmd":"merge","ok":false,"error":e}));
            1
        }
    }
}
