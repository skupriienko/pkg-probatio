//! Pure Safe Rust bounds-safe RFC 8878 Zstandard frame decompressor (zero external crates).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

use crate::json::{as_int, as_str, JsonVal};
use crate::sha256::{hex_decode, hex_encode};

pub const ZSTD_MAGIC_U32: u32 = 0xFD2F_B528;
pub const SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
pub const SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;

const BOMB_MIN_TRIGGER_BYTES: usize = 65_536;
const MAX_BLOCK_SIZE: usize = 131_072;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;
const MAX_ZSTD_WINDOW_FLOOR: u64 = 134_217_728;
const MAX_ZSTD_PREALLOC_BYTES: usize = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZstdError {
    Bomb(String),
    Format(String),
}

pub fn is_zstd_frame(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    magic == ZSTD_MAGIC_U32 || (SKIPPABLE_MAGIC_MIN..=SKIPPABLE_MAGIC_MAX).contains(&magic)
}

fn check_bounds(
    out_size: usize,
    comp_ref: usize,
    max_output_bytes: usize,
    max_ratio: usize,
) -> Result<(), ZstdError> {
    if out_size > max_output_bytes {
        return Err(ZstdError::Bomb("archive_expansion_limit_exceeded".to_string()));
    }
    if out_size >= BOMB_MIN_TRIGGER_BYTES {
        let limit = (max_ratio as u128).saturating_mul(comp_ref.max(1) as u128);
        if (out_size as u128) > limit {
            return Err(ZstdError::Bomb("archive_expansion_limit_exceeded".to_string()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// XXH64 (RFC 8878 Content Checksum)
// ---------------------------------------------------------------------------

const XXH_P1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_P3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_P4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_P5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn xxh_round(acc: u64, inp: u64) -> u64 {
    acc.wrapping_add(inp.wrapping_mul(XXH_P2))
        .rotate_left(31)
        .wrapping_mul(XXH_P1)
}

#[inline]
fn xxh_merge_round(acc: u64, val: u64) -> u64 {
    (acc ^ xxh_round(0, val))
        .wrapping_mul(XXH_P1)
        .wrapping_add(XXH_P4)
}

#[inline]
fn read_u64_le(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

#[inline]
fn read_u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

#[inline]
fn read_u16_le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    let n = data.len();
    let mut pos = 0usize;
    let mut h64 = if n >= 32 {
        let mut v1 = seed.wrapping_add(XXH_P1).wrapping_add(XXH_P2);
        let mut v2 = seed.wrapping_add(XXH_P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH_P1);
        let limit = n - 32;
        while pos <= limit {
            v1 = xxh_round(v1, read_u64_le(data, pos));
            v2 = xxh_round(v2, read_u64_le(data, pos + 8));
            v3 = xxh_round(v3, read_u64_le(data, pos + 16));
            v4 = xxh_round(v4, read_u64_le(data, pos + 24));
            pos += 32;
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = xxh_merge_round(h, v1);
        h = xxh_merge_round(h, v2);
        h = xxh_merge_round(h, v3);
        xxh_merge_round(h, v4)
    } else {
        seed.wrapping_add(XXH_P5)
    };

    h64 = h64.wrapping_add(n as u64);
    while pos + 8 <= n {
        let k1 = xxh_round(0, read_u64_le(data, pos));
        h64 ^= k1;
        h64 = h64
            .rotate_left(27)
            .wrapping_mul(XXH_P1)
            .wrapping_add(XXH_P4);
        pos += 8;
    }
    if pos + 4 <= n {
        let v32 = read_u32_le(data, pos) as u64;
        h64 ^= v32.wrapping_mul(XXH_P1);
        h64 = h64
            .rotate_left(23)
            .wrapping_mul(XXH_P2)
            .wrapping_add(XXH_P3);
        pos += 4;
    }
    while pos < n {
        h64 ^= (data[pos] as u64).wrapping_mul(XXH_P5);
        h64 = h64.rotate_left(11).wrapping_mul(XXH_P1);
        pos += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(XXH_P2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(XXH_P3);
    h64 ^= h64 >> 32;
    h64
}

// ---------------------------------------------------------------------------
// RFC 8878 Predefined Distributions & Baselines
// ---------------------------------------------------------------------------

const LL_TABLE: [(u32, u8); 36] = [
    (0, 0), (1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0),
    (11, 0), (12, 0), (13, 0), (14, 0), (15, 0), (16, 1), (18, 1), (20, 1), (22, 1), (24, 2),
    (28, 2), (32, 3), (40, 3), (48, 4), (64, 6), (128, 7), (256, 8), (512, 9), (1024, 10),
    (2048, 11), (4096, 12), (8192, 13), (16384, 14), (32768, 15), (65536, 16),
];

const ML_TABLE: [(u32, u8); 53] = [
    (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0), (11, 0), (12, 0), (13, 0),
    (14, 0), (15, 0), (16, 0), (17, 0), (18, 0), (19, 0), (20, 0), (21, 0), (22, 0), (23, 0),
    (24, 0), (25, 0), (26, 0), (27, 0), (28, 0), (29, 0), (30, 0), (31, 0), (32, 0), (33, 0),
    (34, 0), (35, 1), (37, 1), (39, 1), (41, 1), (43, 2), (47, 2), (51, 3), (59, 3), (67, 4),
    (83, 4), (99, 5), (131, 7), (259, 8), (515, 9), (1027, 10), (2051, 11), (4099, 12),
    (8195, 13), (16387, 14), (32771, 15), (65539, 16),
];

const PREDEF_LL_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];

const PREDEF_OF_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

const PREDEF_ML_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

#[derive(Clone)]
struct FseTable {
    accuracy_log: u32,
    symbol: Vec<u8>,
    num_bits: Vec<u8>,
    baseline: Vec<u16>,
}

#[derive(Clone)]
struct HufTable {
    max_bits: u32,
    /// Packed `((num_bits as u16) << 8) | (symbol as u16)` for single-fetch Huffman decoding.
    entries: Vec<u16>,
}

fn bit_length_u32(v: u32) -> u32 {
    32 - v.leading_zeros()
}

fn build_fse_table(probs: &[i16], accuracy_log: u32) -> Result<FseTable, ZstdError> {
    let table_size = 1usize << accuracy_log;
    let table_mask = table_size - 1;
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mut high_threshold = (table_size as isize) - 1;
    let mut table_sym = vec![0u8; table_size];
    let mut symbol_next = vec![0u32; probs.len()];

    for (sym, &prob) in probs.iter().enumerate() {
        if prob == -1 {
            if high_threshold < 0 {
                return Err(ZstdError::Format("FSE table overflow".to_string()));
            }
            table_sym[high_threshold as usize] = sym as u8;
            high_threshold -= 1;
            symbol_next[sym] = 1;
        } else if prob > 0 {
            symbol_next[sym] = prob as u32;
        }
    }

    let mut pos = 0usize;
    for (sym, &prob) in probs.iter().enumerate() {
        if prob > 0 {
            for _ in 0..(prob as usize) {
                table_sym[pos] = sym as u8;
                pos = (pos + step) & table_mask;
                while (pos as isize) > high_threshold {
                    pos = (pos + step) & table_mask;
                }
            }
        }
    }
    if pos != 0 {
        return Err(ZstdError::Format("FSE distribution incomplete".to_string()));
    }

    let mut num_bits = vec![0u8; table_size];
    let mut baseline = vec![0u16; table_size];
    for idx in 0..table_size {
        let sym = table_sym[idx] as usize;
        let next_state = symbol_next[sym];
        symbol_next[sym] = next_state + 1;
        let nb = accuracy_log - (bit_length_u32(next_state) - 1);
        num_bits[idx] = nb as u8;
        baseline[idx] = ((next_state << nb) - (table_size as u32)) as u16;
    }
    Ok(FseTable {
        accuracy_log,
        symbol: table_sym,
        num_bits,
        baseline,
    })
}

fn make_rle_fse_table(sym: u8) -> FseTable {
    FseTable {
        accuracy_log: 0,
        symbol: vec![sym],
        num_bits: vec![0],
        baseline: vec![0],
    }
}

// ---------------------------------------------------------------------------
// Bitstream Readers
// ---------------------------------------------------------------------------

struct FwdBitReader<'a> {
    buf: &'a [u8],
    start: usize,
    bit_pos: usize,
    total_bits: usize,
}

impl<'a> FwdBitReader<'a> {
    fn new(buf: &'a [u8], start: usize) -> Self {
        Self {
            buf,
            start,
            bit_pos: 0,
            total_bits: buf.len().saturating_sub(start) * 8,
        }
    }

    fn peek(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let byte_off = self.start + (self.bit_pos >> 3);
        let bit_off = self.bit_pos & 7;
        let avail = self.buf.len().saturating_sub(byte_off).min(4);
        let mut acc = 0u64;
        for i in 0..avail {
            acc |= (self.buf[byte_off + i] as u64) << (8 * i);
        }
        ((acc >> bit_off) & ((1u64 << n) - 1)) as u32
    }

    fn consume(&mut self, n: u32) -> Result<(), ZstdError> {
        self.bit_pos += n as usize;
        if self.bit_pos > self.total_bits {
            return Err(ZstdError::Format("truncated FSE table header".to_string()));
        }
        Ok(())
    }

    fn read(&mut self, n: u32) -> Result<u32, ZstdError> {
        let v = self.peek(n);
        self.consume(n)?;
        Ok(v)
    }

    fn bytes_consumed(&self) -> usize {
        (self.bit_pos + 7) >> 3
    }
}

struct BackBitReader<'a> {
    buf: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BackBitReader<'a> {
    fn new(buf: &'a [u8]) -> Result<Self, ZstdError> {
        let &last = buf
            .last()
            .ok_or_else(|| ZstdError::Format("empty backward bitstream".to_string()))?;
        if last == 0 {
            return Err(ZstdError::Format("missing bitstream sentinel bit".to_string()));
        }
        let sentinel = 7 - last.leading_zeros();
        let bit_buf = (last as u64) & ((1u64 << sentinel) - 1);
        Ok(Self {
            buf,
            byte_pos: buf.len() - 1,
            bit_buf,
            bit_cnt: sentinel,
        })
    }

    #[inline]
    fn bits_remaining(&self) -> usize {
        (self.byte_pos << 3) + (self.bit_cnt as usize)
    }

    #[inline]
    fn refill(&mut self, need: u32) {
        if self.bit_cnt == 0 {
            self.bit_buf = 0;
        } else if self.bit_cnt < 64 {
            self.bit_buf &= (1u64 << self.bit_cnt) - 1;
        }
        while self.bit_cnt < need && self.byte_pos >= 4 && self.bit_cnt <= 32 {
            self.byte_pos -= 4;
            let word = read_u32_le(self.buf, self.byte_pos) as u64;
            self.bit_buf = (self.bit_buf << 32) | word;
            self.bit_cnt += 32;
        }
        while self.bit_cnt < need && self.byte_pos > 0 && self.bit_cnt <= 56 {
            self.byte_pos -= 1;
            self.bit_buf = (self.bit_buf << 8) | (self.buf[self.byte_pos] as u64);
            self.bit_cnt += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, ZstdError> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_cnt < n {
            self.refill(n);
            if self.bit_cnt < n {
                return Err(ZstdError::Format("backward bitstream underflow".to_string()));
            }
        }
        self.bit_cnt -= n;
        Ok(((self.bit_buf >> self.bit_cnt) & ((1u64 << n) - 1)) as u32)
    }

    #[inline]
    fn peek_padded(&mut self, n: u32) -> usize {
        if self.bit_cnt < n && self.byte_pos > 0 {
            self.refill(n);
        }
        let mask = (1u64 << n) - 1;
        if self.bit_cnt >= n {
            ((self.bit_buf >> (self.bit_cnt - n)) & mask) as usize
        } else {
            let valid = if self.bit_cnt == 0 {
                0u64
            } else {
                self.bit_buf & ((1u64 << self.bit_cnt) - 1)
            };
            ((valid << (n - self.bit_cnt)) & mask) as usize
        }
    }

    #[inline]
    fn consume(&mut self, n: u32) -> Result<(), ZstdError> {
        if n > self.bit_cnt {
            return Err(ZstdError::Format("Huffman bitstream underflow".to_string()));
        }
        self.bit_cnt -= n;
        Ok(())
    }
}

fn read_fse_table(
    buf: &[u8],
    start: usize,
    max_sym: usize,
    max_al: u32,
) -> Result<(FseTable, usize), ZstdError> {
    let mut br = FwdBitReader::new(buf, start);
    let accuracy_log = br.read(4)? + 5;
    if accuracy_log > max_al {
        return Err(ZstdError::Format("FSE accuracy_log out of bounds".to_string()));
    }
    let mut remaining: i32 = (1 << accuracy_log) + 1;
    let mut threshold: i32 = 1 << accuracy_log;
    let mut nb_bits: u32 = accuracy_log + 1;
    let mut probs = vec![0i16; max_sym + 1];
    let mut sym = 0usize;
    let mut previous0 = false;

    while remaining > 1 && sym <= max_sym {
        if previous0 {
            loop {
                let rep = br.read(2)? as usize;
                sym += rep;
                if rep < 3 {
                    break;
                }
            }
            if sym > max_sym {
                return Err(ZstdError::Format("FSE zero-run exceeds max_sym".to_string()));
            }
        }
        let max_val = (2 * threshold - 1 - remaining) as u32;
        let low_mask = (threshold - 1) as u32;
        let peeked = br.peek(nb_bits);
        let raw_count: i32 = if (peeked & low_mask) < max_val {
            br.consume(nb_bits - 1)?;
            (peeked & low_mask) as i32
        } else {
            let mut rc = peeked & ((2 * threshold - 1) as u32);
            if (rc as i32) >= threshold {
                rc -= max_val;
            }
            br.consume(nb_bits)?;
            rc as i32
        };

        let count = raw_count - 1;
        remaining -= count.abs();
        if remaining < 1 {
            return Err(ZstdError::Format("FSE normalized counts overflow".to_string()));
        }
        probs[sym] = count as i16;
        sym += 1;
        previous0 = count == 0;
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }

    if remaining != 1 {
        return Err(ZstdError::Format("FSE normalized counts incomplete".to_string()));
    }
    let table = build_fse_table(&probs[..sym], accuracy_log)?;
    Ok((table, br.bytes_consumed()))
}

// ---------------------------------------------------------------------------
// Huffman Tree & Stream Decoder
// ---------------------------------------------------------------------------

fn build_huf_table(weights: &[u8]) -> Result<HufTable, ZstdError> {
    if weights.is_empty() || weights.len() > 255 {
        return Err(ZstdError::Format("invalid Huffman weight count".to_string()));
    }
    let mut weight_sum = 0u32;
    for &w in weights {
        if w > 11 {
            return Err(ZstdError::Format("Huffman weight > 11".to_string()));
        }
        if w > 0 {
            weight_sum += 1u32 << (w - 1);
        }
    }
    if weight_sum == 0 {
        return Err(ZstdError::Format("empty Huffman weight sum".to_string()));
    }
    let max_bits = bit_length_u32(weight_sum);
    if max_bits > 11 {
        return Err(ZstdError::Format("Huffman max_bits > 11".to_string()));
    }
    let leftover = (1u32 << max_bits) - weight_sum;
    if leftover == 0 || (leftover & (leftover - 1)) != 0 {
        return Err(ZstdError::Format("Huffman leftover not power of 2".to_string()));
    }
    let last_weight = bit_length_u32(leftover) as u8;
    let mut full_weights = Vec::with_capacity(weights.len() + 1);
    full_weights.extend_from_slice(weights);
    full_weights.push(last_weight);

    let table_size = 1usize << max_bits;
    let mut entries = vec![0u16; table_size];
    let mut idx = 0usize;
    for w in 1..=(max_bits as u8) {
        let width = 1usize << (w - 1);
        let nb = (max_bits as u8) + 1 - w;
        for (sym, &sw) in full_weights.iter().enumerate() {
            if sw == w {
                let end = idx + width;
                if end > table_size {
                    return Err(ZstdError::Format("Huffman table overflow".to_string()));
                }
                let packed = ((nb as u16) << 8) | (sym as u16);
                for slot in &mut entries[idx..end] {
                    *slot = packed;
                }
                idx = end;
            }
        }
    }
    if idx != table_size {
        return Err(ZstdError::Format("incomplete Huffman table".to_string()));
    }
    Ok(HufTable { max_bits, entries })
}

fn decode_fse_weights(wdata: &[u8]) -> Result<Vec<u8>, ZstdError> {
    if wdata.is_empty() {
        return Err(ZstdError::Format("empty FSE Huffman weights".to_string()));
    }
    let (table, hdr_len) = read_fse_table(wdata, 0, 12, 6)?;
    let stream = wdata
        .get(hdr_len..)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ZstdError::Format("missing FSE weight stream".to_string()))?;
    let mut br = BackBitReader::new(stream)?;
    let mut s1 = br.read_bits(table.accuracy_log)? as usize;
    let mut s2 = br.read_bits(table.accuracy_log)? as usize;
    let mut weights = Vec::with_capacity(64);

    loop {
        weights.push(table.symbol[s1]);
        let nb1 = table.num_bits[s1] as u32;
        if br.bits_remaining() < (nb1 as usize) {
            weights.push(table.symbol[s2]);
            break;
        }
        s1 = (table.baseline[s1] as usize) + (br.read_bits(nb1)? as usize);
        if weights.len() > 255 {
            return Err(ZstdError::Format("too many Huffman weights".to_string()));
        }

        weights.push(table.symbol[s2]);
        let nb2 = table.num_bits[s2] as u32;
        if br.bits_remaining() < (nb2 as usize) {
            weights.push(table.symbol[s1]);
            break;
        }
        s2 = (table.baseline[s2] as usize) + (br.read_bits(nb2)? as usize);
        if weights.len() > 255 {
            return Err(ZstdError::Format("too many Huffman weights".to_string()));
        }
    }
    Ok(weights)
}

fn read_huf_tree(buf: &[u8]) -> Result<(HufTable, usize), ZstdError> {
    let &hbyte = buf
        .first()
        .ok_or_else(|| ZstdError::Format("empty Huffman tree".to_string()))?;
    if hbyte >= 128 {
        let num_weights = (hbyte - 127) as usize;
        let nbytes = (num_weights + 1) >> 1;
        if 1 + nbytes > buf.len() {
            return Err(ZstdError::Format("truncated direct Huffman weights".to_string()));
        }
        let mut weights = Vec::with_capacity(num_weights);
        for i in 0..nbytes {
            let b = buf[1 + i];
            weights.push(b >> 4);
            if weights.len() < num_weights {
                weights.push(b & 0x0F);
            }
        }
        Ok((build_huf_table(&weights)?, 1 + nbytes))
    } else {
        let comp_sz = hbyte as usize;
        if 1 + comp_sz > buf.len() {
            return Err(ZstdError::Format("truncated FSE Huffman weights".to_string()));
        }
        let weights = decode_fse_weights(&buf[1..1 + comp_sz])?;
        Ok((build_huf_table(&weights)?, 1 + comp_sz))
    }
}

fn decode_huf_stream(
    stream: &[u8],
    table: &HufTable,
    expected_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), ZstdError> {
    if expected_len == 0 {
        return Ok(());
    }
    let mut br = BackBitReader::new(stream)?;
    let max_bits = table.max_bits;
    let entries = &table.entries;
    out.reserve(expected_len.min(MAX_ZSTD_PREALLOC_BYTES));
    for _ in 0..expected_len {
        let peek = br.peek_padded(max_bits);
        let packed = entries[peek];
        br.consume((packed >> 8) as u32)?;
        out.push((packed & 0xFF) as u8);
    }
    if br.bits_remaining() != 0 {
        return Err(ZstdError::Format("trailing bits in Huffman stream".to_string()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Frame, Block & Sequence Decoding
// ---------------------------------------------------------------------------

struct FrameState {
    window_size: u64,
    frame_start: usize,
    rep_offsets: [usize; 3],
    huf_table: Option<HufTable>,
    ll_table: Option<FseTable>,
    of_table: Option<FseTable>,
    ml_table: Option<FseTable>,
    predef_ll: FseTable,
    predef_of: FseTable,
    predef_ml: FseTable,
}

fn decode_literals_section(bdata: &[u8], state: &mut FrameState) -> Result<(Vec<u8>, usize), ZstdError> {
    let &lh0 = bdata
        .first()
        .ok_or_else(|| ZstdError::Format("empty compressed block".to_string()))?;
    let lit_type = lh0 & 3;
    let size_fmt = (lh0 >> 2) & 3;

    if lit_type <= 1 {
        let (regen_size, bp) = match size_fmt {
            0 | 2 => ((lh0 >> 3) as usize, 1usize),
            1 => {
                if bdata.len() < 2 {
                    return Err(ZstdError::Format("truncated raw/rle literals header".to_string()));
                }
                (((lh0 >> 4) as usize) | ((bdata[1] as usize) << 4), 2)
            }
            _ => {
                if bdata.len() < 3 {
                    return Err(ZstdError::Format("truncated raw/rle literals header".to_string()));
                }
                (
                    ((lh0 >> 4) as usize)
                        | ((bdata[1] as usize) << 4)
                        | ((bdata[2] as usize) << 12),
                    3,
                )
            }
        };
        if regen_size > MAX_BLOCK_SIZE {
            return Err(ZstdError::Format("literals exceed 128 KiB".to_string()));
        }
        if lit_type == 0 {
            let slice = bdata
                .get(bp..bp + regen_size)
                .ok_or_else(|| ZstdError::Format("truncated raw literals".to_string()))?;
            return Ok((slice.to_vec(), bp + regen_size));
        }
        let &byte_val = bdata
            .get(bp)
            .ok_or_else(|| ZstdError::Format("truncated RLE literal byte".to_string()))?;
        return Ok((vec![byte_val; regen_size], bp + 1));
    }

    let (regen_size, comp_size, num_streams, bp) = match size_fmt {
        0 | 1 => {
            if bdata.len() < 3 {
                return Err(ZstdError::Format("truncated Huffman literals header".to_string()));
            }
            let val = (bdata[0] as u32) | ((bdata[1] as u32) << 8) | ((bdata[2] as u32) << 16);
            (
                ((val >> 4) & 0x3FF) as usize,
                ((val >> 14) & 0x3FF) as usize,
                if size_fmt == 0 { 1usize } else { 4usize },
                3usize,
            )
        }
        2 => {
            if bdata.len() < 4 {
                return Err(ZstdError::Format("truncated Huffman literals header".to_string()));
            }
            let val = read_u32_le(bdata, 0);
            (
                ((val >> 4) & 0x3FFF) as usize,
                ((val >> 18) & 0x3FFF) as usize,
                4usize,
                4usize,
            )
        }
        _ => {
            if bdata.len() < 5 {
                return Err(ZstdError::Format("truncated Huffman literals header".to_string()));
            }
            let val = (read_u32_le(bdata, 0) as u64) | ((bdata[4] as u64) << 32);
            (
                ((val >> 4) & 0x3FFFF) as usize,
                ((val >> 22) & 0x3FFFF) as usize,
                4usize,
                5usize,
            )
        }
    };

    if regen_size > MAX_BLOCK_SIZE || bp + comp_size > bdata.len() {
        return Err(ZstdError::Format("Huffman literals size out of bounds".to_string()));
    }
    let payload = &bdata[bp..bp + comp_size];
    let streams_data = if lit_type == 2 {
        let (table, tree_len) = read_huf_tree(payload)?;
        state.huf_table = Some(table);
        &payload[tree_len..]
    } else {
        if state.huf_table.is_none() {
            return Err(ZstdError::Format("treeless literals without Huffman table".to_string()));
        }
        payload
    };
    let Some(table) = state.huf_table.as_ref() else {
        return Err(ZstdError::Format("missing Huffman table".to_string()));
    };

    let mut lits = Vec::with_capacity(regen_size.min(MAX_ZSTD_PREALLOC_BYTES));
    if num_streams == 1 {
        decode_huf_stream(streams_data, table, regen_size, &mut lits)?;
        return Ok((lits, bp + comp_size));
    }

    if streams_data.len() < 6 {
        return Err(ZstdError::Format("truncated 4-stream jump table".to_string()));
    }
    let s1 = read_u16_le(streams_data, 0) as usize;
    let s2 = read_u16_le(streams_data, 2) as usize;
    let s3 = read_u16_le(streams_data, 4) as usize;
    let p1 = 6usize;
    let p2 = p1.saturating_add(s1);
    let p3 = p2.saturating_add(s2);
    let p4 = p3.saturating_add(s3);
    if p4 > streams_data.len() {
        return Err(ZstdError::Format("invalid 4-stream jump table sizes".to_string()));
    }
    let each = regen_size.div_ceil(4);
    if regen_size < 3 * each {
        return Err(ZstdError::Format("invalid 4-stream regenerated size".to_string()));
    }
    let last_len = regen_size - 3 * each;
    decode_huf_stream(&streams_data[p1..p2], table, each, &mut lits)?;
    decode_huf_stream(&streams_data[p2..p3], table, each, &mut lits)?;
    decode_huf_stream(&streams_data[p3..p4], table, each, &mut lits)?;
    decode_huf_stream(&streams_data[p4..], table, last_len, &mut lits)?;
    Ok((lits, bp + comp_size))
}

fn select_seq_table(
    mode: u8,
    bdata: &[u8],
    bp: usize,
    predef: &FseTable,
    prev: Option<&FseTable>,
    max_sym: usize,
    max_al: u32,
) -> Result<(FseTable, usize), ZstdError> {
    match mode {
        0 => Ok((predef.clone(), bp)),
        1 => {
            let &sym = bdata
                .get(bp)
                .ok_or_else(|| ZstdError::Format("truncated RLE seq symbol".to_string()))?;
            if (sym as usize) > max_sym {
                return Err(ZstdError::Format("RLE seq symbol out of range".to_string()));
            }
            Ok((make_rle_fse_table(sym), bp + 1))
        }
        2 => {
            let (t, consumed) = read_fse_table(bdata, bp, max_sym, max_al)?;
            Ok((t, bp + consumed))
        }
        _ => match prev {
            Some(t) => Ok((t.clone(), bp)),
            None => Err(ZstdError::Format("repeat seq table without prior table".to_string())),
        },
    }
}

#[inline]
fn resolve_repeat_offset(offset_value: u64, lit_len: usize, rep: &mut [usize; 3]) -> Result<usize, ZstdError> {
    if offset_value > 3 {
        let actual = usize::try_from(offset_value - 3)
            .map_err(|_| ZstdError::Format("offset overflow".to_string()))?;
        rep[2] = rep[1];
        rep[1] = rep[0];
        rep[0] = actual;
        return Ok(actual);
    }
    if lit_len == 0 {
        return match offset_value {
            1 => {
                rep.swap(1, 0);
                Ok(rep[0])
            }
            2 => {
                let actual = rep[2];
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = actual;
                Ok(actual)
            }
            _ => {
                let actual = rep[0].saturating_sub(1);
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = actual;
                Ok(actual)
            }
        };
    }
    match offset_value {
        1 => Ok(rep[0]),
        2 => {
            rep.swap(1, 0);
            Ok(rep[0])
        }
        _ => {
            let actual = rep[2];
            rep[2] = rep[1];
            rep[1] = rep[0];
            rep[0] = actual;
            Ok(actual)
        }
    }
}

#[inline]
fn copy_match(out: &mut Vec<u8>, offset: usize, match_len: usize) {
    if offset >= match_len {
        let start = out.len() - offset;
        out.extend_from_within(start..start + match_len);
    } else if offset == 1 {
        let b = out[out.len() - 1];
        out.resize(out.len() + match_len, b);
    } else {
        let mut rem = match_len;
        let mut copied = offset;
        while rem > 0 {
            let step = rem.min(copied);
            let src = out.len() - copied;
            out.extend_from_within(src..src + step);
            rem -= step;
            copied += step;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_compressed_block(
    bdata: &[u8],
    state: &mut FrameState,
    out: &mut Vec<u8>,
    comp_ref: usize,
    max_output_bytes: usize,
    max_ratio: usize,
) -> Result<(), ZstdError> {
    let block_start = out.len();
    let (literals, mut bp) = decode_literals_section(bdata, state)?;
    let &b0 = bdata
        .get(bp)
        .ok_or_else(|| ZstdError::Format("missing sequences header".to_string()))?;
    bp += 1;
    let num_seq = if b0 == 0 {
        0usize
    } else if b0 < 128 {
        b0 as usize
    } else if b0 < 255 {
        let &b1 = bdata
            .get(bp)
            .ok_or_else(|| ZstdError::Format("truncated sequence count".to_string()))?;
        bp += 1;
        (((b0 - 128) as usize) << 8) + (b1 as usize)
    } else {
        if bp + 2 > bdata.len() {
            return Err(ZstdError::Format("truncated sequence count".to_string()));
        }
        let v = (read_u16_le(bdata, bp) as usize) + 0x7F00;
        bp += 2;
        v
    };

    if num_seq == 0 {
        if bp != bdata.len() {
            return Err(ZstdError::Format("trailing bytes after 0-sequence block".to_string()));
        }
        check_bounds(out.len().saturating_add(literals.len()), comp_ref, max_output_bytes, max_ratio)?;
        out.extend_from_slice(&literals);
        return Ok(());
    }

    let &modes = bdata
        .get(bp)
        .ok_or_else(|| ZstdError::Format("missing sequence modes".to_string()))?;
    bp += 1;
    if (modes & 3) != 0 {
        return Err(ZstdError::Format("non-zero reserved sequence mode bits".to_string()));
    }
    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    let (ll_tbl, next_bp) =
        select_seq_table(ll_mode, bdata, bp, &state.predef_ll, state.ll_table.as_ref(), 35, 9)?;
    let (of_tbl, next_bp) = select_seq_table(
        of_mode,
        bdata,
        next_bp,
        &state.predef_of,
        state.of_table.as_ref(),
        31,
        8,
    )?;
    let (ml_tbl, next_bp) = select_seq_table(
        ml_mode,
        bdata,
        next_bp,
        &state.predef_ml,
        state.ml_table.as_ref(),
        52,
        9,
    )?;
    bp = next_bp;

    let mut br = BackBitReader::new(&bdata[bp..])?;
    let mut ll_st = br.read_bits(ll_tbl.accuracy_log)? as usize;
    let mut of_st = br.read_bits(of_tbl.accuracy_log)? as usize;
    let mut ml_st = br.read_bits(ml_tbl.accuracy_log)? as usize;

    let mut lit_pos = 0usize;
    let lit_total = literals.len();
    let frame_start = state.frame_start;
    let win_size = state.window_size;

    for seq_idx in 0..num_seq {
        let ll_code = ll_tbl.symbol[ll_st] as usize;
        let of_code = of_tbl.symbol[of_st] as usize;
        let ml_code = ml_tbl.symbol[ml_st] as usize;
        if ll_code > 35 || of_code > 31 || ml_code > 52 {
            return Err(ZstdError::Format("sequence code out of range".to_string()));
        }

        // RFC 8878 Section 3.1.1.3.2.1.2: Offset, Match_Length, Literals_Length
        let of_val = (1u64 << of_code) + (br.read_bits(of_code as u32)? as u64);
        let (ml_base, ml_nb) = ML_TABLE[ml_code];
        let match_len = (ml_base as usize) + (br.read_bits(ml_nb as u32)? as usize);
        let (ll_base, ll_nb) = LL_TABLE[ll_code];
        let lit_len = (ll_base as usize) + (br.read_bits(ll_nb as u32)? as usize);

        if seq_idx + 1 < num_seq {
            ll_st = (ll_tbl.baseline[ll_st] as usize)
                + (br.read_bits(ll_tbl.num_bits[ll_st] as u32)? as usize);
            ml_st = (ml_tbl.baseline[ml_st] as usize)
                + (br.read_bits(ml_tbl.num_bits[ml_st] as u32)? as usize);
            of_st = (of_tbl.baseline[of_st] as usize)
                + (br.read_bits(of_tbl.num_bits[of_st] as u32)? as usize);
        }

        if lit_pos.saturating_add(lit_len) > lit_total {
            return Err(ZstdError::Format("sequence literal length overflow".to_string()));
        }
        let add_len = lit_len.saturating_add(match_len);
        if (out.len() - block_start).saturating_add(add_len) > MAX_BLOCK_SIZE {
            return Err(ZstdError::Format("regenerated block exceeds 128 KiB".to_string()));
        }
        check_bounds(out.len().saturating_add(add_len), comp_ref, max_output_bytes, max_ratio)?;

        if lit_len > 0 {
            out.extend_from_slice(&literals[lit_pos..lit_pos + lit_len]);
            lit_pos += lit_len;
        }
        let actual_offset = resolve_repeat_offset(of_val, lit_len, &mut state.rep_offsets)?;
        let avail_hist = out.len() - frame_start;
        if actual_offset < 1 || actual_offset > avail_hist || (actual_offset as u64) > win_size {
            return Err(ZstdError::Format("sequence match offset out of bounds".to_string()));
        }
        if match_len > 0 {
            copy_match(out, actual_offset, match_len);
        }
    }

    if br.bits_remaining() != 0 {
        return Err(ZstdError::Format("trailing bits in sequences bitstream".to_string()));
    }

    let tail_len = lit_total - lit_pos;
    if tail_len > 0 {
        if (out.len() - block_start).saturating_add(tail_len) > MAX_BLOCK_SIZE {
            return Err(ZstdError::Format("regenerated block tail exceeds 128 KiB".to_string()));
        }
        check_bounds(out.len().saturating_add(tail_len), comp_ref, max_output_bytes, max_ratio)?;
        out.extend_from_slice(&literals[lit_pos..]);
    }

    state.ll_table = Some(ll_tbl);
    state.of_table = Some(of_tbl);
    state.ml_table = Some(ml_tbl);
    Ok(())
}

fn decode_frame_header(data: &[u8], mut pos: usize) -> Result<(usize, u64, Option<u64>, bool), ZstdError> {
    let &fhd = data
        .get(pos)
        .ok_or_else(|| ZstdError::Format("truncated frame header descriptor".to_string()))?;
    pos += 1;
    let fcs_flag = (fhd >> 6) & 3;
    let single_segment = ((fhd >> 5) & 1) != 0;
    if ((fhd >> 3) & 1) != 0 {
        return Err(ZstdError::Format("non-zero reserved bit in FHD".to_string()));
    }
    let has_checksum = ((fhd >> 2) & 1) != 0;
    let dict_id_flag = (fhd & 3) as usize;

    let mut window_size = 0u64;
    if !single_segment {
        let &wd = data
            .get(pos)
            .ok_or_else(|| ZstdError::Format("truncated window descriptor".to_string()))?;
        pos += 1;
        let exponent = (wd >> 3) as u32;
        let mantissa = (wd & 7) as u64;
        let window_base = 1u64 << (10 + exponent);
        window_size = window_base + (window_base >> 3) * mantissa;
    }

    let dict_bytes = [0usize, 1, 2, 4][dict_id_flag];
    if pos + dict_bytes > data.len() {
        return Err(ZstdError::Format("truncated dictionary id".to_string()));
    }
    if dict_bytes > 0 {
        let mut dict_id = 0u32;
        for i in 0..dict_bytes {
            dict_id |= (data[pos + i] as u32) << (8 * i);
        }
        pos += dict_bytes;
        if dict_id != 0 {
            return Err(ZstdError::Format("external zstd dictionaries unsupported".to_string()));
        }
    }

    let fcs: Option<u64> = match fcs_flag {
        0 => {
            if single_segment {
                let &b = data
                    .get(pos)
                    .ok_or_else(|| ZstdError::Format("truncated 1-byte FCS".to_string()))?;
                pos += 1;
                Some(b as u64)
            } else {
                None
            }
        }
        1 => {
            if pos + 2 > data.len() {
                return Err(ZstdError::Format("truncated 2-byte FCS".to_string()));
            }
            let v = (read_u16_le(data, pos) as u64) + 256;
            pos += 2;
            Some(v)
        }
        2 => {
            if pos + 4 > data.len() {
                return Err(ZstdError::Format("truncated 4-byte FCS".to_string()));
            }
            let v = read_u32_le(data, pos) as u64;
            pos += 4;
            Some(v)
        }
        _ => {
            if pos + 8 > data.len() {
                return Err(ZstdError::Format("truncated 8-byte FCS".to_string()));
            }
            let v = read_u64_le(data, pos);
            pos += 8;
            Some(v)
        }
    };

    if single_segment {
        window_size = fcs.unwrap_or(0);
    }
    Ok((pos, window_size, fcs, has_checksum))
}

pub fn decompress_zstd(
    data: &[u8],
    max_output_bytes: usize,
    max_ratio: usize,
    compressed_ref: Option<usize>,
) -> Result<Vec<u8>, ZstdError> {
    if data.is_empty() {
        return Err(ZstdError::Format("empty zstd stream".to_string()));
    }
    let comp_ref = compressed_ref.unwrap_or(data.len()).max(1);
    let predef_ll = build_fse_table(&PREDEF_LL_DIST, 6)?;
    let predef_of = build_fse_table(&PREDEF_OF_DIST, 5)?;
    let predef_ml = build_fse_table(&PREDEF_ML_DIST, 6)?;

    let mut out = Vec::new();
    let mut pos = 0usize;
    let total_len = data.len();

    while pos < total_len {
        if pos + 4 > total_len {
            return Err(ZstdError::Format("truncated zstd frame magic".to_string()));
        }
        let magic = read_u32_le(data, pos);
        pos += 4;

        if (SKIPPABLE_MAGIC_MIN..=SKIPPABLE_MAGIC_MAX).contains(&magic) {
            if pos + 4 > total_len {
                return Err(ZstdError::Format("truncated skippable frame size".to_string()));
            }
            let skip_sz = read_u32_le(data, pos) as usize;
            pos += 4;
            if pos.saturating_add(skip_sz) > total_len {
                return Err(ZstdError::Format("truncated skippable frame payload".to_string()));
            }
            pos += skip_sz;
            continue;
        }
        if magic != ZSTD_MAGIC_U32 {
            return Err(ZstdError::Format(format!("invalid zstd magic: 0x{magic:08x}")));
        }

        let (next_pos, window_size, fcs, has_checksum) = decode_frame_header(data, pos)?;
        pos = next_pos;
        let max_window = (max_output_bytes as u64).max(MAX_ZSTD_WINDOW_FLOOR);
        if window_size > max_window {
            return Err(ZstdError::Bomb("archive_expansion_limit_exceeded".to_string()));
        }
        if let Some(fcs_val) = fcs {
            if fcs_val > (max_output_bytes as u64) {
                return Err(ZstdError::Bomb("archive_expansion_limit_exceeded".to_string()));
            }
            let fcs_usize = usize::try_from(fcs_val)
                .map_err(|_| ZstdError::Bomb("archive_expansion_limit_exceeded".to_string()))?;
            check_bounds(
                out.len().saturating_add(fcs_usize),
                comp_ref,
                max_output_bytes,
                max_ratio,
            )?;
            out.reserve(fcs_usize.min(MAX_ZSTD_PREALLOC_BYTES));
        }

        let frame_start = out.len();
        let mut state = FrameState {
            window_size,
            frame_start,
            rep_offsets: [1, 4, 8],
            huf_table: None,
            ll_table: None,
            of_table: None,
            ml_table: None,
            predef_ll: predef_ll.clone(),
            predef_of: predef_of.clone(),
            predef_ml: predef_ml.clone(),
        };

        loop {
            if pos + 3 > total_len {
                return Err(ZstdError::Format("truncated block header".to_string()));
            }
            let bh = (data[pos] as usize)
                | ((data[pos + 1] as usize) << 8)
                | ((data[pos + 2] as usize) << 16);
            pos += 3;
            let last_block = (bh & 1) != 0;
            let block_type = (bh >> 1) & 3;
            let block_size = bh >> 3;

            match block_type {
                0 => {
                    if block_size > MAX_BLOCK_SIZE || pos + block_size > total_len {
                        return Err(ZstdError::Format("invalid raw block size".to_string()));
                    }
                    check_bounds(
                        out.len().saturating_add(block_size),
                        comp_ref,
                        max_output_bytes,
                        max_ratio,
                    )?;
                    out.extend_from_slice(&data[pos..pos + block_size]);
                    pos += block_size;
                }
                1 => {
                    if block_size > MAX_BLOCK_SIZE || pos >= total_len {
                        return Err(ZstdError::Format("invalid RLE block".to_string()));
                    }
                    check_bounds(
                        out.len().saturating_add(block_size),
                        comp_ref,
                        max_output_bytes,
                        max_ratio,
                    )?;
                    out.resize(out.len() + block_size, data[pos]);
                    pos += 1;
                }
                2 => {
                    if block_size > MAX_BLOCK_SIZE || pos + block_size > total_len {
                        return Err(ZstdError::Format("invalid compressed block size".to_string()));
                    }
                    decode_compressed_block(
                        &data[pos..pos + block_size],
                        &mut state,
                        &mut out,
                        comp_ref,
                        max_output_bytes,
                        max_ratio,
                    )?;
                    pos += block_size;
                }
                _ => return Err(ZstdError::Format("reserved block type 3".to_string())),
            }

            if last_block {
                break;
            }
        }

        if let Some(fcs_val) = fcs {
            if ((out.len() - frame_start) as u64) != fcs_val {
                return Err(ZstdError::Format("zstd frame content size mismatch".to_string()));
            }
        }
        if has_checksum {
            if pos + 4 > total_len {
                return Err(ZstdError::Format("truncated zstd content checksum".to_string()));
            }
            let expected = read_u32_le(data, pos);
            pos += 4;
            let actual = (xxh64(&out[frame_start..], 0) & 0xFFFF_FFFF) as u32;
            if actual != expected {
                return Err(ZstdError::Format("zstd content checksum mismatch".to_string()));
            }
        }
    }

    Ok(out)
}

fn validate_ephemeral_zstd_path(raw_path: &str, expected_prefix: &str) -> Result<(), &'static str> {
    let p = Path::new(raw_path);
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("ZSTD_FORMAT: invalid path traversal");
    }
    let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
        return Err("ZSTD_FORMAT: invalid filename");
    };
    if !name.starts_with(expected_prefix) {
        return Err("ZSTD_FORMAT: unauthorized temp path");
    }
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return Err("ZSTD_FORMAT: unable to stat temp path");
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("ZSTD_FORMAT: temp path must be a regular non-symlink file");
    }
    #[cfg(unix)]
    if (meta.permissions().mode() & 0o077) != 0 {
        return Err("ZSTD_FORMAT: temp path must be 0600");
    }
    Ok(())
}

/// JSON stdio worker handler for `"cmd": "decompress_zstd"`.
pub fn handle_decompress_zstd(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let max_out = as_int(obj, "max_output_bytes", 536_870_912)
        .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
    let max_ratio = as_int(obj, "max_ratio", 32).max(1) as usize;
    let comp_ref_raw = as_int(obj, "compressed_ref", -1);
    let comp_ref = if comp_ref_raw >= 0 {
        Some(comp_ref_raw as usize)
    } else {
        None
    };

    let input_path = as_str(obj, "input_path");
    let output_path = as_str(obj, "output_path");
    let raw_bytes = if !input_path.is_empty() {
        if let Err(msg) = validate_ephemeral_zstd_path(input_path, "probatio_zstd_in_") {
            return make_zstd_err(msg, false);
        }
        let Ok(file) = File::open(input_path) else {
            return make_zstd_err("ZSTD_FORMAT: unable to open input_path", false);
        };
        if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return make_zstd_err("ZSTD_FORMAT: input_path is not a regular file", false);
        }
        let mut buf = Vec::new();
        if file
            .take((max_out as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            return make_zstd_err("ZSTD_FORMAT: unable to read input_path", false);
        }
        buf
    } else {
        match hex_decode(as_str(obj, "data_hex")) {
            Ok(b) => b,
            Err(_) => return make_zstd_err("ZSTD_FORMAT: invalid data_hex", false),
        }
    };

    if !output_path.is_empty() {
        if let Err(msg) = validate_ephemeral_zstd_path(output_path, "probatio_zstd_out_") {
            return make_zstd_err(msg, false);
        }
    }

    match decompress_zstd(&raw_bytes, max_out, max_ratio, comp_ref) {
        Ok(plain) => {
            let mut res = BTreeMap::new();
            res.insert("ok".to_string(), JsonVal::Bool(true));
            res.insert("output_bytes".to_string(), JsonVal::Int(plain.len() as i64));
            if !output_path.is_empty() {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(output_path)
                    .and_then(|mut f| f.write_all(&plain))
                {
                    Ok(()) => {}
                    Err(_) => return make_zstd_err("ZSTD_FORMAT: unable to write output_path", false),
                }
            } else {
                res.insert("data_hex".to_string(), JsonVal::Str(hex_encode(&plain)));
            }
            JsonVal::Obj(res)
        }
        Err(ZstdError::Bomb(msg)) => make_zstd_err(&format!("ZSTD_BOMB: {msg}"), true),
        Err(ZstdError::Format(msg)) => make_zstd_err(&format!("ZSTD_FORMAT: {msg}"), false),
    }
}

fn make_zstd_err(msg: &str, is_bomb: bool) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonVal::Bool(false));
    m.insert("error".to_string(), JsonVal::Str(msg.to_string()));
    if is_bomb {
        m.insert("bomb".to_string(), JsonVal::Bool(true));
    }
    JsonVal::Obj(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zstd_raw_rle_skippable_and_xxh64() {
        // Construct RFC 8878 skippable frame + raw block with XXH64 checksum
        let msg = b"pure-safe-rust-zstd-rfc8878";
        let mut frame = Vec::new();
        // Skippable frame
        frame.extend_from_slice(&0x184D_2A52u32.to_le_bytes());
        frame.extend_from_slice(&4u32.to_le_bytes());
        frame.extend_from_slice(b"SKIP");
        // Zstd frame: magic + FHD (single_segment=1, checksum=1 => 0x24) + 1-byte FCS
        frame.extend_from_slice(&ZSTD_MAGIC_U32.to_le_bytes());
        frame.push(0x24);
        frame.push(msg.len() as u8);
        // Raw last block header: last=1, type=0, size=msg.len()
        let bh = ((msg.len() as u32) << 3) | 1;
        frame.extend_from_slice(&bh.to_le_bytes()[..3]);
        frame.extend_from_slice(msg);
        let cksum = (xxh64(msg, 0) & 0xFFFF_FFFF) as u32;
        frame.extend_from_slice(&cksum.to_le_bytes());

        let decoded = decompress_zstd(&frame, 65_536, 32, None).expect("decode ok");
        assert_eq!(decoded, msg);

        // RLE bomb (131,072 bytes of 'A' x 2 blocks = 262,144 bytes from ~20 bytes)
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&ZSTD_MAGIC_U32.to_le_bytes());
        bomb.push(0x20); // single_segment=1, fcs_flag=0 -> Wait: fcs=1 byte won't fit 262144; use fcs_flag=2 (4 bytes)
        bomb[4] = 0xA0; // fcs_flag=2, single_segment=1
        bomb.extend_from_slice(&262_144u32.to_le_bytes());
        let bh1 = (131_072u32 << 3) | (1 << 1); // RLE, not last
        bomb.extend_from_slice(&bh1.to_le_bytes()[..3]);
        bomb.push(b'A');
        let bh2 = (131_072u32 << 3) | (1 << 1) | 1; // RLE, last
        bomb.extend_from_slice(&bh2.to_le_bytes()[..3]);
        bomb.push(b'A');
        let err = decompress_zstd(&bomb, 67_108_864, 32, None).expect_err("must trigger bomb");
        assert!(matches!(err, ZstdError::Bomb(_)));
    }
}
