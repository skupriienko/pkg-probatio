//! Pure Safe Rust bounds-safe RFC 1951 DEFLATE, RFC 1950 Zlib, RFC 1952 Gzip, and .pyc scanner.

pub const BOMB_MIN_TRIGGER_BYTES: usize = 65_536;
const PYC_SCAN_CAP_BYTES: usize = 262_144;
const FAST_BITS: u32 = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;
const FAST_MASK: u64 = (FAST_SIZE - 1) as u64;
const MAX_CODE_BITS: usize = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InflateError {
    Bomb(String),
    Format(String),
}

pub fn check_expansion_bounds(
    out_len: usize,
    comp_ref: usize,
    max_output_bytes: usize,
    max_ratio: usize,
) -> Result<(), InflateError> {
    if out_len > max_output_bytes {
        return Err(InflateError::Bomb(
            "archive_expansion_limit_exceeded".to_string(),
        ));
    }
    if out_len >= BOMB_MIN_TRIGGER_BYTES {
        let limit = (max_ratio as u128).saturating_mul(comp_ref.max(1) as u128);
        if (out_len as u128) > limit {
            return Err(InflateError::Bomb(
                "archive_expansion_limit_exceeded".to_string(),
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CRC32 (IEEE 802.3) & Adler32
// ---------------------------------------------------------------------------

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC32_TABLE[((crc ^ (b as u32)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

// ---------------------------------------------------------------------------
// RFC 1951 Tables & Canonical Huffman Decoder
// ---------------------------------------------------------------------------

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn reverse_bits(mut code: u32, len: u32) -> usize {
    let mut rev = 0u32;
    for _ in 0..len {
        rev = (rev << 1) | (code & 1);
        code >>= 1;
    }
    rev as usize
}

struct HuffTree {
    fast: [u32; FAST_SIZE],
    counts: [u16; MAX_CODE_BITS + 1],
    first_code: [u32; MAX_CODE_BITS + 1],
    first_sym: [u16; MAX_CODE_BITS + 1],
    symbols: Vec<u16>,
    max_bits: u32,
    empty: bool,
}

impl HuffTree {
    fn build(lengths: &[u8], allow_empty: bool) -> Result<Self, InflateError> {
        let mut counts = [0u16; MAX_CODE_BITS + 1];
        let mut max_bits = 0u32;
        let mut total_syms = 0usize;
        for &l in lengths {
            let lu = l as usize;
            if lu > MAX_CODE_BITS {
                return Err(InflateError::Format("huffman code length > 15".to_string()));
            }
            if lu > 0 {
                counts[lu] += 1;
                total_syms += 1;
                if (lu as u32) > max_bits {
                    max_bits = lu as u32;
                }
            }
        }
        if total_syms == 0 {
            if allow_empty {
                return Ok(Self {
                    fast: [0u32; FAST_SIZE],
                    counts,
                    first_code: [0u32; MAX_CODE_BITS + 1],
                    first_sym: [0u16; MAX_CODE_BITS + 1],
                    symbols: Vec::new(),
                    max_bits: 0,
                    empty: true,
                });
            }
            return Err(InflateError::Format("empty huffman tree".to_string()));
        }

        // Check oversubscription; single-symbol tree of length 1 is legal for dist tree.
        let mut left = 1i32;
        for &c in counts.iter().skip(1) {
            left = (left << 1) - (c as i32);
            if left < 0 {
                return Err(InflateError::Format("oversubscribed huffman tree".to_string()));
            }
        }
        if left > 0 && !(allow_empty && total_syms == 1 && max_bits == 1) {
            return Err(InflateError::Format("incomplete huffman tree".to_string()));
        }

        let mut first_code = [0u32; MAX_CODE_BITS + 1];
        let mut first_sym = [0u16; MAX_CODE_BITS + 1];
        let mut next_code = [0u32; MAX_CODE_BITS + 1];
        let mut next_sym = [0u16; MAX_CODE_BITS + 1];
        let mut code = 0u32;
        let mut sym_idx = 0u16;
        for bits in 1..=MAX_CODE_BITS {
            code = (code + (counts[bits - 1] as u32)) << 1;
            first_code[bits] = code;
            next_code[bits] = code;
            first_sym[bits] = sym_idx;
            next_sym[bits] = sym_idx;
            sym_idx += counts[bits];
        }

        let mut symbols = vec![0u16; total_syms];
        let mut fast = [0u32; FAST_SIZE];
        for (sym, &len_u8) in lengths.iter().enumerate() {
            let len = len_u8 as usize;
            if len == 0 {
                continue;
            }
            let pos = next_sym[len] as usize;
            next_sym[len] += 1;
            symbols[pos] = sym as u16;
            let c = next_code[len];
            next_code[len] += 1;
            if len <= (FAST_BITS as usize) {
                let rev = reverse_bits(c, len as u32);
                let step = 1usize << len;
                let entry = ((len as u32) << 16) | (sym as u32);
                let mut idx = rev;
                while idx < FAST_SIZE {
                    fast[idx] = entry;
                    idx += step;
                }
            }
        }

        Ok(Self {
            fast,
            counts,
            first_code,
            first_sym,
            symbols,
            max_bits,
            empty: false,
        })
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        while self.bit_cnt <= 56 && self.pos < self.data.len() {
            self.bit_buf |= (self.data[self.pos] as u64) << self.bit_cnt;
            self.pos += 1;
            self.bit_cnt += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, InflateError> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_cnt < n {
            self.refill();
            if self.bit_cnt < n {
                return Err(InflateError::Format("unexpected EOF in deflate stream".to_string()));
            }
        }
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let rem = self.bit_cnt & 7;
        if rem > 0 {
            self.bit_buf >>= rem;
            self.bit_cnt -= rem;
        }
        let rewind_bytes = (self.bit_cnt / 8) as usize;
        self.pos -= rewind_bytes;
        self.bit_buf = 0;
        self.bit_cnt = 0;
    }

    fn read_u16_aligned(&mut self) -> Result<u16, InflateError> {
        let slice = self
            .data
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| InflateError::Format("truncated stored block header".to_string()))?;
        self.pos += 2;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    #[inline]
    fn decode_huff(&mut self, tree: &HuffTree) -> Result<u16, InflateError> {
        if tree.empty {
            return Err(InflateError::Format("symbol decoded from empty tree".to_string()));
        }
        if self.bit_cnt < 15 {
            self.refill();
        }
        let entry = tree.fast[(self.bit_buf & FAST_MASK) as usize];
        if entry != 0 {
            let len = entry >> 16;
            if self.bit_cnt < len {
                return Err(InflateError::Format("truncated huffman code".to_string()));
            }
            self.bit_buf >>= len;
            self.bit_cnt -= len;
            return Ok((entry & 0xFFFF) as u16);
        }

        // Canonical slow path for 10..=15-bit codes
        let mut code = 0u32;
        let max_b = tree.max_bits as usize;
        for bits in 1..=max_b {
            if self.bit_cnt == 0 {
                self.refill();
                if self.bit_cnt == 0 {
                    return Err(InflateError::Format("truncated long huffman code".to_string()));
                }
            }
            code = (code << 1) | ((self.bit_buf & 1) as u32);
            self.bit_buf >>= 1;
            self.bit_cnt -= 1;
            let count = tree.counts[bits] as u32;
            let first = tree.first_code[bits];
            if count > 0 && code >= first && (code - first) < count {
                let idx = (tree.first_sym[bits] as usize) + ((code - first) as usize);
                return Ok(tree.symbols[idx]);
            }
        }
        Err(InflateError::Format("invalid huffman code".to_string()))
    }
}

fn build_fixed_trees() -> Result<(HuffTree, HuffTree), InflateError> {
    let mut lit_lens = [0u8; 288];
    for slot in &mut lit_lens[0..=143] {
        *slot = 8;
    }
    for slot in &mut lit_lens[144..=255] {
        *slot = 9;
    }
    for slot in &mut lit_lens[256..=279] {
        *slot = 7;
    }
    for slot in &mut lit_lens[280..=287] {
        *slot = 8;
    }
    let dist_lens = [5u8; 32];
    Ok((HuffTree::build(&lit_lens, false)?, HuffTree::build(&dist_lens, false)?))
}

fn decode_dynamic_trees(br: &mut BitReader<'_>) -> Result<(HuffTree, HuffTree), InflateError> {
    let hlit = (br.read_bits(5)? as usize) + 257;
    let hdist = (br.read_bits(5)? as usize) + 1;
    let hclen = (br.read_bits(4)? as usize) + 4;
    if hlit > 286 || hdist > 32 {
        return Err(InflateError::Format("invalid dynamic huffman header counts".to_string()));
    }
    let mut cl_lens = [0u8; 19];
    for &idx in CL_ORDER.iter().take(hclen) {
        cl_lens[idx] = br.read_bits(3)? as u8;
    }
    let cl_tree = HuffTree::build(&cl_lens, false)?;
    let total = hlit + hdist;
    let mut lens = vec![0u8; total];
    let mut i = 0usize;
    while i < total {
        let sym = br.decode_huff(&cl_tree)?;
        match sym {
            0..=15 => {
                lens[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(InflateError::Format("repeat code 16 at start".to_string()));
                }
                let rep = (br.read_bits(2)? as usize) + 3;
                let prev = lens[i - 1];
                if i + rep > total {
                    return Err(InflateError::Format("repeat code 16 overflow".to_string()));
                }
                for slot in &mut lens[i..i + rep] {
                    *slot = prev;
                }
                i += rep;
            }
            17 => {
                let rep = (br.read_bits(3)? as usize) + 3;
                if i + rep > total {
                    return Err(InflateError::Format("repeat code 17 overflow".to_string()));
                }
                i += rep;
            }
            18 => {
                let rep = (br.read_bits(7)? as usize) + 11;
                if i + rep > total {
                    return Err(InflateError::Format("repeat code 18 overflow".to_string()));
                }
                i += rep;
            }
            _ => return Err(InflateError::Format("invalid code-length symbol".to_string())),
        }
    }
    if lens[256] == 0 {
        return Err(InflateError::Format("missing EOB symbol 256".to_string()));
    }
    let lit_tree = HuffTree::build(&lens[..hlit], false)?;
    let dist_tree = HuffTree::build(&lens[hlit..], true)?;
    Ok((lit_tree, dist_tree))
}

fn copy_lz77_match(out: &mut Vec<u8>, dist: usize, length: usize) {
    if dist >= length {
        let start = out.len() - dist;
        out.extend_from_within(start..start + length);
    } else if dist == 1 {
        let b = out[out.len() - 1];
        out.resize(out.len() + length, b);
    } else {
        let mut rem = length;
        let mut copied = dist;
        while rem > 0 {
            let step = rem.min(copied);
            let src = out.len() - copied;
            out.extend_from_within(src..src + step);
            rem -= step;
            copied += step;
        }
    }
}

pub fn inflate_raw_into(
    input: &[u8],
    out: &mut Vec<u8>,
    comp_ref: usize,
    max_output_bytes: usize,
    max_ratio: usize,
) -> Result<usize, InflateError> {
    let mut br = BitReader::new(input);
    let mut fixed_cache: Option<(HuffTree, HuffTree)> = None;
    let base_out_len = out.len();

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_u16_aligned()? as usize;
                let nlen = br.read_u16_aligned()?;
                if (len as u16) != !nlen {
                    return Err(InflateError::Format("stored block len/nlen mismatch".to_string()));
                }
                let slice = br
                    .data
                    .get(br.pos..br.pos + len)
                    .ok_or_else(|| InflateError::Format("truncated stored block".to_string()))?;
                check_expansion_bounds(
                    out.len().saturating_add(len),
                    comp_ref,
                    max_output_bytes,
                    max_ratio,
                )?;
                out.extend_from_slice(slice);
                br.pos += len;
            }
            1 | 2 => {
                let dyn_trees;
                let (lit_tree, dist_tree) = if btype == 1 {
                    let pair = match fixed_cache {
                        Some(ref p) => p,
                        None => fixed_cache.insert(build_fixed_trees()?),
                    };
                    (&pair.0, &pair.1)
                } else {
                    dyn_trees = decode_dynamic_trees(&mut br)?;
                    (&dyn_trees.0, &dyn_trees.1)
                };

                loop {
                    let sym = br.decode_huff(lit_tree)?;
                    if sym < 256 {
                        let new_len = out.len().saturating_add(1);
                        if new_len > max_output_bytes
                            || (new_len >= BOMB_MIN_TRIGGER_BYTES && (new_len & 0x3FFF) == 0)
                        {
                            check_expansion_bounds(new_len, comp_ref, max_output_bytes, max_ratio)?;
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let lidx = (sym - 257) as usize;
                        let length = (LEN_BASE[lidx] as usize)
                            + (br.read_bits(LEN_EXTRA[lidx] as u32)? as usize);
                        let dsym = br.decode_huff(dist_tree)? as usize;
                        if dsym >= 30 {
                            return Err(InflateError::Format("invalid distance code".to_string()));
                        }
                        let dist = (DIST_BASE[dsym] as usize)
                            + (br.read_bits(DIST_EXTRA[dsym] as u32)? as usize);
                        let stream_produced = out.len() - base_out_len;
                        if dist == 0 || dist > stream_produced {
                            return Err(InflateError::Format("distance exceeds output".to_string()));
                        }
                        check_expansion_bounds(
                            out.len().saturating_add(length),
                            comp_ref,
                            max_output_bytes,
                            max_ratio,
                        )?;
                        copy_lz77_match(out, dist, length);
                    } else {
                        return Err(InflateError::Format("invalid litlen symbol".to_string()));
                    }
                }
                check_expansion_bounds(out.len(), comp_ref, max_output_bytes, max_ratio)?;
            }
            _ => return Err(InflateError::Format("reserved deflate block type 3".to_string())),
        }

        if bfinal != 0 {
            break;
        }
    }

    br.align_byte();
    Ok(br.pos)
}

pub fn inflate_raw(
    input: &[u8],
    comp_ref: usize,
    max_output_bytes: usize,
    max_ratio: usize,
) -> Result<Vec<u8>, InflateError> {
    let mut out = Vec::new();
    inflate_raw_into(input, &mut out, comp_ref, max_output_bytes, max_ratio)?;
    Ok(out)
}

pub fn inflate_zlib(
    input: &[u8],
    comp_ref: usize,
    max_output_bytes: usize,
    max_ratio: usize,
) -> Result<(Vec<u8>, usize), InflateError> {
    if input.len() < 6 {
        return Err(InflateError::Format("truncated zlib header".to_string()));
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 {
        return Err(InflateError::Format("unsupported zlib compression method".to_string()));
    }
    if ((cmf as u16) * 256 + (flg as u16)) % 31 != 0 {
        return Err(InflateError::Format("invalid zlib header check".to_string()));
    }
    if (flg & 0x20) != 0 {
        return Err(InflateError::Format("preset zlib dict unsupported".to_string()));
    }
    let mut out = Vec::new();
    let consumed = inflate_raw_into(&input[2..], &mut out, comp_ref, max_output_bytes, max_ratio)?;
    let trailer_off = 2 + consumed;
    let trailer = input
        .get(trailer_off..trailer_off + 4)
        .ok_or_else(|| InflateError::Format("truncated zlib adler32 trailer".to_string()))?;
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if adler32(&out) != expected {
        return Err(InflateError::Format("zlib adler32 mismatch".to_string()));
    }
    Ok((out, trailer_off + 4))
}

pub fn inflate_gzip(
    input: &[u8],
    comp_ref: usize,
    max_output_bytes: usize,
    max_ratio: usize,
) -> Result<Vec<u8>, InflateError> {
    if input.len() < 18 {
        return Err(InflateError::Format("truncated gzip stream".to_string()));
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        if pos + 10 > input.len() {
            return Err(InflateError::Format("truncated gzip header".to_string()));
        }
        if input[pos] != 0x1F || input[pos + 1] != 0x8B || input[pos + 2] != 8 {
            return Err(InflateError::Format("invalid gzip magic/method".to_string()));
        }
        let flg = input[pos + 3];
        if (flg & 0xE0) != 0 {
            return Err(InflateError::Format("reserved gzip header flags".to_string()));
        }
        let mut p = pos + 10;
        if (flg & 0x04) != 0 {
            let xlen_b = input
                .get(p..p + 2)
                .ok_or_else(|| InflateError::Format("truncated gzip FEXTRA".to_string()))?;
            let xlen = u16::from_le_bytes([xlen_b[0], xlen_b[1]]) as usize;
            p = p
                .checked_add(2 + xlen)
                .filter(|&e| e <= input.len())
                .ok_or_else(|| InflateError::Format("truncated gzip FEXTRA data".to_string()))?;
        }
        if (flg & 0x08) != 0 {
            let nul = input[p..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| InflateError::Format("unterminated gzip FNAME".to_string()))?;
            p += nul + 1;
        }
        if (flg & 0x10) != 0 {
            let nul = input[p..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| InflateError::Format("unterminated gzip FCOMMENT".to_string()))?;
            p += nul + 1;
        }
        if (flg & 0x02) != 0 {
            if p + 2 > input.len() {
                return Err(InflateError::Format("truncated gzip FHCRC".to_string()));
            }
            p += 2;
        }

        let member_start = out.len();
        let consumed =
            inflate_raw_into(&input[p..], &mut out, comp_ref, max_output_bytes, max_ratio)?;
        let tr_off = p + consumed;
        let tr = input
            .get(tr_off..tr_off + 8)
            .ok_or_else(|| InflateError::Format("truncated gzip trailer".to_string()))?;
        let exp_crc = u32::from_le_bytes([tr[0], tr[1], tr[2], tr[3]]);
        let exp_isize = u32::from_le_bytes([tr[4], tr[5], tr[6], tr[7]]);
        let member_bytes = &out[member_start..];
        if crc32(member_bytes) != exp_crc {
            return Err(InflateError::Format("gzip crc32 mismatch".to_string()));
        }
        if (member_bytes.len() as u32) != exp_isize {
            return Err(InflateError::Format("gzip isize mismatch".to_string()));
        }
        pos = tr_off + 8;
    }
    Ok(out)
}

/// Decompress bounded valid inner zlib streams embedded inside `.pyc` files (1:1 Python parity).
pub fn extract_pyc_zlib_payloads(path: &str, raw: &[u8]) -> Vec<u8> {
    if !path.to_ascii_lowercase().ends_with(".pyc") || raw.len() < 18 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for sig in [[0x78u8, 0x9Cu8], [0x78u8, 0xDAu8], [0x78u8, 0x01u8]] {
        let mut start = 0usize;
        while start + 2 <= raw.len() {
            let Some(rel) = raw[start..].windows(2).position(|w| w == sig) else {
                break;
            };
            let idx = start + rel;
            start = idx + 1;
            if let Ok((chunk, _)) = inflate_zlib(
                &raw[idx..],
                raw.len().max(1),
                PYC_SCAN_CAP_BYTES,
                usize::MAX / 2,
            ) {
                if !chunk.is_empty() {
                    let rem = PYC_SCAN_CAP_BYTES.saturating_sub(out.len());
                    let take = chunk.len().min(rem);
                    out.extend_from_slice(&chunk[..take]);
                    if out.len() >= PYC_SCAN_CAP_BYTES {
                        return out;
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_and_adler32_known_vectors() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn test_inflate_zlib_and_pyc_scanner() {
        // zlib.compress(b"hello world! " * 20)
        let zbytes: &[u8] = &[
            0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x51,
            0x54, 0xc8, 0x18, 0x99, 0x1c, 0x00, 0x44, 0x9b, 0x5c, 0x45,
        ];
        let (plain, consumed) = inflate_zlib(zbytes, zbytes.len(), 65_536, 1000).expect("valid");
        assert_eq!(consumed, zbytes.len());
        assert_eq!(plain, b"hello world! ".repeat(20));

        let mut pyc = vec![0xCB, 0x0D, 0x0D, 0x0A];
        pyc.extend_from_slice(&[0u8; 12]);
        pyc.extend_from_slice(zbytes);
        let scanned = extract_pyc_zlib_payloads("pkg/__pycache__/m.pyc", &pyc);
        assert_eq!(scanned, b"hello world! ".repeat(20));
    }
}
