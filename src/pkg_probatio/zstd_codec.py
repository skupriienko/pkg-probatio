"""Zero-dependency RFC 8878 Zstandard frame decompressor with Python 3.14 fast path."""

from __future__ import annotations

import contextlib
import importlib
import os
import struct
import tempfile
from dataclasses import dataclass
from typing import Any

from pkg_probatio.contracts import MAX_ARCHIVE_BYTES, MAX_EXPANSION_RATIO
from pkg_probatio.rust_bridge import call_rust_worker, find_worker_binary

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
ZSTD_MAGIC_U32 = 0xFD2FB528
SKIPPABLE_MAGIC_MIN = 0x184D2A50
SKIPPABLE_MAGIC_MAX = 0x184D2A5F

_BOMB_MIN_TRIGGER_BYTES = 65_536
_MAX_BLOCK_SIZE = 131_072
_STREAM_CHUNK_BYTES = 65_536
MAX_ZSTD_WINDOW_FLOOR = 134_217_728


class ZstdDecompressionBombError(ValueError):
    """Raised when Zstandard decompression exceeds byte or expansion-ratio limits."""


class ZstdFormatError(ValueError):
    """Raised when a Zstandard frame is malformed, truncated, or fails checksum verification."""


def _load_stdlib_zstd() -> Any | None:
    try:
        return importlib.import_module("compression.zstd")
    except ImportError:
        return None


_STDLIB_ZSTD: Any | None = _load_stdlib_zstd()


def is_zstd_frame(data: bytes | bytearray | memoryview) -> bool:
    """Return True if data begins with a Zstandard or Zstd skippable frame magic."""
    if len(data) < 4:
        return False
    magic: int = struct.unpack_from("<I", data, 0)[0]
    return magic == ZSTD_MAGIC_U32 or (SKIPPABLE_MAGIC_MIN <= magic <= SKIPPABLE_MAGIC_MAX)


def _check_bounds(out_size: int, comp_ref: int, max_output_bytes: int, max_ratio: int) -> None:
    if out_size > max_output_bytes:
        raise ZstdDecompressionBombError(
            f"zstd output exceeds limit ({out_size} > {max_output_bytes} bytes)"
        )
    if out_size >= _BOMB_MIN_TRIGGER_BYTES and out_size > max_ratio * max(comp_ref, 1):
        raise ZstdDecompressionBombError(
            f"zstd expansion ratio exceeds {max_ratio}:1 ({out_size} from {comp_ref} bytes)"
        )


# ---------------------------------------------------------------------------
# XXH64 (RFC 8878 content checksum, seed=0, low 32 bits)
# ---------------------------------------------------------------------------

_XXH_P1 = 0x9E3779B185EBCA87
_XXH_P2 = 0xC2B2AE3D27D4EB4F
_XXH_P3 = 0x165667B19E3779F9
_XXH_P4 = 0x85EBCA77C2B2AE63
_XXH_P5 = 0x27D4EB2F165667C5
_U64_MASK = 0xFFFFFFFFFFFFFFFF


def _rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & _U64_MASK


def _xxh_round(acc: int, inp: int) -> int:
    acc = (acc + inp * _XXH_P2) & _U64_MASK
    return (_rotl64(acc, 31) * _XXH_P1) & _U64_MASK


def _xxh_merge_round(acc: int, val: int) -> int:
    acc ^= _xxh_round(0, val)
    return (acc * _XXH_P1 + _XXH_P4) & _U64_MASK


def xxh64(data: bytes | bytearray | memoryview, seed: int = 0) -> int:
    """Compute 64-bit XXH64 hash of data with the given seed."""
    mv = memoryview(data)
    n = len(mv)
    pos = 0
    if n >= 32:
        v1 = (seed + _XXH_P1 + _XXH_P2) & _U64_MASK
        v2 = (seed + _XXH_P2) & _U64_MASK
        v3 = seed & _U64_MASK
        v4 = (seed - _XXH_P1) & _U64_MASK
        limit = n - 32
        while pos <= limit:
            k1, k2, k3, k4 = struct.unpack_from("<4Q", mv, pos)
            v1 = _xxh_round(v1, k1)
            v2 = _xxh_round(v2, k2)
            v3 = _xxh_round(v3, k3)
            v4 = _xxh_round(v4, k4)
            pos += 32
        h64 = (_rotl64(v1, 1) + _rotl64(v2, 7) + _rotl64(v3, 12) + _rotl64(v4, 18)) & _U64_MASK
        h64 = _xxh_merge_round(h64, v1)
        h64 = _xxh_merge_round(h64, v2)
        h64 = _xxh_merge_round(h64, v3)
        h64 = _xxh_merge_round(h64, v4)
    else:
        h64 = (seed + _XXH_P5) & _U64_MASK

    h64 = (h64 + n) & _U64_MASK
    while pos + 8 <= n:
        k1 = _xxh_round(0, struct.unpack_from("<Q", mv, pos)[0])
        h64 ^= k1
        h64 = (_rotl64(h64, 27) * _XXH_P1 + _XXH_P4) & _U64_MASK
        pos += 8
    if pos + 4 <= n:
        val32: int = struct.unpack_from("<I", mv, pos)[0]
        h64 ^= (val32 * _XXH_P1) & _U64_MASK
        h64 = (_rotl64(h64, 23) * _XXH_P2 + _XXH_P3) & _U64_MASK
        pos += 4
    while pos < n:
        h64 ^= (mv[pos] * _XXH_P5) & _U64_MASK
        h64 = (_rotl64(h64, 11) * _XXH_P1) & _U64_MASK
        pos += 1

    h64 ^= h64 >> 33
    h64 = (h64 * _XXH_P2) & _U64_MASK
    h64 ^= h64 >> 29
    h64 = (h64 * _XXH_P3) & _U64_MASK
    h64 ^= h64 >> 32
    return h64


# ---------------------------------------------------------------------------
# RFC 8878 Predefined Tables & Code Baselines
# ---------------------------------------------------------------------------

_LL_TABLE: tuple[tuple[int, int], ...] = (
    *((i, 0) for i in range(16)),
    (16, 1),
    (18, 1),
    (20, 1),
    (22, 1),
    (24, 2),
    (28, 2),
    (32, 3),
    (40, 3),
    (48, 4),
    (64, 6),
    (128, 7),
    (256, 8),
    (512, 9),
    (1024, 10),
    (2048, 11),
    (4096, 12),
    (8192, 13),
    (16384, 14),
    (32768, 15),
    (65536, 16),
)

_ML_TABLE: tuple[tuple[int, int], ...] = (
    *((i + 3, 0) for i in range(32)),
    (35, 1),
    (37, 1),
    (39, 1),
    (41, 1),
    (43, 2),
    (47, 2),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 5),
    (131, 7),
    (259, 8),
    (515, 9),
    (1027, 10),
    (2051, 11),
    (4099, 12),
    (8195, 13),
    (16387, 14),
    (32771, 15),
    (65539, 16),
)

_PREDEF_LL_DIST: tuple[int, ...] = (
    4,
    3,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    1,
    1,
    1,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    3,
    2,
    1,
    1,
    1,
    1,
    1,
    -1,
    -1,
    -1,
    -1,
)

_PREDEF_OF_DIST: tuple[int, ...] = (
    1,
    1,
    1,
    1,
    1,
    1,
    2,
    2,
    2,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    -1,
    -1,
    -1,
    -1,
    -1,
)

_PREDEF_ML_DIST: tuple[int, ...] = (
    1,
    4,
    3,
    2,
    2,
    2,
    2,
    2,
    2,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    -1,
    -1,
    -1,
    -1,
    -1,
    -1,
    -1,
)


@dataclass(frozen=True)
class _FseTable:
    accuracy_log: int
    symbol: list[int]
    num_bits: list[int]
    baseline: list[int]


@dataclass(frozen=True)
class _HufTable:
    max_bits: int
    symbol: list[int]
    num_bits: list[int]


def _build_fse_table(probs: list[int] | tuple[int, ...], accuracy_log: int) -> _FseTable:
    table_size = 1 << accuracy_log
    table_mask = table_size - 1
    step = (table_size >> 1) + (table_size >> 3) + 3
    high_threshold = table_size - 1
    table_sym = [0] * table_size
    num_syms = len(probs)
    symbol_next = [0] * num_syms

    for sym, prob in enumerate(probs):
        if prob == -1:
            if high_threshold < 0:
                raise ZstdFormatError("FSE table overflow placing low-probability symbol")
            table_sym[high_threshold] = sym
            high_threshold -= 1
            symbol_next[sym] = 1
        elif prob > 0:
            symbol_next[sym] = prob

    pos = 0
    for sym, prob in enumerate(probs):
        if prob > 0:
            for _ in range(prob):
                table_sym[pos] = sym
                pos = (pos + step) & table_mask
                while pos > high_threshold:
                    pos = (pos + step) & table_mask
    if pos != 0:
        raise ZstdFormatError("FSE distribution does not fill table cleanly")

    num_bits = [0] * table_size
    baseline = [0] * table_size
    for idx in range(table_size):
        sym = table_sym[idx]
        next_state = symbol_next[sym]
        symbol_next[sym] = next_state + 1
        nb = accuracy_log - (next_state.bit_length() - 1)
        num_bits[idx] = nb
        baseline[idx] = (next_state << nb) - table_size
    return _FseTable(accuracy_log, table_sym, num_bits, baseline)


def _make_rle_fse_table(sym: int) -> _FseTable:
    return _FseTable(accuracy_log=0, symbol=[sym], num_bits=[0], baseline=[0])


_PREDEF_LL_TABLE = _build_fse_table(_PREDEF_LL_DIST, 6)
_PREDEF_OF_TABLE = _build_fse_table(_PREDEF_OF_DIST, 5)
_PREDEF_ML_TABLE = _build_fse_table(_PREDEF_ML_DIST, 6)


# ---------------------------------------------------------------------------
# Bitstream Readers (O(N) bounded, no big-int shifts)
# ---------------------------------------------------------------------------


class _FwdBitReader:
    """Forward LSB-first bitstream reader for FSE table headers."""

    def __init__(self, buf: bytes | memoryview, start: int = 0) -> None:
        self._buf = buf
        self._start = start
        self._end = len(buf)
        self._bit_pos = 0
        self._total_bits = (self._end - start) * 8

    def peek(self, n: int) -> int:
        if n == 0:
            return 0
        byte_off = self._start + (self._bit_pos >> 3)
        bit_off = self._bit_pos & 7
        avail_bytes = min(4, max(0, self._end - byte_off))
        acc = 0
        for i in range(avail_bytes):
            acc |= self._buf[byte_off + i] << (8 * i)
        return (acc >> bit_off) & ((1 << n) - 1)

    def consume(self, n: int) -> None:
        self._bit_pos += n
        if self._bit_pos > self._total_bits:
            raise ZstdFormatError("truncated FSE table header")

    def read(self, n: int) -> int:
        val = self.peek(n)
        self.consume(n)
        return val

    def bytes_consumed(self) -> int:
        return (self._bit_pos + 7) >> 3


class _BackBitReader:
    """Backward MSB-first bitstream reader for Huffman streams and FSE streams."""

    def __init__(self, buf: bytes) -> None:
        if not buf:
            raise ZstdFormatError("empty backward bitstream")
        last = buf[-1]
        if last == 0:
            raise ZstdFormatError("missing backward bitstream sentinel bit")
        sentinel = last.bit_length() - 1
        self._buf = buf
        self._byte_pos = len(buf) - 1
        self._bit_buf = last & ((1 << sentinel) - 1)
        self._bit_cnt = sentinel

    def bits_remaining(self) -> int:
        return (self._byte_pos << 3) + self._bit_cnt

    def _refill(self, need: int) -> None:
        buf = self._buf
        bp = self._byte_pos
        bb = self._bit_buf
        bc = self._bit_cnt
        while bc < need and bp >= 4:
            bp -= 4
            word: int = struct.unpack_from("<I", buf, bp)[0]
            bb = (bb << 32) | word
            bc += 32
        while bc < need and bp > 0:
            bp -= 1
            bb = (bb << 8) | buf[bp]
            bc += 8
        self._byte_pos = bp
        self._bit_buf = bb
        self._bit_cnt = bc

    def read_bits(self, n: int) -> int:
        if n == 0:
            return 0
        if self._bit_cnt < n:
            self._refill(n)
            if self._bit_cnt < n:
                raise ZstdFormatError("backward bitstream underflow")
        self._bit_cnt -= n
        val = (self._bit_buf >> self._bit_cnt) & ((1 << n) - 1)
        self._bit_buf &= (1 << self._bit_cnt) - 1
        return val

    def peek_padded(self, n: int) -> int:
        if self._bit_cnt < n and self._byte_pos > 0:
            self._refill(n)
        if self._bit_cnt >= n:
            return (self._bit_buf >> (self._bit_cnt - n)) & ((1 << n) - 1)
        return (self._bit_buf << (n - self._bit_cnt)) & ((1 << n) - 1)

    def consume(self, n: int) -> None:
        if n > self._bit_cnt:
            raise ZstdFormatError("Huffman bitstream underflow")
        self._bit_cnt -= n
        self._bit_buf &= (1 << self._bit_cnt) - 1


def _read_fse_table(
    buf: bytes,
    start: int,
    max_sym: int,
    max_al: int,
) -> tuple[_FseTable, int]:
    """Decode an RFC 8878 Section 4.1.1 FSE distribution header starting at buf[start]."""
    br = _FwdBitReader(buf, start)
    accuracy_log = br.read(4) + 5
    if accuracy_log > max_al:
        raise ZstdFormatError(f"FSE accuracy_log {accuracy_log} exceeds {max_al}")

    remaining = (1 << accuracy_log) + 1
    threshold = 1 << accuracy_log
    nb_bits = accuracy_log + 1
    probs = [0] * (max_sym + 1)
    sym = 0
    previous0 = False

    while remaining > 1 and sym <= max_sym:
        if previous0:
            while True:
                rep = br.read(2)
                sym += rep
                if rep < 3:
                    break
            if sym > max_sym:
                raise ZstdFormatError("FSE zero-run exceeds max_sym")
            previous0 = False

        max_val = 2 * threshold - 1 - remaining
        low_mask = threshold - 1
        peeked = br.peek(nb_bits)
        if (peeked & low_mask) < max_val:
            raw_count = peeked & low_mask
            br.consume(nb_bits - 1)
        else:
            raw_count = peeked & (2 * threshold - 1)
            if raw_count >= threshold:
                raw_count -= max_val
            br.consume(nb_bits)

        count = raw_count - 1
        remaining -= -count if count < 0 else count
        if remaining < 1:
            raise ZstdFormatError("FSE normalized counts exceed table sum")
        probs[sym] = count
        sym += 1
        previous0 = count == 0
        while remaining < threshold:
            nb_bits -= 1
            threshold >>= 1

    if remaining != 1:
        raise ZstdFormatError("FSE normalized counts incomplete")
    table = _build_fse_table(probs[:sym], accuracy_log)
    return table, br.bytes_consumed()


# ---------------------------------------------------------------------------
# Huffman Tree & Stream Decoder (RFC 8878 Section 4.2)
# ---------------------------------------------------------------------------


def _build_huf_table(weights: list[int]) -> _HufTable:
    if not weights or len(weights) > 255:
        raise ZstdFormatError("invalid Huffman weight count")
    weight_sum = 0
    for w in weights:
        if w > 11:
            raise ZstdFormatError("Huffman weight exceeds 11")
        if w > 0:
            weight_sum += 1 << (w - 1)
    if weight_sum == 0:
        raise ZstdFormatError("empty Huffman weight sum")
    max_bits = weight_sum.bit_length()
    if max_bits > 11:
        raise ZstdFormatError("Huffman max_bits exceeds 11")
    leftover = (1 << max_bits) - weight_sum
    if leftover <= 0 or (leftover & (leftover - 1)) != 0:
        raise ZstdFormatError("Huffman leftover weight is not a power of 2")
    full_weights = [*weights, leftover.bit_length()]

    table_size = 1 << max_bits
    table_sym = [0] * table_size
    table_bits = [0] * table_size
    idx = 0
    for w in range(1, max_bits + 1):
        width = 1 << (w - 1)
        nb = max_bits + 1 - w
        for sym, sw in enumerate(full_weights):
            if sw == w:
                end = idx + width
                if end > table_size:
                    raise ZstdFormatError("Huffman table overflow")
                table_sym[idx:end] = [sym] * width
                table_bits[idx:end] = [nb] * width
                idx = end
    if idx != table_size:
        raise ZstdFormatError("incomplete Huffman table")
    return _HufTable(max_bits, table_sym, table_bits)


def _decode_fse_weights(wdata: bytes) -> list[int]:
    if not wdata:
        raise ZstdFormatError("empty FSE-compressed Huffman weights")
    table, hdr_len = _read_fse_table(wdata, 0, max_sym=12, max_al=6)
    stream = wdata[hdr_len:]
    if not stream:
        raise ZstdFormatError("missing FSE Huffman weight stream")
    br = _BackBitReader(stream)
    al = table.accuracy_log
    s1 = br.read_bits(al)
    s2 = br.read_bits(al)
    weights: list[int] = []
    sym_tbl = table.symbol
    nb_tbl = table.num_bits
    base_tbl = table.baseline

    while True:
        weights.append(sym_tbl[s1])
        nb1 = nb_tbl[s1]
        if br.bits_remaining() < nb1:
            weights.append(sym_tbl[s2])
            break
        s1 = base_tbl[s1] + br.read_bits(nb1)
        if len(weights) > 255:
            raise ZstdFormatError("too many Huffman weights")

        weights.append(sym_tbl[s2])
        nb2 = nb_tbl[s2]
        if br.bits_remaining() < nb2:
            weights.append(sym_tbl[s1])
            break
        s2 = base_tbl[s2] + br.read_bits(nb2)
        if len(weights) > 255:
            raise ZstdFormatError("too many Huffman weights")
    return weights


def _read_huf_tree(buf: bytes) -> tuple[_HufTable, int]:
    if not buf:
        raise ZstdFormatError("empty Huffman tree description")
    hbyte = buf[0]
    if hbyte >= 128:
        num_weights = hbyte - 127
        nbytes = (num_weights + 1) >> 1
        if 1 + nbytes > len(buf):
            raise ZstdFormatError("truncated direct Huffman weights")
        weights: list[int] = []
        for i in range(nbytes):
            b = buf[1 + i]
            weights.append(b >> 4)
            if len(weights) < num_weights:
                weights.append(b & 0x0F)
        return _build_huf_table(weights), 1 + nbytes
    comp_sz = hbyte
    if 1 + comp_sz > len(buf):
        raise ZstdFormatError("truncated FSE Huffman weights")
    weights = _decode_fse_weights(buf[1 : 1 + comp_sz])
    return _build_huf_table(weights), 1 + comp_sz


def _decode_huf_stream(stream: bytes, table: _HufTable, expected_len: int) -> bytes:
    if expected_len == 0:
        return b""
    br = _BackBitReader(stream)
    max_bits = table.max_bits
    sym_tbl = table.symbol
    nb_tbl = table.num_bits
    out = bytearray(expected_len)
    for i in range(expected_len):
        peek = br.peek_padded(max_bits)
        nb = nb_tbl[peek]
        br.consume(nb)
        out[i] = sym_tbl[peek]
    if br.bits_remaining() != 0:
        raise ZstdFormatError("trailing bits in Huffman stream")
    return bytes(out)


# ---------------------------------------------------------------------------
# Frame / Block / Sequence Decoder (RFC 8878 Section 3)
# ---------------------------------------------------------------------------


@dataclass
class _FrameState:
    window_size: int
    frame_start: int
    rep_offsets: list[int]
    huf_table: _HufTable | None = None
    ll_table: _FseTable | None = None
    of_table: _FseTable | None = None
    ml_table: _FseTable | None = None


def _decode_literals_section(
    bdata: bytes,
    state: _FrameState,
) -> tuple[bytes, int]:
    if not bdata:
        raise ZstdFormatError("empty compressed block")
    lh0 = bdata[0]
    lit_type = lh0 & 3
    size_fmt = (lh0 >> 2) & 3

    if lit_type in (0, 1):
        if size_fmt in (0, 2):
            regen_size = lh0 >> 3
            bp = 1
        elif size_fmt == 1:
            if len(bdata) < 2:
                raise ZstdFormatError("truncated raw/rle literals header")
            regen_size = (lh0 >> 4) | (bdata[1] << 4)
            bp = 2
        else:
            if len(bdata) < 3:
                raise ZstdFormatError("truncated raw/rle literals header")
            regen_size = (lh0 >> 4) | (bdata[1] << 4) | (bdata[2] << 12)
            bp = 3
        if regen_size > _MAX_BLOCK_SIZE:
            raise ZstdFormatError("literals exceed max block size")
        if lit_type == 0:
            if bp + regen_size > len(bdata):
                raise ZstdFormatError("truncated raw literals")
            return bdata[bp : bp + regen_size], bp + regen_size
        if bp >= len(bdata):
            raise ZstdFormatError("truncated RLE literal byte")
        return bytes([bdata[bp]]) * regen_size, bp + 1

    # Compressed (2) or Treeless (3) Huffman literals
    if size_fmt in (0, 1):
        if len(bdata) < 3:
            raise ZstdFormatError("truncated Huffman literals header")
        val = bdata[0] | (bdata[1] << 8) | (bdata[2] << 16)
        regen_size = (val >> 4) & 0x3FF
        comp_size = (val >> 14) & 0x3FF
        num_streams = 1 if size_fmt == 0 else 4
        bp = 3
    elif size_fmt == 2:
        if len(bdata) < 4:
            raise ZstdFormatError("truncated Huffman literals header")
        val = struct.unpack_from("<I", bdata, 0)[0]
        regen_size = (val >> 4) & 0x3FFF
        comp_size = (val >> 18) & 0x3FFF
        num_streams = 4
        bp = 4
    else:
        if len(bdata) < 5:
            raise ZstdFormatError("truncated Huffman literals header")
        val = struct.unpack_from("<I", bdata, 0)[0] | (bdata[4] << 32)
        regen_size = (val >> 4) & 0x3FFFF
        comp_size = (val >> 22) & 0x3FFFF
        num_streams = 4
        bp = 5

    if regen_size > _MAX_BLOCK_SIZE or bp + comp_size > len(bdata):
        raise ZstdFormatError("Huffman literals size out of bounds")
    payload = bdata[bp : bp + comp_size]
    if lit_type == 2:
        table, tree_len = _read_huf_tree(payload)
        state.huf_table = table
        streams_data = payload[tree_len:]
    else:
        if state.huf_table is None:
            raise ZstdFormatError("treeless literals without prior Huffman table")
        table = state.huf_table
        streams_data = payload

    if num_streams == 1:
        lits = _decode_huf_stream(streams_data, table, regen_size)
        return lits, bp + comp_size

    if len(streams_data) < 6:
        raise ZstdFormatError("truncated 4-stream Huffman jump table")
    s1, s2, s3 = struct.unpack_from("<HHH", streams_data, 0)
    s4 = len(streams_data) - 6 - s1 - s2 - s3
    if s4 < 0:
        raise ZstdFormatError("invalid 4-stream Huffman jump table sizes")
    each = (regen_size + 3) // 4
    if regen_size < 3 * each:
        raise ZstdFormatError("invalid 4-stream Huffman regenerated size")
    last_len = regen_size - 3 * each
    p1 = 6
    p2 = p1 + s1
    p3 = p2 + s2
    p4 = p3 + s3
    parts = (
        _decode_huf_stream(streams_data[p1:p2], table, each),
        _decode_huf_stream(streams_data[p2:p3], table, each),
        _decode_huf_stream(streams_data[p3:p4], table, each),
        _decode_huf_stream(streams_data[p4:], table, last_len),
    )
    return b"".join(parts), bp + comp_size


def _select_seq_table(
    mode: int,
    bdata: bytes,
    bp: int,
    predef: _FseTable,
    prev: _FseTable | None,
    max_sym: int,
    max_al: int,
) -> tuple[_FseTable, int]:
    if mode == 0:
        return predef, bp
    if mode == 1:
        if bp >= len(bdata):
            raise ZstdFormatError("truncated RLE sequence symbol")
        sym = bdata[bp]
        if sym > max_sym:
            raise ZstdFormatError("RLE sequence symbol out of range")
        return _make_rle_fse_table(sym), bp + 1
    if mode == 2:
        table, consumed = _read_fse_table(bdata, bp, max_sym=max_sym, max_al=max_al)
        return table, bp + consumed
    if prev is None:
        raise ZstdFormatError("repeat sequence table without prior table")
    return prev, bp


def _resolve_repeat_offset(
    offset_value: int,
    lit_len: int,
    rep: list[int],
) -> int:
    if offset_value > 3:
        actual = offset_value - 3
        rep[2] = rep[1]
        rep[1] = rep[0]
        rep[0] = actual
        return actual
    if lit_len == 0:
        if offset_value == 1:
            actual = rep[1]
            rep[1] = rep[0]
            rep[0] = actual
            return actual
        if offset_value == 2:
            actual = rep[2]
            rep[2] = rep[1]
            rep[1] = rep[0]
            rep[0] = actual
            return actual
        actual = rep[0] - 1
        rep[2] = rep[1]
        rep[1] = rep[0]
        rep[0] = actual
        return actual
    if offset_value == 1:
        return rep[0]
    if offset_value == 2:
        actual = rep[1]
        rep[1] = rep[0]
        rep[0] = actual
        return actual
    actual = rep[2]
    rep[2] = rep[1]
    rep[1] = rep[0]
    rep[0] = actual
    return actual


def _copy_match(out: bytearray, offset: int, match_len: int) -> None:
    start = len(out) - offset
    if offset >= match_len:
        out.extend(out[start : start + match_len])
    elif offset == 1:
        out.extend(bytes([out[start]]) * match_len)
    else:
        pat = bytes(out[start:])
        full, rem = divmod(match_len, offset)
        if full:
            out.extend(pat * full)
        if rem:
            out.extend(pat[:rem])


def _decode_compressed_block(
    bdata: bytes,
    state: _FrameState,
    out: bytearray,
    *,
    comp_ref: int,
    max_output_bytes: int,
    max_ratio: int,
) -> None:
    block_start = len(out)
    literals, bp = _decode_literals_section(bdata, state)
    if bp >= len(bdata):
        raise ZstdFormatError("missing sequences header in compressed block")

    b0 = bdata[bp]
    bp += 1
    if b0 == 0:
        num_seq = 0
    elif b0 < 128:
        num_seq = b0
    elif b0 < 255:
        if bp >= len(bdata):
            raise ZstdFormatError("truncated sequence count")
        num_seq = ((b0 - 128) << 8) + bdata[bp]
        bp += 1
    else:
        if bp + 2 > len(bdata):
            raise ZstdFormatError("truncated sequence count")
        num_seq = bdata[bp] + (bdata[bp + 1] << 8) + 0x7F00
        bp += 2

    if num_seq == 0:
        if bp != len(bdata):
            raise ZstdFormatError("trailing bytes after zero-sequence block")
        _check_bounds(len(out) + len(literals), comp_ref, max_output_bytes, max_ratio)
        out.extend(literals)
        return

    if bp >= len(bdata):
        raise ZstdFormatError("missing sequence compression modes")
    modes = bdata[bp]
    bp += 1
    if modes & 3:
        raise ZstdFormatError("non-zero reserved bits in sequence modes")
    ll_mode = (modes >> 6) & 3
    of_mode = (modes >> 4) & 3
    ml_mode = (modes >> 2) & 3

    ll_tbl, bp = _select_seq_table(ll_mode, bdata, bp, _PREDEF_LL_TABLE, state.ll_table, 35, 9)
    of_tbl, bp = _select_seq_table(of_mode, bdata, bp, _PREDEF_OF_TABLE, state.of_table, 31, 8)
    ml_tbl, bp = _select_seq_table(ml_mode, bdata, bp, _PREDEF_ML_TABLE, state.ml_table, 52, 9)
    state.ll_table = ll_tbl
    state.of_table = of_tbl
    state.ml_table = ml_tbl

    br = _BackBitReader(bdata[bp:])
    ll_st = br.read_bits(ll_tbl.accuracy_log)
    of_st = br.read_bits(of_tbl.accuracy_log)
    ml_st = br.read_bits(ml_tbl.accuracy_log)

    lit_pos = 0
    lit_total = len(literals)
    rep = state.rep_offsets
    frame_start = state.frame_start
    win_size = state.window_size

    for seq_idx in range(num_seq):
        ll_code = ll_tbl.symbol[ll_st]
        of_code = of_tbl.symbol[of_st]
        ml_code = ml_tbl.symbol[ml_st]
        if ll_code > 35 or of_code > 31 or ml_code > 52:
            raise ZstdFormatError("sequence code out of range")

        # RFC 8878 Section 3.1.1.3.2.1.2: extra bits order is Offset, Match_Length, Literals_Length
        of_val = (1 << of_code) + br.read_bits(of_code)
        ml_base, ml_nb = _ML_TABLE[ml_code]
        match_len = ml_base + br.read_bits(ml_nb)
        ll_base, ll_nb = _LL_TABLE[ll_code]
        lit_len = ll_base + br.read_bits(ll_nb)

        # Update FSE states (all except last sequence) in order LL, ML, OF
        if seq_idx + 1 < num_seq:
            ll_st = ll_tbl.baseline[ll_st] + br.read_bits(ll_tbl.num_bits[ll_st])
            ml_st = ml_tbl.baseline[ml_st] + br.read_bits(ml_tbl.num_bits[ml_st])
            of_st = of_tbl.baseline[of_st] + br.read_bits(of_tbl.num_bits[of_st])

        if lit_pos + lit_len > lit_total:
            raise ZstdFormatError("sequence literal length exceeds literals buffer")
        new_block_sz = (len(out) - block_start) + lit_len + match_len
        if new_block_sz > _MAX_BLOCK_SIZE:
            raise ZstdFormatError("regenerated compressed block exceeds 128 KiB")
        _check_bounds(len(out) + lit_len + match_len, comp_ref, max_output_bytes, max_ratio)

        if lit_len:
            out.extend(literals[lit_pos : lit_pos + lit_len])
            lit_pos += lit_len

        actual_offset = _resolve_repeat_offset(of_val, lit_len, rep)
        avail_hist = len(out) - frame_start
        if actual_offset < 1 or actual_offset > avail_hist or actual_offset > win_size:
            raise ZstdFormatError("sequence match offset out of bounds")
        if match_len:
            _copy_match(out, actual_offset, match_len)

    if br.bits_remaining() != 0:
        raise ZstdFormatError("trailing bits in sequences bitstream")

    tail_len = lit_total - lit_pos
    if tail_len:
        if (len(out) - block_start) + tail_len > _MAX_BLOCK_SIZE:
            raise ZstdFormatError("regenerated block with trailing literals exceeds 128 KiB")
        _check_bounds(len(out) + tail_len, comp_ref, max_output_bytes, max_ratio)
        out.extend(literals[lit_pos:])


def _decode_zstd_frame_header(
    data: bytes,
    pos: int,
) -> tuple[int, int, int | None, bool]:
    if pos >= len(data):
        raise ZstdFormatError("truncated zstd frame header descriptor")
    fhd = data[pos]
    pos += 1
    fcs_flag = (fhd >> 6) & 3
    single_segment = bool((fhd >> 5) & 1)
    if (fhd >> 3) & 1:
        raise ZstdFormatError("non-zero reserved bit in frame header descriptor")
    has_checksum = bool((fhd >> 2) & 1)
    dict_id_flag = fhd & 3

    window_size = 0
    if not single_segment:
        if pos >= len(data):
            raise ZstdFormatError("truncated zstd window descriptor")
        wd = data[pos]
        pos += 1
        exponent = wd >> 3
        mantissa = wd & 7
        window_base = 1 << (10 + exponent)
        window_size = window_base + (window_base >> 3) * mantissa

    dict_bytes = (0, 1, 2, 4)[dict_id_flag]
    if pos + dict_bytes > len(data):
        raise ZstdFormatError("truncated zstd dictionary id")
    if dict_bytes:
        dict_id = int.from_bytes(data[pos : pos + dict_bytes], "little")
        pos += dict_bytes
        if dict_id != 0:
            raise ZstdFormatError("external zstd dictionaries are not supported")

    fcs: int | None = None
    if fcs_flag == 0:
        if single_segment:
            if pos >= len(data):
                raise ZstdFormatError("truncated 1-byte frame content size")
            fcs = data[pos]
            pos += 1
    elif fcs_flag == 1:
        if pos + 2 > len(data):
            raise ZstdFormatError("truncated 2-byte frame content size")
        fcs = struct.unpack_from("<H", data, pos)[0] + 256
        pos += 2
    elif fcs_flag == 2:
        if pos + 4 > len(data):
            raise ZstdFormatError("truncated 4-byte frame content size")
        fcs = struct.unpack_from("<I", data, pos)[0]
        pos += 4
    else:
        if pos + 8 > len(data):
            raise ZstdFormatError("truncated 8-byte frame content size")
        fcs = struct.unpack_from("<Q", data, pos)[0]
        pos += 8

    if single_segment:
        window_size = fcs if fcs is not None else 0
    return pos, window_size, fcs, has_checksum


def decompress_zstd_pure(
    data: bytes,
    *,
    max_output_bytes: int = MAX_ARCHIVE_BYTES,
    max_ratio: int = MAX_EXPANSION_RATIO,
    compressed_ref: int | None = None,
) -> bytes:
    """Decompress Zstandard frames in pure Python (RFC 8878) with hard bomb bounds."""
    if not data:
        raise ZstdFormatError("empty zstd stream")
    comp_ref = len(data) if compressed_ref is None else compressed_ref
    out = bytearray()
    pos = 0
    total_len = len(data)

    while pos < total_len:
        if pos + 4 > total_len:
            raise ZstdFormatError("truncated zstd frame magic")
        magic: int = struct.unpack_from("<I", data, pos)[0]
        pos += 4

        if SKIPPABLE_MAGIC_MIN <= magic <= SKIPPABLE_MAGIC_MAX:
            if pos + 4 > total_len:
                raise ZstdFormatError("truncated skippable frame size")
            skip_sz: int = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if pos + skip_sz > total_len:
                raise ZstdFormatError("truncated skippable frame payload")
            pos += skip_sz
            continue

        if magic != ZSTD_MAGIC_U32:
            raise ZstdFormatError(f"invalid zstd magic: 0x{magic:08x}")

        pos, window_size, fcs, has_checksum = _decode_zstd_frame_header(data, pos)
        max_window = max(max_output_bytes, MAX_ZSTD_WINDOW_FLOOR)
        if window_size > max_window:
            raise ZstdDecompressionBombError(
                f"zstd window exceeds limit ({window_size} > {max_window} bytes)"
            )
        if fcs is not None:
            if fcs > max_output_bytes:
                raise ZstdDecompressionBombError(
                    f"zstd frame content size exceeds limit ({fcs} > {max_output_bytes} bytes)"
                )
            _check_bounds(len(out) + fcs, comp_ref, max_output_bytes, max_ratio)

        frame_start = len(out)
        state = _FrameState(
            window_size=window_size,
            frame_start=frame_start,
            rep_offsets=[1, 4, 8],
        )

        while True:
            if pos + 3 > total_len:
                raise ZstdFormatError("truncated zstd block header")
            bh = data[pos] | (data[pos + 1] << 8) | (data[pos + 2] << 16)
            pos += 3
            last_block = bool(bh & 1)
            block_type = (bh >> 1) & 3
            block_size = bh >> 3

            if block_type == 0:  # Raw_Block
                if block_size > _MAX_BLOCK_SIZE or pos + block_size > total_len:
                    raise ZstdFormatError("invalid raw zstd block size")
                _check_bounds(len(out) + block_size, comp_ref, max_output_bytes, max_ratio)
                out.extend(data[pos : pos + block_size])
                pos += block_size
            elif block_type == 1:  # RLE_Block
                if block_size > _MAX_BLOCK_SIZE or pos >= total_len:
                    raise ZstdFormatError("invalid RLE zstd block")
                _check_bounds(len(out) + block_size, comp_ref, max_output_bytes, max_ratio)
                out.extend(bytes([data[pos]]) * block_size)
                pos += 1
            elif block_type == 2:  # Compressed_Block
                if block_size > _MAX_BLOCK_SIZE or pos + block_size > total_len:
                    raise ZstdFormatError("invalid compressed zstd block size")
                _decode_compressed_block(
                    data[pos : pos + block_size],
                    state,
                    out,
                    comp_ref=comp_ref,
                    max_output_bytes=max_output_bytes,
                    max_ratio=max_ratio,
                )
                pos += block_size
            else:
                raise ZstdFormatError("reserved zstd block type 3")

            if last_block:
                break

        if fcs is not None and (len(out) - frame_start) != fcs:
            raise ZstdFormatError("zstd frame content size mismatch")

        if has_checksum:
            if pos + 4 > total_len:
                raise ZstdFormatError("truncated zstd content checksum")
            expected_xxh: int = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            actual_xxh = xxh64(memoryview(out)[frame_start:], seed=0) & 0xFFFFFFFF
            if actual_xxh != expected_xxh:
                raise ZstdFormatError("zstd content checksum mismatch")

    return bytes(out)


def _decompress_zstd_stdlib(
    data: bytes,
    *,
    max_output_bytes: int,
    max_ratio: int,
    compressed_ref: int,
) -> bytes:
    """Fast-path streaming Zstd decompressor via Python 3.14+ stdlib compression.zstd."""
    if not data:
        raise ZstdFormatError("empty zstd stream")
    zstd_mod = _STDLIB_ZSTD
    if zstd_mod is None:
        return decompress_zstd_pure(
            data,
            max_output_bytes=max_output_bytes,
            max_ratio=max_ratio,
            compressed_ref=compressed_ref,
        )
    out = bytearray()
    mv = memoryview(data)
    pos = 0
    total_len = len(data)

    max_window = max(max_output_bytes, MAX_ZSTD_WINDOW_FLOOR)
    while pos < total_len:
        if pos + 4 <= total_len and struct.unpack_from("<I", data, pos)[0] == ZSTD_MAGIC_U32:
            _, window_size, fcs, _ = _decode_zstd_frame_header(data, pos + 4)
            if window_size > max_window:
                raise ZstdDecompressionBombError(
                    f"zstd window exceeds limit ({window_size} > {max_window} bytes)"
                )
            if fcs is not None:
                if fcs > max_output_bytes:
                    raise ZstdDecompressionBombError(
                        f"zstd frame content size exceeds limit ({fcs} > {max_output_bytes} bytes)"
                    )
                _check_bounds(len(out) + fcs, compressed_ref, max_output_bytes, max_ratio)
        decomp = zstd_mod.ZstdDecompressor()
        while not decomp.eof:
            if decomp.needs_input:
                if pos >= total_len:
                    raise ZstdFormatError("truncated zstd frame")
                in_chunk: bytes | memoryview = mv[pos : pos + _STREAM_CHUNK_BYTES]
                pos += len(in_chunk)
            else:
                in_chunk = b""
            remaining_cap = max_output_bytes - len(out)
            step_max = min(_STREAM_CHUNK_BYTES, remaining_cap + 1)
            try:
                chunk: bytes = decomp.decompress(in_chunk, max_length=step_max)
            except Exception as exc:
                raise ZstdFormatError(str(exc)) from exc
            if chunk:
                out.extend(chunk)
                _check_bounds(len(out), compressed_ref, max_output_bytes, max_ratio)
        unused = decomp.unused_data
        if unused:
            pos -= len(unused)
    return bytes(out)


def _decompress_zstd_rust(
    data: bytes,
    *,
    max_output_bytes: int,
    max_ratio: int,
    compressed_ref: int,
) -> bytes | None:
    """Optional Pure Safe Rust RFC 8878 fast path for Python 3.10-3.13."""
    if find_worker_binary() is None:
        return None
    if len(data) <= 1_500_000:
        req: dict[str, Any] = {
            "cmd": "decompress_zstd",
            "data_hex": data.hex(),
            "max_output_bytes": max_output_bytes,
            "max_ratio": max_ratio,
            "compressed_ref": compressed_ref,
        }
        try:
            res = call_rust_worker(req, timeout=30.0)
        except ValueError as exc:
            msg = str(exc)
            if msg.startswith("ZSTD_BOMB:"):
                raise ZstdDecompressionBombError(msg) from exc
            if msg.startswith("ZSTD_FORMAT:"):
                raise ZstdFormatError(msg) from exc
            return None
        if res is None or "data_hex" not in res:
            return None
        return bytes.fromhex(str(res["data_hex"]))

    in_fd, in_path = tempfile.mkstemp(prefix="probatio_zstd_in_", suffix=".zst")
    out_fd, out_path = tempfile.mkstemp(prefix="probatio_zstd_out_", suffix=".bin")
    os.close(out_fd)
    try:
        os.chmod(in_path, 0o600)
        os.chmod(out_path, 0o600)
        with os.fdopen(in_fd, "wb") as fh:
            fh.write(data)
        req = {
            "cmd": "decompress_zstd",
            "input_path": in_path,
            "output_path": out_path,
            "max_output_bytes": max_output_bytes,
            "max_ratio": max_ratio,
            "compressed_ref": compressed_ref,
        }
        try:
            res = call_rust_worker(req, timeout=60.0)
        except ValueError as exc:
            msg = str(exc)
            if msg.startswith("ZSTD_BOMB:"):
                raise ZstdDecompressionBombError(msg) from exc
            if msg.startswith("ZSTD_FORMAT:"):
                raise ZstdFormatError(msg) from exc
            return None
        if res is None:
            return None
        with open(out_path, "rb") as out_fh:
            return out_fh.read()
    finally:
        with contextlib.suppress(OSError):
            os.unlink(in_path)
        with contextlib.suppress(OSError):
            os.unlink(out_path)


def decompress_zstd(
    data: bytes,
    *,
    max_output_bytes: int = MAX_ARCHIVE_BYTES,
    max_ratio: int = MAX_EXPANSION_RATIO,
    compressed_ref: int | None = None,
    use_rust: bool = True,
) -> bytes:
    """Decompress Zstandard data with 64 KiB streaming bomb checks and Rust/pure fallback."""
    comp_ref = len(data) if compressed_ref is None else compressed_ref
    if _STDLIB_ZSTD is not None:
        return _decompress_zstd_stdlib(
            data,
            max_output_bytes=max_output_bytes,
            max_ratio=max_ratio,
            compressed_ref=comp_ref,
        )
    if use_rust:
        rust_out = _decompress_zstd_rust(
            data,
            max_output_bytes=max_output_bytes,
            max_ratio=max_ratio,
            compressed_ref=comp_ref,
        )
        if rust_out is not None:
            return rust_out
    return decompress_zstd_pure(
        data,
        max_output_bytes=max_output_bytes,
        max_ratio=max_ratio,
        compressed_ref=comp_ref,
    )
