"""Tier 4: Deterministic SplitMix64 fuzzing of binary headers, logs, versions, and archives."""

from __future__ import annotations

from pkg_probatio import autopsy_build, notarize_release, parse_version, prove_payload


class SplitMix64:
    """Deterministic 64-bit PRNG for reproducible fuzz corpora."""

    def __init__(self, seed: int) -> None:
        self._state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def next_bytes(self, length: int) -> bytes:
        out = bytearray()
        while len(out) < length:
            out.extend(self.next_u64().to_bytes(8, "little"))
        return bytes(out[:length])


def test_fuzz_binary_headers_elf_macho_pe_parity_zero_panic() -> None:
    rng = SplitMix64(0x504B475F50524F42)
    prefixes = (
        b"\x7fELF",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xfe\xed\xfa\xce",
        b"MZ\x90\x00",
        b"UPX!",
    )
    for i in range(60):
        magic = prefixes[i % len(prefixes)]
        tail_len = int(rng.next_u64() % 180)
        blob = magic + rng.next_bytes(tail_len)
        ext = ".dll" if magic.startswith(b"MZ") else ".so"
        ir = {
            "members": [
                {
                    "path": f"lib/fuzz_{i:03d}{ext}",
                    "kind": "file",
                    "mode": 0o755,
                    "uid": 0,
                    "gid": 0,
                    "mtime": 0,
                    "data_hex": blob.hex(),
                    "extra_scan_hex": "",
                }
            ],
            "forbidden_prefixes": ["/opt/bld/fuzz_slot"],
        }
        r_rust = prove_payload(ir, use_rust=True)
        r_py = prove_payload(ir, use_rust=False)
        assert r_rust == r_py
        assert r_rust["verdict"] in ("WHITE", "BLACK")


def test_fuzz_interleaved_ansi_bidi_build_logs_parity() -> None:
    rng = SplitMix64(0xA070957123456789)
    tokens = (
        "\x1b[31m",
        "\x1b[0m",
        "\x1b]0;title\x07",
        "\u202e",
        "\u2066",
        "\u2069",
        "[job-2] Building C object a.o\n",
        "src/a.c:4:2: fatal error: h.h: No such file or directory\n",
        "note: in instantiation of template class Foo<int>\n",
        "ninja: build stopped: subcommand failed\n",
    )
    for _ in range(30):
        count = 4 + int(rng.next_u64() % 20)
        log = "".join(tokens[int(rng.next_u64() % len(tokens))] for _ in range(count))
        r_rust = autopsy_build(log, use_rust=True)
        r_py = autopsy_build(log, use_rust=False)
        assert r_rust == r_py


def test_fuzz_version_parser_and_notary_collision_fuzz() -> None:
    rng = SplitMix64(0x13579BDF2468ACE0)
    samples = [
        "0",
        "1:2.3.4",
        "2:0.0.1-alpha.2",
        "1.0.0-rc.1+git.99",
        "3.4.0.post2",
        "0.1.0.dev4",
    ]
    for s in samples:
        pv = parse_version(s)
        assert pv.epoch >= 0

    names = ["configure", "CONFIGURE", "Caf\u00e9.m4", "cafe\u0301.m4", "setup.py", "PKG-INFO"]
    for _ in range(25):
        n1 = names[int(rng.next_u64() % len(names))]
        n2 = names[int(rng.next_u64() % len(names))]
        manifest = {
            "pkg_name": "fuzz",
            "version": "0.1.0",
            "vcs_entries": [{"path": "README.md", "sha256": "a" * 64}],
            "tarball_entries": [
                {"path": n1, "sha256": "b" * 64},
                {"path": n2, "sha256": "c" * 64},
            ],
        }
        assert notarize_release(manifest, use_rust=True) == notarize_release(
            manifest, use_rust=False
        )
