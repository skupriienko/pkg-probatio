"""Example: Static binary sysroot floor verification with pkg_probatio.sysroot_floor."""

from __future__ import annotations

import io
import json
import struct
import tarfile

from pkg_probatio.sysroot_floor import prove_sysroot


def _build_elf64(
    *,
    e_machine: int = 0x3E,
    exec_stack: bool = False,
    verneed_syms: list[str] | None = None,
) -> bytes:
    """Construct a minimal valid ELF64 little-endian binary for demonstration."""
    syms = verneed_syms or []
    phnum = 1 if exec_stack else 0
    phoff = 64 if exec_stack else 0
    phentsize = 56
    ph_bytes = b""
    if exec_stack:
        ph_bytes = struct.pack(
            "<IIQQQQQQ",
            0x6474E551,  # PT_GNU_STACK
            7,           # PF_R | PF_W | PF_X
            0, 0, 0, 0, 0, 16,
        )

    dynstr = bytearray(b"\x00")
    sym_offs: list[int] = []
    for s in syms:
        sym_offs.append(len(dynstr))
        dynstr.extend(s.encode("ascii") + b"\x00")

    verneed = bytearray()
    for idx, name_off in enumerate(sym_offs):
        vn_next = 32 if idx + 1 < len(sym_offs) else 0
        verneed.extend(struct.pack("<HHIII", 1, 1, 0, 16, vn_next))
        verneed.extend(struct.pack("<IHHII", 0, 0, 2 + idx, name_off, 0))

    body_off = 64 + len(ph_bytes)
    dynstr_off = body_off
    verneed_off = dynstr_off + len(dynstr)
    shoff = verneed_off + len(verneed)

    sh_null = b"\x00" * 64
    sh_dynstr = struct.pack(
        "<IIQQQQIIQQ",
        0, 3, 2, 0, dynstr_off, len(dynstr), 0, 0, 1, 0,
    )
    sh_verneed = struct.pack(
        "<IIQQQQIIQQ",
        0, 0x6FFFFFFE, 2, 0, verneed_off, len(verneed), 1, len(sym_offs), 4, 0,
    )
    shnum = 3 if syms else 0
    actual_shoff = shoff if syms else 0

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,          # ET_DYN
        e_machine,
        1,          # EV_CURRENT
        0,          # e_entry
        phoff,
        actual_shoff,
        0,          # e_flags
        64,         # e_ehsize
        phentsize,
        phnum,
        64,         # e_shentsize
        shnum,
        0,          # e_shstrndx
    )
    if syms:
        return ehdr + ph_bytes + bytes(dynstr) + bytes(verneed) + sh_null + sh_dynstr + sh_verneed
    return ehdr + ph_bytes


def _build_macho_arm64(minos_major: int, minos_minor: int) -> bytes:
    """Construct a minimal 64-bit Mach-O binary with LC_BUILD_VERSION."""
    minos = (minos_major << 16) | (minos_minor << 8)
    lc = struct.pack("<IIIIII", 0x32, 24, 1, minos, minos, 0)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 1, len(lc), 0, 0)
    return hdr + lc


def _make_tar_gz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def main() -> None:
    index_linux = json.dumps(
        {
            "name": "demo-ext",
            "version": "1.0.0",
            "subdir": "linux-64",
            "depends": ["__glibc >=2.17,<3.0.a0", "libstdcxx-ng >=11.2.0"],
        }
    ).encode("utf-8")

    # 1. WHITE case: linux-64 ELF within glibc 2.17 and libstdcxx-ng 11.2.0 (GLIBCXX_3.4.29)
    arc_white = _make_tar_gz(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(
                e_machine=0x3E,
                verneed_syms=["GLIBC_2.17", "GLIBCXX_3.4.29"],
            ),
        }
    )
    res_white = prove_sysroot(arc_white, use_rust=False)
    print("1. WHITE linux-64:", res_white["verdict"], res_white["reason_code"])
    assert res_white["verdict"] == "WHITE"
    assert res_white["reason_code"] == "WHITE_SYSROOT_FLOOR_VERIFIED"

    # 2. BLACK case: GLIBC_2.34 exceeds __glibc >=2.17
    arc_glibc = _make_tar_gz(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(e_machine=0x3E, verneed_syms=["GLIBC_2.34"]),
        }
    )
    res_glibc = prove_sysroot(arc_glibc, use_rust=False)
    print("2. BLACK glibc:", res_glibc["verdict"], res_glibc["reason_code"])
    assert res_glibc["reason_code"] == "BLACK_GLIBC_FLOOR_EXCEEDED"

    # 3. BLACK case: PT_GNU_STACK executable stack
    arc_stack = _make_tar_gz(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(e_machine=0x3E, exec_stack=True),
        }
    )
    res_stack = prove_sysroot(arc_stack, use_rust=False)
    print("3. BLACK exec stack:", res_stack["verdict"], res_stack["reason_code"])
    assert res_stack["reason_code"] == "BLACK_EXECUTABLE_STACK"

    # 4. BLACK case: subdir vs arch mismatch (AArch64 ELF in linux-64)
    arc_arch = _make_tar_gz(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(e_machine=0xB7),
        }
    )
    res_arch = prove_sysroot(arc_arch, use_rust=False)
    print("4. BLACK arch:", res_arch["verdict"], res_arch["reason_code"])
    assert res_arch["reason_code"] == "BLACK_SUBDIR_ARCH_MISMATCH"

    # 5. BLACK case: Mach-O minos 14.0 exceeds __osx >=11.0
    index_osx = json.dumps(
        {
            "name": "demo-osx",
            "version": "1.0.0",
            "subdir": "osx-arm64",
            "depends": ["__osx >=11.0,<15.0"],
        }
    ).encode("utf-8")
    arc_osx = _make_tar_gz(
        {
            "info/index.json": index_osx,
            "lib/libdemo.dylib": _build_macho_arm64(14, 0),
        }
    )
    res_osx = prove_sysroot(arc_osx, use_rust=False)
    print("5. BLACK osx:", res_osx["verdict"], res_osx["reason_code"])
    assert res_osx["reason_code"] == "BLACK_OSX_SDK_FLOOR_EXCEEDED"

    # 6. BLACK case: CUDA sm_100 exceeds __cuda >=11.8
    res_cuda = prove_sysroot(
        {
            "declared_cuda": "11.8",
            "members": [
                {
                    "path": "lib/kernel.ptx",
                    "kind": "file",
                    "data_hex": b".version 8.5\n.target sm_100\n".hex(),
                }
            ],
        },
        use_rust=False,
    )
    print("6. BLACK cuda:", res_cuda["verdict"], res_cuda["reason_code"])
    assert res_cuda["reason_code"] == "BLACK_CUDA_ARCH_FLOOR_MISMATCH"

    print("All sysroot_floor checks passed!")


if __name__ == "__main__":
    main()
