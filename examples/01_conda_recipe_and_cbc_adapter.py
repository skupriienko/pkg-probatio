"""Example 01: Conda recipe adapter, CBC variant expansion, and input-bound v2 receipts.

Demonstrates:
1. Loading an AnacondaRecipes-style conda_build_config.yaml with Python 3.14,
   freethreading (`3.14.* *_cp314t`), numpy, zip_keys, compiler/stdlib pinnings,
   and pin_run_as_build.
2. Rendering a multi-output meta.yaml using compiler(), stdlib(), pin_subpackage(),
   pin_compatible(), and run_constrained.
3. Proving distinct `probatio-receipt/v2` input-bound receipts across multiple WHITE
   packages and across GIL vs freethreading variants.
4. Catching BLACK_CROSS_STRATUM_CONFLICT with QuickXplain MUS*.
5. Catching BLACK_NOARCH_ARCH_CONTAMINATION on platform-contaminated noarch recipes.
6. Verifying exact 1:1 parity between Pure Safe Rust and --no-rust Python fallback.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from pkg_probatio import (
    RECEIPT_SCHEMA_VERSION,
    expand_conda_variants,
    load_conda_build_config,
    prove_recipe,
    render_conda_recipe,
)

SAMPLE_CBC_YAML = """\
python:
  - "3.14"
  - "3.14.* *_cp314t"
is_freethreading:
  - false
  - true
numpy:
  - "2.3"
  - "2.3"
c_compiler:
  - gcc        # [linux]
  - clang      # [osx]
  - vs2022     # [win]
c_compiler_version:
  - "13"       # [linux]
  - "17"       # [osx]
c_stdlib:
  - sysroot                    # [linux]
  - macosx_deployment_target   # [osx]
  - vs                         # [win]
c_stdlib_version:
  - "2.17"     # [linux]
  - "11.0"     # [osx]
zlib:
  - "1.2.13"
pin_run_as_build:
  python:
    min_pin: x.x
    max_pin: x.x
  zlib:
    min_pin: x.x
    max_pin: x
zip_keys:
  - - python
    - is_freethreading
    - numpy
"""

MULTI_OUTPUT_META_YAML = """\
{% set name = "fastcore" %}
{% set version = "2.4.0" %}

package:
  name: {{ name }}
  version: {{ version }}

build:
  number: 0

outputs:
  - name: fastcore-lib
    build:
      run_exports:
        - {{ pin_subpackage('fastcore-lib', max_pin='x.x') }}
    requirements:
      build:
        - {{ compiler('c') }}
        - {{ stdlib('c') }}
      host:
        - zlib
      run:
        - zlib

  - name: fastcore
    requirements:
      build:
        - {{ compiler('c') }}
        - {{ stdlib('c') }}
      host:
        - python
        - numpy
        - {{ pin_subpackage('fastcore-lib', exact=True) }}
      run:
        - python
        - {{ pin_compatible('numpy') }}
        - {{ pin_subpackage('fastcore-lib', exact=True) }}
      run_constrained:
        - scipy >=1.14,<2.0
"""

SIMPLE_RECIPES: dict[str, str] = {
    "packaging": """\
package:
  name: packaging
  version: "24.2"
build:
  noarch: python
requirements:
  host:
    - python >=3.10
    - flit-core >=3.9
  run:
    - python >=3.10
""",
    "flit-core": """\
package:
  name: flit-core
  version: "3.10.1"
build:
  noarch: python
requirements:
  host:
    - python >=3.10
  run:
    - python >=3.10
""",
    "psutil": """\
package:
  name: psutil
  version: "6.1.1"
requirements:
  build:
    - {{ compiler('c') }}
    - {{ stdlib('c') }}
  host:
    - python
    - setuptools >=70
  run:
    - python
""",
}

CROSS_STRATUM_CONFLICT_YAML = """\
package:
  name: bad-cross-stratum
  version: "1.0.0"
requirements:
  host:
    - python >=3.12
  run:
    - python <3.11
"""

NOARCH_SELECTOR_CONTAMINATION_YAML = """\
package:
  name: bad-noarch-selector
  version: "1.0.0"
build:
  noarch: python
requirements:
  host:
    - python >=3.10
  run:
    - python >=3.10
    - pywin32 >=306  # [win]
"""

NOARCH_COMPILER_CONTAMINATION_YAML = """\
package:
  name: bad-noarch-compiler
  version: "1.0.0"
build:
  noarch: python
requirements:
  build:
    - {{ compiler('c') }}
  host:
    - python >=3.10
  run:
    - python >=3.10
"""


def prove_with_parity(
    manifest_or_path: dict[str, Any] | str | Path,
    *,
    cbc: str | Path | dict[str, Any] | None = None,
    variant: dict[str, Any] | None = None,
    target_platform: str = "linux-64",
) -> dict[str, Any]:
    """Run prove_recipe on both Rust and --no-rust Python backends and assert 1:1 parity."""
    res_rust = prove_recipe(
        manifest_or_path,
        cbc=cbc,
        variant=variant,
        target_platform=target_platform,
        use_rust=True,
    )
    res_py = prove_recipe(
        manifest_or_path,
        cbc=cbc,
        variant=variant,
        target_platform=target_platform,
        use_rust=False,
    )
    assert res_rust == res_py, f"Rust vs Python parity mismatch: {res_rust} != {res_py}"
    assert res_rust["schema_version"] == RECEIPT_SCHEMA_VERSION
    assert len(res_rust["input_sha256"]) == 64
    return res_rust


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="probatio-ex01-") as tmp:
        root = Path(tmp)
        cbc_path = root / "conda_build_config.yaml"
        cbc_path.write_text(SAMPLE_CBC_YAML, encoding="utf-8")

        # 1. Load CBC and expand zipped Python 3.14 (GIL + cp314t freethreading) variants.
        cbc = load_conda_build_config(cbc_path, target_platform="linux-64")
        variants = expand_conda_variants(cbc, target_platform="linux-64")
        assert len(variants) == 2
        gil_variant, ft_variant = variants[0], variants[1]
        assert gil_variant["python"] == "3.14" and gil_variant["is_freethreading"] is False
        assert ft_variant["python"] == "3.14.* *_cp314t" and ft_variant["is_freethreading"] is True
        print(f"[1] Expanded {len(variants)} CBC variants for linux-64:")
        for idx, var in enumerate(variants):
            print(
                f"    variant[{idx}]: python={var['python']!r}, "
                f"is_freethreading={var['is_freethreading']}, "
                f"numpy={var['numpy']}, c_compiler={var['c_compiler']} {var['c_compiler_version']}"
            )

        # 2. Render multi-output meta.yaml for freethreading variant and inspect IR.
        meta_path = root / "recipe" / "meta.yaml"
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        meta_path.write_text(MULTI_OUTPUT_META_YAML, encoding="utf-8")

        rendered_ft = render_conda_recipe(
            meta_path,
            cbc=cbc_path,
            variant=ft_variant,
            target_platform="linux-64",
        )
        assert len(rendered_ft["outputs"]) == 2
        out_lib, out_py = rendered_ft["outputs"][0], rendered_ft["outputs"][1]
        assert any(r.startswith("gcc_linux-64") for r in out_lib["requirements"]["build"])
        assert any(r.startswith("sysroot_linux-64") for r in out_lib["requirements"]["build"])
        assert out_py["build_tags"]["HOST:python"] == "*_cp314t"
        assert "numpy >=2.3,<3" in out_py["requirements"]["run"]
        assert "fastcore-lib ==2.4.0" in out_py["requirements"]["run"]
        assert "scipy >=1.14,<2.0" in out_py["requirements"]["run_constrained"]
        print("[2] Rendered multi-output fastcore recipe (cp314t):")
        print(f"    fastcore-lib build: {out_lib['requirements']['build']}")
        print(f"    fastcore run:       {out_py['requirements']['run']}")
        print(f"    fastcore constrain: {out_py['requirements']['run_constrained']}")
        print(f"    fastcore build_tags:{out_py['build_tags']}")

        # 3. Prove multi-output GIL vs cp314t plus 3 WHITE recipes; confirm unique v2 hashes.
        white_receipts: dict[str, dict[str, Any]] = {}
        white_receipts["fastcore (cp314)"] = prove_with_parity(
            meta_path, cbc=cbc_path, variant=gil_variant, target_platform="linux-64"
        )
        white_receipts["fastcore (cp314t)"] = prove_with_parity(
            meta_path, cbc=cbc_path, variant=ft_variant, target_platform="linux-64"
        )
        for label, yaml_text in SIMPLE_RECIPES.items():
            recipe_file = root / f"{label}.meta.yaml"
            recipe_file.write_text(yaml_text, encoding="utf-8")
            white_receipts[label] = prove_with_parity(
                recipe_file, cbc=cbc_path, variant=gil_variant, target_platform="linux-64"
            )

        for label, res in white_receipts.items():
            assert res["verdict"] == "WHITE", f"expected WHITE for {label}: {res}"
            assert res["reason_code"] == "WHITE_RECIPE_GALOIS_PROVEN"

        receipt_set = {r["receipt_sha256"] for r in white_receipts.values()}
        input_set = {r["input_sha256"] for r in white_receipts.values()}
        assert len(receipt_set) == len(white_receipts), "v2 receipts must be distinct per input"
        assert len(input_set) == len(white_receipts), "v2 input_sha256 must be distinct per input"
        assert white_receipts["fastcore (cp314t)"]["witness"]["outputs_checked"] == [
            "fastcore-lib",
            "fastcore",
        ]
        print(
            f"[3] Verified {len(white_receipts)} distinct WHITE "
            f"{RECEIPT_SCHEMA_VERSION} receipts:"
        )
        for label, res in white_receipts.items():
            print(
                f"    {label:<18} input={res['input_sha256'][:12]}... "
                f"receipt={res['receipt_sha256'][:12]}..."
            )

        # 4. Catch cross-stratum HOST vs RUN conflict with QuickXplain MUS*.
        cross_res = prove_with_parity(CROSS_STRATUM_CONFLICT_YAML, target_platform="linux-64")
        assert cross_res["verdict"] == "BLACK"
        assert cross_res["reason_code"] == "BLACK_CROSS_STRATUM_CONFLICT"
        assert cross_res["witness"]["conflict_pkg"] == "python"
        assert cross_res["witness"]["strata"] == ["HOST", "RUN"]
        assert len(cross_res["mus"]) == 2
        print(
            f"[4] Caught {cross_res['reason_code']} on {cross_res['witness']['conflict_pkg']} "
            f"with QuickXplain MUS*={cross_res['mus']}"
        )

        # 5. Catch noarch architecture contamination (platform selector + compiler macro).
        noarch_sel = prove_with_parity(
            NOARCH_SELECTOR_CONTAMINATION_YAML, target_platform="linux-64"
        )
        assert noarch_sel["verdict"] == "BLACK"
        assert noarch_sel["reason_code"] == "BLACK_NOARCH_ARCH_CONTAMINATION"
        assert noarch_sel["witness"]["contamination_kind"] == "platform_selector"

        noarch_cc = prove_with_parity(
            NOARCH_COMPILER_CONTAMINATION_YAML,
            cbc=cbc_path,
            variant=gil_variant,
            target_platform="linux-64",
        )
        assert noarch_cc["verdict"] == "BLACK"
        assert noarch_cc["reason_code"] == "BLACK_NOARCH_ARCH_CONTAMINATION"
        assert noarch_cc["witness"]["contamination_kind"] == "compiler_macro"
        print(
            f"[5] Caught {noarch_sel['reason_code']} "
            f"({noarch_sel['witness']['contamination_kind']}, "
            f"{noarch_cc['witness']['contamination_kind']})"
        )

    print("[OK] Example 01 passed with 100% Rust <-> --no-rust parity.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
