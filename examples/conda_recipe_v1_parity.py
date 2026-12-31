"""Example: CEP-13 recipe.yaml (v1) CFEP-25, Galois SAT, and v0<->v1 migration parity.

Demonstrates:
1. Proving a valid CFEP-25 compliant noarch: python CEP-13 recipe.yaml -> WHITE.
2. Catching a CFEP-25 violation (missing python_min pin in host/run) -> BLACK.
3. Catching cyclic/undefined ${{ ... }} context variables -> BLACK.
4. Catching unsatisfiable 4-stratum constraints inside if/then/else blocks -> BLACK.
5. Proving v0 (meta.yaml) <-> v1 (recipe.yaml) migration equivalence and catching drift.
"""

from __future__ import annotations

from pkg_probatio.recipe_v1_parity import prove_recipe_v1

VALID_NOARCH_V1 = """\
schema_version: 1

context:
  name: my-pure-pkg
  version: "1.2.0"
  python_min: "3.10"

package:
  name: ${{ name }}
  version: ${{ version }}

build:
  number: 0
  noarch: python

requirements:
  host:
    - python ${{ python_min }}.*
    - pip
    - setuptools
  run:
    - python >=${{ python_min }}
    - requests >=2.28,<3

tests:
  - python:
      imports:
        - my_pure_pkg

about:
  license: MIT
"""

CFEP25_BAD_V1 = """\
schema_version: 1

context:
  python_min: "3.11"

package:
  name: bad-noarch
  version: "0.1.0"

build:
  noarch: python

requirements:
  host:
    - python
    - pip
  run:
    - python
"""

CYCLIC_CTX_V1 = """\
schema_version: 1

context:
  a: ${{ b }}
  b: ${{ a }}

package:
  name: cyclic-pkg
  version: ${{ a }}
"""

UNSAT_SELECTOR_V1 = """\
schema_version: 1

package:
  name: unsat-native
  version: "2.0.0"

requirements:
  build:
    - if: unix
      then:
        - ${{ compiler('c') }}
      else:
        - ${{ compiler('c') }}
  host:
    - zlib >=1.3
    - if: linux and x86_64
      then:
        - zlib <1.2.13
  run:
    - zlib >=1.2
"""

LEGACY_META_YAML = """\
{% set name = "my-pure-pkg" %}
{% set version = "1.2.0" %}

package:
  name: {{ name }}
  version: {{ version }}

build:
  number: 0
  noarch: python

requirements:
  host:
    - python 3.10.*
    - pip
    - setuptools
  run:
    - python >=3.10
    - requests >=2.28,<3
"""

DRIFT_META_YAML = """\
package:
  name: my-pure-pkg
  version: "1.2.0"

build:
  number: 0
  noarch: python

requirements:
  host:
    - python 3.10.*
    - pip
    - setuptools
  run:
    - python >=3.10
    - requests >=2.25,<3
"""


def main() -> None:
    r_ok = prove_recipe_v1(VALID_NOARCH_V1, use_rust=False)
    print("1. Valid noarch:python:", r_ok["verdict"], r_ok["reason_code"])
    assert r_ok["verdict"] == "WHITE"
    assert r_ok["reason_code"] == "WHITE_RECIPE_V1_VERIFIED"

    r_cfep = prove_recipe_v1(CFEP25_BAD_V1, use_rust=False)
    print("2. CFEP-25 violation:", r_cfep["verdict"], r_cfep["reason_code"])
    assert r_cfep["verdict"] == "BLACK"
    assert r_cfep["reason_code"] == "BLACK_RECIPE_V1_CFEP25_VIOLATION"

    r_cyc = prove_recipe_v1(CYCLIC_CTX_V1, use_rust=False)
    print("3. Cyclic context:", r_cyc["verdict"], r_cyc["reason_code"])
    assert r_cyc["verdict"] == "BLACK"
    assert r_cyc["reason_code"] == "BLACK_RECIPE_V1_UNDEFINED_CONTEXT"

    r_unsat = prove_recipe_v1(UNSAT_SELECTOR_V1, use_rust=False)
    print("4. UNSAT selector:", r_unsat["verdict"], r_unsat["reason_code"])
    assert r_unsat["verdict"] == "BLACK"
    assert r_unsat["reason_code"] == "BLACK_RECIPE_V1_UNSAT_CONSTRAINTS"

    r_par = prove_recipe_v1(
        VALID_NOARCH_V1,
        legacy_meta_yaml=LEGACY_META_YAML,
        use_rust=False,
    )
    print("5. v0<->v1 parity (match):", r_par["verdict"], r_par["reason_code"])
    assert r_par["verdict"] == "WHITE"

    r_drift = prove_recipe_v1(
        VALID_NOARCH_V1,
        legacy_meta_yaml=DRIFT_META_YAML,
        use_rust=False,
    )
    print("6. v0<->v1 parity (drift):", r_drift["verdict"], r_drift["reason_code"])
    assert r_drift["verdict"] == "BLACK"
    assert r_drift["reason_code"] == "BLACK_RECIPE_V1_MIGRATION_DRIFT"


if __name__ == "__main__":
    main()
