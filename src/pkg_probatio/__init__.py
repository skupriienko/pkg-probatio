"""Universal polyglot package-building formal prover and supply-chain release notary."""

from __future__ import annotations

from pkg_probatio.build_autopsy import autopsy_build, sanitize_build_log
from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_CONSTRAINTS,
    MAX_EXPANSION_RATIO,
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    canonical_json,
    invariant_contract,
    rule_contract,
    sanitize_text_fail_closed,
    sha256_bytes,
    sha256_text,
)
from pkg_probatio.payload_closure import canonicalize_tar_bytes, prove_payload
from pkg_probatio.pipeline import certify_lifecycle
from pkg_probatio.recipe_galois import (
    SUPPORTED_ECOSYSTEMS,
    normalize_recipe_manifest,
    parse_version,
    prove_recipe,
    quickxplain,
)
from pkg_probatio.release_notary import (
    CANONICAL_STAGES,
    build_stage_chain,
    key_fingerprint,
    notarize_release,
    sign_approval_token,
)
from pkg_probatio.report import render_ascii_dossier, render_html_dossier, render_svg_dossier
from pkg_probatio.revdep_regress import (
    extract_elf_abi_surface,
    is_surface_compatible,
    probe_cli_surface,
    prove_revdep,
)
from pkg_probatio.rust_bridge import call_python_fallback, call_rust_worker, doctor_status

__version__ = "0.1.0"

__all__ = [
    "CANONICAL_STAGES",
    "MAX_ARCHIVE_BYTES",
    "MAX_CONSTRAINTS",
    "MAX_EXPANSION_RATIO",
    "MAX_STDIN_BYTES",
    "MAX_WIRE_CHARS",
    "SUPPORTED_ECOSYSTEMS",
    "__version__",
    "autopsy_build",
    "build_stage_chain",
    "call_python_fallback",
    "call_rust_worker",
    "canonical_json",
    "canonicalize_tar_bytes",
    "certify_lifecycle",
    "doctor_status",
    "extract_elf_abi_surface",
    "invariant_contract",
    "is_surface_compatible",
    "key_fingerprint",
    "normalize_recipe_manifest",
    "notarize_release",
    "parse_version",
    "probe_cli_surface",
    "prove_payload",
    "prove_recipe",
    "prove_revdep",
    "quickxplain",
    "render_ascii_dossier",
    "render_html_dossier",
    "render_svg_dossier",
    "rule_contract",
    "sanitize_build_log",
    "sanitize_text_fail_closed",
    "sha256_bytes",
    "sha256_text",
    "sign_approval_token",
]
