"""Universal polyglot package-building formal prover and supply-chain release notary."""

from __future__ import annotations

from pkg_probatio.build_autopsy import autopsy_build, sanitize_build_log, window_build_log
from pkg_probatio.conda_adapter import (
    expand_conda_variants,
    load_conda_build_config,
    render_conda_recipe,
)
from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_CONSTRAINTS,
    MAX_EXPANSION_RATIO,
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    RECEIPT_SCHEMA_VERSION,
    canonical_json,
    invariant_contract,
    rule_contract,
    sanitize_text_fail_closed,
    sha256_bytes,
    sha256_text,
)
from pkg_probatio.dlopen_lattice import prove_dlopen
from pkg_probatio.freethread_abi import prove_freethread
from pkg_probatio.payload_closure import (
    canonicalize_archive_with_receipt,
    canonicalize_tar_bytes,
    prove_payload,
    verify_conda_artifact_variant,
)
from pkg_probatio.pipeline import certify_lifecycle
from pkg_probatio.quotient_bisect import bisect_builds, project_quotient_stratum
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
from pkg_probatio.rust_bridge import (
    call_python_fallback,
    call_rust_worker,
    close_persistent_worker,
    doctor_status,
)
from pkg_probatio.script_hermetic import prove_script
from pkg_probatio.wave_pinch import prove_waves
from pkg_probatio.zstd_codec import decompress_zstd, decompress_zstd_pure

__version__ = "0.2.0"

__all__ = [
    "CANONICAL_STAGES",
    "MAX_ARCHIVE_BYTES",
    "MAX_CONSTRAINTS",
    "MAX_EXPANSION_RATIO",
    "MAX_STDIN_BYTES",
    "MAX_WIRE_CHARS",
    "RECEIPT_SCHEMA_VERSION",
    "SUPPORTED_ECOSYSTEMS",
    "__version__",
    "autopsy_build",
    "bisect_builds",
    "build_stage_chain",
    "call_python_fallback",
    "call_rust_worker",
    "canonical_json",
    "canonicalize_archive_with_receipt",
    "canonicalize_tar_bytes",
    "certify_lifecycle",
    "close_persistent_worker",
    "decompress_zstd",
    "decompress_zstd_pure",
    "doctor_status",
    "expand_conda_variants",
    "extract_elf_abi_surface",
    "invariant_contract",
    "is_surface_compatible",
    "key_fingerprint",
    "load_conda_build_config",
    "normalize_recipe_manifest",
    "notarize_release",
    "parse_version",
    "probe_cli_surface",
    "project_quotient_stratum",
    "prove_dlopen",
    "prove_freethread",
    "prove_payload",
    "prove_recipe",
    "prove_revdep",
    "prove_script",
    "prove_waves",
    "quickxplain",
    "render_ascii_dossier",
    "render_conda_recipe",
    "render_html_dossier",
    "render_svg_dossier",
    "rule_contract",
    "sanitize_build_log",
    "sanitize_text_fail_closed",
    "sha256_bytes",
    "sha256_text",
    "sign_approval_token",
    "verify_conda_artifact_variant",
    "window_build_log",
]
