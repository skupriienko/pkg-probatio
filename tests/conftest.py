"""Pytest configuration keeping Hypothesis state in /tmp with database=None."""

from __future__ import annotations

import tempfile

from hypothesis import settings
from hypothesis.configuration import set_hypothesis_home_dir

set_hypothesis_home_dir(tempfile.mkdtemp(prefix="pkg_probatio_hyp_"))
settings.register_profile("ci", database=None, deadline=None)
settings.load_profile("ci")
