#!/usr/bin/env python3
"""Re-export of the publisher's server-side policy gate (`publisher/vibe_publisher/lint.py`).

The canonical linter now ships inside the `vibe-publisher` container, where it is enforced
before any provisioning or deployment. This shim keeps the Z3 suite, tests, and eval
graders importing `vibe_lint` from `formal-proofs/` without duplicating code.
"""

from __future__ import annotations

from pathlib import Path
import sys

_PUBLISHER_DIR = Path(__file__).resolve().parent.parent / "publisher"
if str(_PUBLISHER_DIR) not in sys.path:
    sys.path.insert(0, str(_PUBLISHER_DIR))

from vibe_publisher.lint import *  # noqa: E402,F401,F403
from vibe_publisher.lint import (  # noqa: E402,F401
    CANONICAL_NAME_RE,
    lint_bundle,
    lint_service_manifest,
    lint_source_tree,
    main,
)

if __name__ == "__main__":
    raise SystemExit(main())
