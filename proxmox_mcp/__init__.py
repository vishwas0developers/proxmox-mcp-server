"""Loads .env before any submodule reads its settings (they are read once, at import time).

The .env is looked for upward from this package's folder, so a clone's .env applies wherever the
server is started from. PROXMOX_DOTENV=0 skips it: the environment alone configures the server (the
test suite and the lab smoke test use it, so a developer's real .env can't leak in).
"""

import os
from pathlib import Path

from dotenv import load_dotenv

if os.getenv("PROXMOX_DOTENV", "1").strip().lower() not in ("0", "false", "no", "off"):
    # An explicit path: during a package import under `python -m`, python-dotenv's own lookup
    # would start from the current directory instead.
    _here = Path(__file__).resolve().parent
    load_dotenv(
        next(
            (d / ".env" for d in (_here, *_here.parents) if (d / ".env").is_file()),
            _here / ".env",  # none found: loads nothing
        )
    )
