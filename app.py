
#!/usr/bin/env python3
"""One-command launcher for the Glory control plane.

    python app.py

The dashboard listens on ``WEB_HOST`` / ``PORT`` (defaults to 0.0.0.0:8000).
The first-boot admin password is printed once to stdout.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from control_plane.main import main  # noqa: E402


if __name__ == "__main__":
    main()
