"""
Vercel entrypoint.

Vercel looks for a top-level Flask instance named `app` in index.py at the
project root. The real application lives in backend/app.py, which imports
its sibling modules by bare name, so both backend/ and ml/ go on the path
before importing it.

Local development is unchanged: python backend/app.py
"""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

for folder in ("backend", "ml"):
    path = os.path.join(ROOT, folder)
    if path not in sys.path:
        sys.path.insert(0, path)

from app import app  # noqa: E402,F401
