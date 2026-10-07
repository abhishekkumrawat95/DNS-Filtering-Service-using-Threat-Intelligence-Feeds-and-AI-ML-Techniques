#!/usr/bin/env python3
"""
Regenerate every design artifact for DNSF-2 / PLAN-W09-G in dependency order.

    python3 tools/build_all.py

Figures must be built first: both the SRS and the deck embed the PNGs.
"""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))

STEPS = [
    ("build_architecture.py", "context diagram"),
    ("build_wireframes.py", "dashboard wireframes (6 screens)"),
    ("build_storage.py", "ER diagram + schema.sql"),
    ("build_srs.py", "SRS .docx + .md  (embeds the figures above)"),
    ("build_presentation2.py", "Presentation II .pptx  (embeds the figures above)"),
]


def main() -> int:
    for script, what in STEPS:
        print(f"\n==> {script}  —  {what}")
        r = subprocess.run([sys.executable, os.path.join(HERE, script)],
                           cwd=ROOT)
        if r.returncode != 0:
            print(f"\nFAILED: {script} exited {r.returncode}", file=sys.stderr)
            return r.returncode
    print("\nAll artifacts rebuilt.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
