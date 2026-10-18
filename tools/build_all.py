#!/usr/bin/env python3
"""
Regenerate every design artifact, in dependency order.

    python3 tools/build_all.py

Figures must be built first: both the SRS documents and the deck embed the
PNGs. The resolver SRS embeds the three resolver figures, so they are built
before it.

Order
    1  build_architecture.py   context diagram
    2  build_wireframes.py     dashboard wireframes (6 screens)
    3  build_storage.py        ER diagram + schema.sql
    4  build_srs.py            feed / dashboard SRS .docx + .md
    5  build_presentation2.py  Presentation II .pptx
    6  build_resolver_design.py  resolver figures R-1, R-2, R-3
    7  build_resolver_srs.py     resolver SRS + interface review + SQL
    8  check_resolver_amendments.py  dry-run of the proposed SQL amendments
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
    ("build_resolver_design.py",
     "resolver figures R-1 / R-2 / R-3  (use case, component, sequence)"),
    ("build_resolver_srs.py",
     "resolver SRS .docx + .md, interface review record, SQL amendments"),
    ("check_resolver_amendments.py",
     "dry-run of the proposed query_log amendments on a throwaway copy"),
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
