"""Re-draw the precision sample from the committed scan reports.

    python results/draw_sample.py

Ten findings per repository, Python's random.Random(2026), findings sorted by
(path, line, rule, family) first so the draw does not depend on report order.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

HERE = Path(__file__).parent
REPOS = ("paramiko", "jose", "caddy", "jjwt")
PER_REPO = 10


def draw() -> list[tuple[str, dict]]:
    rng = random.Random(2026)
    sample = []
    for repo in REPOS:
        report = json.loads((HERE / "scans" / f"{repo}.json").read_text())
        findings = sorted(
            report["findings"], key=lambda f: (f["path"], f["line"], f["rule_id"], f["family"])
        )
        sample.extend((repo, f) for f in rng.sample(findings, PER_REPO))
    return sample


if __name__ == "__main__":
    for i, (repo, f) in enumerate(draw(), 1):
        where = f"{f['path']}:{f['line']}"
        tag = " (test)" if f["in_tests"] else ""
        print(f"{i:2} {repo:8} {where:70} {f['rule_id']:18} {f['family']}/{f['usage']}{tag}")
