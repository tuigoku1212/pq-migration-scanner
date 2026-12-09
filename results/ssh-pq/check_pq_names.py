"""Check the scan reports against the hand-made list of post-quantum SSH names.

    python results/ssh-pq/check_pq_names.py              # the committed reports
    python results/ssh-pq/check_pq_names.py OTHER_DIR    # reports made by another version

EXPECTED lists every line, outside comments and tests, where one of the six
libraries writes a hybrid key-exchange name as a complete string literal. It
was built by grepping the clones for the names below and reading each hit.
A line counts as found when the report has a `pq.in-use` finding on it.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).parent

NAMES = (
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)

MINA = "sshd-core/src/main/java/org/apache/sshd/common/kex/BuiltinDHFactories.java"
JSCH = "src/main/java/com/jcraft/jsch/JSch.java"

EXPECTED: dict[str, list[tuple[str, int]]] = {
    "paramiko": [
        ("paramiko/kex_mlkem.py", 54),
        ("paramiko/transport.py", 226),
        ("paramiko/transport.py", 337),
    ],
    "asyncssh": [("asyncssh/kex_dh.py", n) for n in (788, 791, 793, 798, 800)],
    "ssh2": [],
    "jsch": [(JSCH, n) for n in (49, 118, 119, 120, 121, 122, 265)],
    "mina-sshd": [(MINA, n) for n in (607, 608, 609, 610)],
    "x-crypto": [("ssh/common.go", 62)],
}

# Names the libraries build by concatenation. The scanner does not follow data
# flow, so these are known misses, listed here so they are not forgotten.
BUILT_BY_CONCATENATION = {
    "mina-sshd": [(MINA, 611, 'SNTRUP761_25519_SHA512 + "@openssh.com"')],
}


def main(scans: Path) -> int:
    found_total = expected_total = 0
    for repo, expected in EXPECTED.items():
        report = json.loads((scans / f"{repo}.json").read_text())
        pq_lines = {
            (f["path"], f["line"]) for f in report["findings"] if f["rule_id"] == "pq.in-use"
        }
        found = [loc for loc in expected if loc in pq_lines]
        found_total += len(found)
        expected_total += len(expected)
        counts = f"{len(found)}/{len(expected)} names found, {len(pq_lines)} pq.in-use lines"
        print(f"{repo:10} {counts}")
        for path, line in expected:
            if (path, line) not in pq_lines:
                print(f"           missed {path}:{line}")
        for path, line, code in BUILT_BY_CONCATENATION.get(repo, []):
            print(f"           not a literal (known miss) {path}:{line}  {code}")
    print(f"total      {found_total}/{expected_total}")
    return 0 if found_total == expected_total else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "scans"))
