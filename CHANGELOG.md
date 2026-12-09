# Changelog

## 0.1.1 (2026-12-04)

- Fix: the Python detector now reads `bytes` literals that are plain ASCII.
  SSH code often writes algorithm names as bytes (asyncssh:
  `register_kex_alg(b'mlkem768x25519-sha256', ...)`). 0.1.0 missed all of
  them, so asyncssh looked like it had no post-quantum key exchange. Binary
  data such as DER prefixes is still skipped.
- New study in `results/ssh-pq/`: post-quantum key exchange in paramiko,
  asyncssh, ssh2, jsch, mina-sshd and x/crypto/ssh, with an answer key read
  from the source. The scanner finds 20 of the 20 post-quantum name literals.

## 0.1.0 (2026-12-03)

First version.

- Detectors for Python (`ast`), JavaScript/TypeScript, Go, Java/Kotlin, config
  files and key files (PEM, DER, OpenSSH, RFC 4716).
- Findings classified by family, usage (key exchange, signature, not
  determined), confidence and migration urgency; post-quantum and hybrid
  algorithms reported as already migrated.
- Text, JSON, SARIF 2.1.0 and CycloneDX 1.6 CBOM output; `--fail-on` gate.
- Test-path detection, `.gitignore`/`.pqscanignore`/`--exclude`, inline
  `pqscan: ignore` suppression.
- Trial run on paramiko, jose, Caddy and jjwt in `results/`.
