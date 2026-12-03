# Changelog

## 0.1.0 (unreleased)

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
