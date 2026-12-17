# Changelog

## 0.2.0 (2026-12-17)

- NIST P-256 has one name in every report. Findings on an elliptic curve now
  carry the curve, normalised: `secp256r1`, `prime256v1`, `nistp256`,
  `ecdsa-sha2-nistp256`, `ES256`, `elliptic.P256()`, `ec.SECP256R1()`,
  `tls.CurveP256` and the OID `1.2.840.10045.3.1.7` all report `P-256`
  (likewise `P-384`, `P-521`). `secp256k1` (`ES256K`) and the brainpool curves
  keep their own names. The curve is in the JSON (`curve`), SARIF
  (`properties.curve` and the message), text output and CBOM
  (`algorithmProperties.curve`; elliptic-curve components are now split by
  curve, e.g. `crypto/algorithm/ecdh/key-agree/P-256`).
- New rule `ec.curve` for a curve named on its own, which 0.1.1 missed unless
  a recognised API call sat on the same line: `"prime256v1"` or the OID in a
  string or config value, `curve: P-256`, Caddy's `key_type p256`, constants
  such as `ECDSA_P256`, `ECDH_P256`, `ECC_NIST_P256` and `EC_SIGN_P256_SHA256`,
  Bouncy Castle `SECObjectIdentifiers.secp256r1`, Nimbus `Curve.P_256` and Go
  `asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}`. Short names (`P-256`,
  `p256`) still need a curve or key-type keyword on the line.
- `EC PARAMETERS` PEM blocks report their curve.
- Fix: java-jwt `Algorithm.ECDSA256K` (secp256k1) was reported as
  `Algorithm.ECDSA256`, which reads as P-256.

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
