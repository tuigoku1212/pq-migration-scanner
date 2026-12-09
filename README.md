# pq-migration-scanner

> *"If we had to move off RSA and elliptic curves, which files would we touch,
> and which of them first?"*

Most teams cannot answer that from memory. The algorithms sit in a TLS config,
a JWT library call, an SSH host key, a certificate in `testdata/`. This tool
walks a source tree, lists every place that uses quantum-vulnerable public-key
cryptography (RSA, DSA, DH, ECDH, ECDSA, EdDSA, X25519/X448), and sorts the
list by what each key *does*, because that decides the order of work:

1. **Key exchange and encryption** first. Traffic recorded today can be
   decrypted once a large quantum computer exists ("harvest now, decrypt
   later"). The replacement is ML-KEM (FIPS 203), usually as a hybrid such as
   X25519MLKEM768 in TLS.
2. **Signatures and authentication** second. A forgery needs a quantum computer
   at the time of use, so there is more time, except for long-lived keys. The
   replacements are ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).
3. **Usage not visible** last: a key is generated or loaded here, and its use is
   somewhere else.

Using RSA or ECC today is normal. The output is an inventory for planning, not a
list of vulnerabilities.

## What a result looks like

Caddy's TLS module at commit `23ef0d1` (output shortened, lines marked `...`
removed):

```text
$ pqscan modules/caddytls
pq-migration-scanner 0.1.1
scanned 24 files under modules/caddytls (go 24; tests excluded)

Quantum-vulnerable public-key crypto: 25 locations in 5 files
  high    key exchange / encryption       18  <- harvest now, decrypt later
  medium  signature / authentication       6
  low     usage not determined             1
...
Already post-quantum or hybrid: 2

Locations
...
  modules/caddytls/values.go
    53:2      high   ECDH             TLS cipher suite with ECDHE key exchange (tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)  [go.tls, high confidence]
...
    114:2     info   hybrid PQ KEM    hybrid post-quantum TLS group (tls.X25519MLKEM768)  [pq.in-use, high confidence]
    115:2     high   X25519/X448      TLS X25519 group (tls.X25519)  [go.tls, high confidence]
    116:2     high   ECDH             TLS ECDH group (tls.CurveP256)  [go.tls, high confidence]
...
Migration notes
  TLS key exchange:
    TLS key exchange with classical groups or suites only. Where both ends support it, offer the
    hybrid group X25519MLKEM768 (ML-KEM-768 combined with X25519) ahead of the classical groups;
    recent TLS stacks such as Go 1.24+ and OpenSSL 3.5+ support it.
...
```

Caddy already offers the hybrid group first; the classical groups listed next to
it are the fallbacks a peer without ML-KEM still negotiates. The
[trial run on four public projects](results/) (paramiko, jose, Caddy, jjwt)
has the full numbers and a hand-checked sample: 37 of 40 findings were correct.
A [second study](results/ssh-pq/) looks for post-quantum key exchange in six
SSH libraries. Five of them offer it, and the scanner finds all 20 places where
they name it. That needed a fix in 0.1.1: 0.1.0 missed the five in asyncssh.

## Run it

Python 3.11 or newer; no runtime dependencies. It is not on PyPI yet, so
install from a clone:

```sh
git clone https://github.com/tuigoku1212/pq-migration-scanner
uv tool install ./pq-migration-scanner      # or: pipx install ./pq-migration-scanner

pqscan                     # scan the current directory, text report
pqscan src/ deploy/        # several paths
pqscan -f json -o pq.json  # machine-readable
pqscan --list-rules        # what it looks for
```

`pq-migration-scanner` is the same command under its long name.

## Reading the result

Every finding carries a rule id, an algorithm family, a usage class, a file,
line and column, a one-line snippet, a confidence and a severity.

- **Severity is migration urgency**, derived from usage: `high` for key
  exchange or encryption, `medium` for signatures, `low` when the use is not
  visible, `info` for algorithms that are already post-quantum or hybrid.
- **Confidence** says how sure the scanner is about the algorithm: `high` for
  an unambiguous API call or a parsed key, `medium` for a bare reference or a
  name that needs context, `low` for an import with no recognised call.
- **Snippets never contain key material.** Base64 and hex runs are replaced by
  `<redacted>`; a PEM block is reported as its label (`PEM block: EC PRIVATE
  KEY`) and an SSH key as `ssh-ed25519 <key redacted>`.

Post-quantum and hybrid algorithms (ML-KEM, ML-DSA, SLH-DSA,
X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519-sha512, ...) are
reported as already migrated, so the inventory shows progress as well as work.

## What it recognises

| Source | Recognised |
|---|---|
| Python (parsed with `ast`, imports and aliases resolved) | pyca/cryptography, PyCryptodome/Cryptodome, `rsa`, paramiko keys and key exchanges, PyJWT and python-jose algorithms, python-ecdsa, PyNaCl, pyOpenSSL, `ssl.set_ecdh_curve` |
| JavaScript / TypeScript | Node `crypto` (key generation, sign/verify, ECDH, DH, RSA encrypt), WebCrypto algorithm names, jsonwebtoken / jose algorithms, node-forge, node-rsa, elliptic, tweetnacl, noble |
| Go | `crypto/rsa`, `ecdsa`, `ecdh`, `elliptic`, `ed25519`, `dsa`, `x509` key types, `crypto/tls` curves, cipher suites and `CurvePreferences`, `golang.org/x/crypto/ssh`, `curve25519`, `nacl`, JWT libraries, `crypto/mlkem` |
| Java / Kotlin (lighter) | `KeyPairGenerator`, `KeyFactory`, `Signature`, `KeyAgreement`, `Cipher` and `KEM` `getInstance` strings, parameter specs, Bouncy Castle lightweight classes, JOSE constants |
| Config files | JWK/JWKS `kty`/`alg`, JOSE `alg` values, TLS cipher suites and group lists (nginx, Apache, OpenSSL, Caddyfile, YAML, TOML, ...), SSH `KexAlgorithms`/`HostKeyAlgorithms`, `GODEBUG=tlsmlkem=0` |
| Key files and embedded keys | PEM keys, parameters, certificates and CSRs (the algorithm is read from the DER structure), DER files, OpenSSH public and private keys, RFC 4716 SSH keys |

`pqscan --list-rules` prints the 30 rules; the SARIF output carries each
rule's full description and expected precision.

## In CI and code scanning

`--fail-on` turns the inventory into a gate. `--fail-on high` fails the build
only on classical key exchange or encryption; `--fail-on medium` also on
signatures. Already-migrated algorithms never fail a build. Exit codes: 0 clean,
1 findings at or above the threshold, 2 usage error.

SARIF output works with GitHub code scanning:

```yaml
name: pq-inventory
on: [push]
permissions:
  contents: read
  security-events: write
jobs:
  inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10.4.1
      - run: uvx --from git+https://github.com/tuigoku1212/pq-migration-scanner pqscan . -f sarif -o pqscan.sarif
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: pqscan.sarif
          category: pq-migration-scanner
```

The SARIF results are `warning` (key exchange, signatures) or `note` (usage
unknown) and carry no `security-severity`, so code scanning lists them without
presenting them as vulnerabilities. `-f cbom` writes a CycloneDX 1.6
cryptographic bill of materials: one component per algorithm family and
primitive, with every location as evidence.

## Keeping the noise down

- Tests and fixtures are skipped unless `--include-tests` is given; directories
  such as `tests/`, `testdata/`, `__tests__/`, `test-*` and files such as
  `*_test.go` or `*.spec.ts` count as tests.
- `.gitignore` files are respected, plus a `.pqscanignore` at the root and any
  number of `--exclude PATTERN` options (gitignore syntax). `vendor/`,
  `node_modules/`, `.git/`, virtual environments, build output, lock files and
  minified JavaScript are always skipped.
- `--min-confidence medium` drops import-only and other weak findings.
- Inline suppression: a comment containing `pqscan: ignore` silences its line,
  `pqscan: ignore-next-line` the line below, and `pqscan: ignore-file` within
  the first ten lines a whole file. Suppressed counts are still reported.

## Limits

- It reads source, not running systems. Certificates on servers, keys in a
  vault and the libraries under `node_modules/` are outside its view; only your
  calls into those libraries are listed.
- It matches APIs and names; it does not follow data flow. An algorithm name
  that reaches `getInstance` through a variable is found at the constant, or
  not at all.
- Usage is inferred from the API. Generic key generation and loading are
  "usage not determined" until you look at the caller.
- The classical half of a hybrid implementation (the X25519 inside an
  ML-KEM + X25519 key exchange, for example) is reported as classical.
- Precision was measured on four projects (37 of 40 correct, see
  [`results/`](results/)). Recall was measured only for post-quantum
  key-exchange names in six SSH libraries (20 of 20, see
  [`results/ssh-pq/`](results/ssh-pq/)). Names built by concatenation, such
  as `b'ecdh-sha2-' + curve_id`, are missed, so recall for classical
  algorithms is lower and has not been measured.

## Background

NIST published ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in
August 2024. The draft transition plan in NIST IR 8547 proposes deprecating
quantum-vulnerable public-key algorithms at the 112-bit security level after
2030 and disallowing all of them after 2035. The migration hints in the report stay
conservative: ML-KEM-768 and hybrid X25519MLKEM768 for key exchange, ML-DSA-65
or SLH-DSA for signatures, and algorithm agility where standards are still
drafts (post-quantum JOSE, SSH signatures).

## Development

```sh
uv sync                     # Python 3.11+; installs pytest, ruff and test-only libraries
uv run pytest               # fixtures, key parsing, SARIF/CBOM structure, CLI
uv run ruff check . && uv run ruff format --check .
uv run pqscan . --fail-on low   # the scanner's own code must come out clean
```

Test fixtures are synthetic. Each fixture line states the finding it expects
(`# expect: py.cryptography rsa signature`), and the tests compare exactly, so
both a missed finding and an extra one fail. Keys used in tests are generated
at test time and never committed.

## License

MIT. See [LICENSE](LICENSE).
