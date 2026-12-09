# Trial run: four public repositories, 3 December 2026

> A second study, [post-quantum key exchange in six SSH libraries](ssh-pq/)
> (4 December 2026), measures recall on post-quantum names.

This is a migration inventory of four well-known open-source projects, made to
see whether the scanner's output is accurate and useful on real code. It is
**not** a vulnerability report. Every project below uses RSA and elliptic-curve
cryptography because that is what SSH, TLS and JOSE use today; that is normal
and correct. The question an inventory answers is *where* those algorithms sit
and which places matter first once a migration to ML-KEM (FIPS 203) and ML-DSA
(FIPS 204) is planned.

## Targets

| Project | Language | Commit | Commit date | Files scanned |
|---|---|---|---|---|
| [paramiko/paramiko](https://github.com/paramiko/paramiko) | Python | `0e9ccb91e0f9a68f2587233d523ad7fe46e730fe` | 2026-10-17 | 108 |
| [panva/jose](https://github.com/panva/jose) | TypeScript | `2e6cbfb3559ff5c791d6d6de794c860908c48283` | 2026-12-03 | 159 |
| [caddyserver/caddy](https://github.com/caddyserver/caddy) | Go | `23ef0d17ecbf79da414e48e2918886d4d1356d34` | 2026-12-02 | 455 |
| [jwtk/jjwt](https://github.com/jwtk/jjwt) | Java | `fb71496164c71442d08adec4571d9616ed5e1b8d` | 2026-09-03 | 462 |

Each repository was shallow-cloned, left unmodified, and scanned from its root
with `pqscan . --include-tests -f json` (scanner version 0.1.0, the commit that
adds this directory). Every scan finished in under a second. The reports are in
[`scans/`](scans/), trimmed only by replacing the repeated migration-note text
with its `hint_id`.

## Headline numbers

Counts are findings (one per line, family and usage). "PQ-ready" means a
post-quantum or hybrid algorithm is already there.

| Project | Findings | Quantum-vulnerable | Key exchange / encryption | Signature / auth | Usage not determined | PQ-ready |
|---|---:|---:|---:|---:|---:|---:|
| paramiko | 443 | 439 | 87 | 298 | 54 | 4 |
| jose | 601 | 548 | 182 | 292 | 74 | 53 |
| Caddy | 66 | 64 | 23 | 35 | 6 | 2 |
| jjwt | 109 | 109 | 27 | 61 | 21 | 0 |
| **Total** | **1,219** | **1,160** | **319** | **686** | **155** | **59** |

By algorithm family (quantum-vulnerable findings only):

| Family | paramiko | jose | Caddy | jjwt | Total |
|---|---:|---:|---:|---:|---:|
| RSA | 183 | 220 | 12 | 49 | 464 |
| ECDSA | 84 | 120 | 18 | 18 | 240 |
| ECDH | 18 | 99 | 18 | 6 | 141 |
| EdDSA (Ed25519/Ed448) | 49 | 40 | 2 | 14 | 105 |
| EC, use not visible | 32 | 46 | 0 | 9 | 87 |
| X25519/X448 | 19 | 19 | 5 | 13 | 56 |
| Finite-field DH | 50 | 0 | 0 | 0 | 50 |
| DSA | 0 | 0 | 1 | 0 | 1 |
| Not determined | 4 | 4 | 8 | 0 | 16 |

The libraries (jose, jjwt, paramiko) have many findings because implementing
algorithms is their job; an application that only *uses* one of them usually
has a handful of call sites. Caddy is closer to an application: 64 findings in
455 files.

## Tests and production code

The scanner marks a finding as test code by path (`tests/`, `testdata/`,
`*_test.go`, `*.spec.ts`, `src/test/`, ...). Quantum-vulnerable findings:

| Project | Production | Tests | Note |
|---|---:|---:|---|
| paramiko | 131 | 308 | |
| jose | 274 | 274 | jose keeps its cross-runtime test suite in `tap/`, which the scanner does not recognise by name. Without `tap/`: 101 production findings (81 in `src/`, 14 in `cookbook/`, 6 in `tools/`). |
| Caddy | 39 | 25 | `caddytest/` holds test certificates and keys; without it, 33. |
| jjwt | 59 | 50 | |

By default (without `--include-tests`) the scanner skips test paths, which is
the right view for planning; `--exclude tap/` handles project-specific layouts.

## What stood out

**paramiko** already speaks hybrid post-quantum SSH. `paramiko/kex_mlkem.py`
implements `mlkem768x25519-sha256`, and `paramiko/transport.py:225-226` puts it
first in `_preferred_kex` when the installed `cryptography` build supports it.
The classical exchanges remain as fallbacks in the same list
(`transport.py:216-224`): `ecdh-sha2-nistp256/384/521`,
`diffie-hellman-group16-sha512`, `diffie-hellman-group14-sha256`, group
exchange and `curve25519-sha256@libssh.org`. Signatures are all classical:
RSA, ECDSA and Ed25519 key classes (`rsakey.py`, `ecdsakey.py`,
`ed25519key.py`), the preferred public-key algorithms in
`transport.py:207-214` and the key-type table in `transport.py:312-323`.
That matches the state of SSH generally: hybrid key exchange is deployed,
post-quantum SSH signatures are not yet standardised.

**jose** supports ML-DSA-44/65/87 for JWS (`src/lib/jws_algorithms.ts:90-92`,
`src/key/generate_key_pair.ts:34-36`, the `AKP` key type in
`src/types.d.ts`). Its JWE key management is classical: RSA-OAEP and ECDH-ES
(`src/lib/jwe_algorithms.ts:128-135`, `src/lib/key_management.ts`). For a
system that encrypts tokens with JWE, those are the higher-priority locations,
because encrypted data can be recorded now and decrypted later. The library
has no ML-KEM-based JWE algorithm at this commit, so for now the useful step is
keeping the algorithm configurable rather than hard-coded.

**Caddy** puts the hybrid group first in its TLS defaults:
`modules/caddytls/values.go:114-116` lists `tls.X25519MLKEM768`, `tls.X25519`,
`tls.CurveP256`, and the name map at lines 88-92 accepts `x25519mlkem768`. The
classical groups next to it are reported separately, which is accurate: a peer
without ML-KEM still negotiates them. The ECDHE cipher suites at lines 53-70
only apply to TLS 1.2 connections. Six low-confidence findings mark where
certificate key pairs are loaded from files (`tls.X509KeyPair`,
`tls.LoadX509KeyPair`); the key type is decided by whatever certificate is
deployed, so those lines are where an operator checks the actual inventory.

**jjwt** has no post-quantum algorithm at this commit. Its JWE key algorithms
are RSA1_5, RSA-OAEP, RSA-OAEP-256 and ECDH-ES with key wrapping
(`api/src/main/java/io/jsonwebtoken/Jwts.java:690-927`,
`impl/.../StandardKeyAlgorithms.java:36-40`); signatures are RS/PS/ES and
EdDSA. Much of jjwt passes JCA algorithm names through variables (a generic
`JcaTemplate`), so the findings point at the named constants rather than at
the `getInstance` calls.

## Precision

**Method.** After the last detector change, ten findings per repository were
drawn at random (Python `random.Random(2026)`, findings sorted by path, line,
rule and family first). [`draw_sample.py`](draw_sample.py) re-draws the same
40 from the committed reports. Each was checked by hand against the source. A
finding counts as a true positive when the named algorithm really is
referenced at that line and the usage class is right or "not determined".

**Result: 37 of 40 true positives (92.5%; 95% Wilson interval 80% to 97%).**
Production-path findings: 19 of 20. Test-path findings: 18 of 20.

| # | Location | Rule | Family / usage | Verdict |
|---:|---|---|---|---|
| 1 | paramiko `paramiko/pkey.py:213` | py.paramiko | rsa / signature | yes |
| 2 | paramiko `tests/auth.py:216` | ssh.algorithm | rsa / signature | yes |
| 3 | paramiko `tests/test_hostkeys.py:128` | ssh.algorithm | rsa / signature | yes |
| 4 | paramiko `tests/test_kex.py:68` | py.cryptography | ec / not determined | yes (it is an ECDH test key) |
| 5 | paramiko `tests/test_pkey.py:149` | py.paramiko | rsa / signature | yes |
| 6 | paramiko `tests/test_util.py:35` | key.openssh-public | rsa / signature | yes |
| 7 | paramiko `paramiko/kex_mlkem.py:84` | py.cryptography | xdh / key exchange | yes, but it is the X25519 half of the hybrid |
| 8 | paramiko `paramiko/transport.py:319` | ssh.algorithm | ecdsa / signature | yes |
| 9 | paramiko `tests/test_kex.py:417` | py.paramiko | dh / key exchange | yes |
| 10 | paramiko `tests/test_pkey.py:50` | key.openssh-public | rsa / signature | yes |
| 11 | jose `test/root_facades.test.ts:57` | pq.in-use | ml-dsa / signature | yes |
| 12 | jose `test/jwk/key_input.test.ts:56` | jose.alg | ecdsa / signature | yes |
| 13 | jose `test/root_facades.test.ts:466` | jose.alg | ecdh / key exchange | yes |
| 14 | jose `test/root_facades.test.ts:48` | jose.alg | rsa / signature | yes |
| 15 | jose `test/jwks/remote.test.ts:153` | jose.alg | rsa / signature | yes |
| 16 | jose `tools/bundle-report.js:35` | pq.in-use | ml-dsa / signature | yes (a build tool's list of algorithm names) |
| 17 | jose `test/jwk/thumbprint.test.ts:79` | jose.alg | rsa / signature | yes |
| 18 | jose `tap/pem.ts:22` | jose.alg | ecdsa / signature | yes (test harness, counted as production) |
| 19 | jose `cookbook/jwe.mjs:23` | jose.alg | rsa / key exchange | yes |
| 20 | jose `src/types.d.ts:18` | jose.alg | ecdsa / signature | yes |
| 21 | Caddy `caddytest/integration/acmeserver_test.go:178` | go.stdlib | ecdsa / signature | yes |
| 22 | Caddy `modules/caddytls/connpolicy_test.go:543` | tls.groups | xdh / key exchange | **no**: a negative test; Caddy rejects `"X25519"` as an unknown curve name |
| 23 | Caddy `caddytest/integration/acmeserver_test.go:89` | go.stdlib | ecdsa / signature | yes |
| 24 | Caddy `modules/caddyhttp/reverseproxy/httptransport.go:809` | go.tls | not determined / signature | yes (client certificate loaded from a file) |
| 25 | Caddy `admin_test.go:1204` | key.certificate | not determined / signature | yes (truncated test certificate) |
| 26 | Caddy `modules/caddytls/values.go:68` | go.tls | ecdh / key exchange | yes |
| 27 | Caddy `modules/caddytls/values.go:90` | go.tls | ecdh / key exchange | yes |
| 28 | Caddy `modules/caddytls/values.go:53` | go.tls | ecdh / key exchange | yes |
| 29 | Caddy `modules/caddypki/crypto.go:20` | go.import | ecdsa / signature | yes, but only the import line (the uses are type switches) |
| 30 | Caddy `modules/caddytls/values.go:91` | go.tls | ecdh / key exchange | yes |
| 31 | jjwt `impl/.../EdSignatureAlgorithm.java:30` | jose.alg | eddsa / signature | yes |
| 32 | jjwt `api/.../SignatureAlgorithm.java:118` | java.jose | ecdsa / signature | yes |
| 33 | jjwt `impl/.../ProvidedPrivateKeyBuilder.java:50` | java.jca | ecdsa / signature | yes |
| 34 | jjwt `api/.../security/Jwks.java:256` | java.jca | xdh / key exchange | yes |
| 35 | jjwt `impl/.../EdwardsCurve.java:53` | java.jca | eddsa / signature | yes |
| 36 | jjwt `impl/.../EdwardsCurve.java:297` | java.jca | xdh / key exchange | yes |
| 37 | jjwt `tdjar/.../JavaReadmeTest.java:278` | java.jose | ecdsa / signature | **no**: the `ES512` key pair is used for ECDH-ES encryption in this test |
| 38 | jjwt `impl/.../JwkConverter.java:97` | java.jca | rsa / not determined | **no**: `"RSA"` is a word in a display string |
| 39 | jjwt `impl/src/test/resources/.../X448.crt.pem:16` | key.certificate | xdh / key exchange | yes |
| 40 | jjwt `impl/src/test/resources/.../ES512.crt.pem:16` | key.certificate | ecdsa / signature | yes |

Three of the true positives are correct but of little use to a migration
reviewer (#7 is part of an algorithm that is already hybrid, #16 is tooling,
#29 points at an import). Precision here means "the scanner is right about what
is on that line", not "every line needs work".

This sample says nothing about recall. Misses seen while reviewing:

- Go type references such as `*ecdsa.PublicKey` in a type switch are not
  reported individually; the file shows up once, through a medium-confidence
  import finding (Caddy `modules/caddypki/crypto.go`).
- Third-party key-type enums are not in the rule tables, for example Caddy's
  ACME certificate key types (`certmagic.RSA2048`, `certmagic.P256` in
  `modules/caddytls/values.go`).
- Algorithm names passed through variables reach `getInstance` without a
  literal at the call site (jjwt's `JcaTemplate`); only the named constants are
  found.

## Tuning done before the sample

A first pass over these repositories led to changes, all before the sample
above was drawn: PEM blocks quoted in doc comments or split over concatenated
string literals are now parsed, bare PEM headers used as format checks are no
longer reported, bare Python class references drop to medium confidence, Java
string literals that exactly match a standard JCA name are reported at medium
confidence, XML comments are ignored, an ECDSA call that names its curve is one
finding instead of two, and minified JavaScript is skipped.

## Reproduce

```sh
git clone --depth 1 https://github.com/caddyserver/caddy
git -C caddy fetch --depth 1 origin 23ef0d17ecbf79da414e48e2918886d4d1356d34
git -C caddy checkout --detach FETCH_HEAD
cd caddy && pqscan . --include-tests -f json -o caddy.json
```

Same for the other three with their commit from the table. The SARIF output
of `pqscan . --include-tests -f sarif` for all four projects validates against
the SARIF 2.1.0 JSON schema.
