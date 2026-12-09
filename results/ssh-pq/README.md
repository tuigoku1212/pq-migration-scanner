# Post-quantum key exchange in six SSH libraries, 4 December 2026

SSH is a clear case of "harvest now, decrypt later": a recorded session can be
decrypted once a large enough quantum computer exists, unless its key exchange
was already post-quantum. OpenSSH made a hybrid exchange its default in 9.0
(`sntrup761x25519-sha512@openssh.com`) and switched the default to
`mlkem768x25519-sha256` in 10.0. Many programs do not use OpenSSH, though; they
embed an SSH library. This study asks two questions:

1. Which widely used SSH libraries already offer a hybrid post-quantum key
   exchange, and do they prefer it by default?
2. Does the scanner see it? The [first trial](../) measured precision only.
   Here a hand-made answer key makes it possible to measure recall, for one
   narrow but important kind of finding.

The second question found a bug: version 0.1.0 missed every post-quantum name
in asyncssh. Version 0.1.1 fixes it, and all numbers below come from 0.1.1.

## Targets

| Library | Language | Commit | Commit date | Files scanned |
|---|---|---|---|---:|
| [paramiko/paramiko](https://github.com/paramiko/paramiko) | Python | `0e9ccb91e0f9a68f2587233d523ad7fe46e730fe` | 2026-10-17 | 58 |
| [ronf/asyncssh](https://github.com/ronf/asyncssh) | Python | `352f2ff455814513310a839e4a6a9014bfd3eab6` | 2026-12-03 | 115 |
| [mscdex/ssh2](https://github.com/mscdex/ssh2) | JavaScript | `320c624f2d998bf689d56dfa430d7f47e9b95540` | 2026-11-29 | 25 |
| [mwiede/jsch](https://github.com/mwiede/jsch) | Java | `ba3b5f680ac881a98d89a8a459c39551c5f99589` | 2026-12-03 | 350 |
| [apache/mina-sshd](https://github.com/apache/mina-sshd) | Java | `19b0977d48f964a08aab8116298d24b717ad02fa` | 2026-11-24 | 1,108 |
| [golang/crypto](https://github.com/golang/crypto) (`x/crypto/ssh`) | Go | `168022f7de66ec01f60c29eac0e1d2012ebde88c` | 2026-12-01 | 170 |

Each repository was shallow-cloned, left unmodified and scanned from its root
with `pqscan . -f json`. Test code is skipped, which is the scanner's default.
Each scan took between 0.2 and 1.1 seconds. The reports are in
[`scans/`](scans/), trimmed only by dropping the repeated migration-note text
(each finding keeps its `hint_id`).

## Answer key, read from the source

| Library | Hybrid exchanges implemented | Preferred by default? | Turned on when |
|---|---|---|---|
| paramiko | `mlkem768x25519-sha256` | Yes, put first in `_preferred_kex` (`transport.py:225-226`) | the installed `cryptography` supports ML-KEM (`KexMLKEM768X25519.is_available()`) |
| asyncssh | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512` (also under its `@openssh.com` name) | Yes, registered as defaults ahead of the classical exchanges (`kex_dh.py:786-807`) | ML-KEM: `cryptography` supports it, or liboqs is installed. sntrup761: liboqs only (`crypto/pq.py:187-209`) |
| ssh2 | none | No. The default list starts with `curve25519-sha256` (`lib/protocol/constants.js:35-54`) | |
| jsch | all five | `mlkem768x25519-sha256` only, first in the default `kex` list (`JSch.java:47-49`). The other four are implemented but not in the default list | ML-KEM through the JDK on Java 24 or newer, otherwise Bouncy Castle (`JSch.java:124-130`). sntrup761 through Bouncy Castle (`JSch.java:131`) |
| mina-sshd | all five | Yes, all five lead `DEFAULT_KEX_PREFERENCE`, sntrup761 first (`BaseBuilder.java:88-94`) | the ML-KEM classes load (`MLKEM.java:81-85`). sntrup761 is also off in FIPS mode (`SNTRUP761.java:44-47`) |
| x/crypto/ssh | `mlkem768x25519-sha256` | Yes, first in `defaultKexAlgos` (`common.go:98-99`) | always; it uses the standard library's `crypto/mlkem` |

Five of the six libraries can already negotiate a hybrid post-quantum key
exchange, and four put it first by default. The "turned on when" column
matters for anyone auditing a deployment. In paramiko, asyncssh, jsch and
mina-sshd the hybrid exchange silently drops out of the offer when the crypto
backend lacks ML-KEM, and the connection falls back to X25519 or ECDH. A
source scan cannot tell which backend a server has installed. ssh2 has no
post-quantum exchange at this commit. A Node.js program that needs one has to
use another library or put OpenSSH in front.

Signatures are all classical in all six: RSA, ECDSA and Ed25519 host and user
keys. That matches SSH as a whole. Post-quantum SSH signatures are not yet
standardised, so the signature findings mark future work rather than
something to fix now.

## What the scanner found

Counts are findings (one per line, family and usage). For golang/crypto only
`ssh/` is counted. The full report also covers `acme/`, `ocsp/` and the
other packages in the module.

| Library | Findings | Quantum-vulnerable | of which key exchange | PQ-ready |
|---|---:|---:|---:|---:|
| paramiko | 134 | 131 | 33 | 3 |
| asyncssh | 110 | 96 | 12 | 14 |
| ssh2 | 128 | 128 | 33 | 0 |
| jsch | 214 | 196 | 30 | 18 |
| mina-sshd | 69 | 63 | 21 | 6 |
| x/crypto/ssh | 121 | 112 | 16 | 9 |

The PQ-ready column agrees with the answer key: every library that implements
a hybrid exchange has PQ-ready findings, and ssh2 has none. The counts differ
between libraries because some write the name once and others write it in
several tables. jsch, for example, names each exchange in its default list, its
class map and its availability check.

### Recall on post-quantum names

To measure recall I grepped each clone for the five hybrid names and read every
hit. That gave 20 lines, outside comments and tests, where a name is written
as a complete string literal. [`check_pq_names.py`](check_pq_names.py) lists
them and checks the reports.

| Library | Name literals | Found by 0.1.0 | Found by 0.1.1 |
|---|---:|---:|---:|
| paramiko | 3 | 3 | 3 |
| asyncssh | 5 | **0** | 5 |
| ssh2 | 0 | 0 | 0 |
| jsch | 7 | 7 | 7 |
| mina-sshd | 4 | 4 | 4 |
| x/crypto/ssh | 1 | 1 | 1 |
| **Total** | **20** | **15** | **20** |

Mentions in comments and docstrings were left out on purpose. The scanner
ignores them, and they do not change what a program negotiates.

**The bug.** asyncssh writes algorithm names as bytes, as in
`register_kex_alg(b'mlkem768x25519-sha256', ...)`. The Python detector in 0.1.0
looked only at `str` constants, so it missed every name in asyncssh: the five
hybrid exchanges, but also `ssh-rsa`, `ssh-ed25519`, `curve25519-sha256` and the
rest. On 0.1.0 asyncssh had 48 findings and none of them post-quantum. A
reader would have concluded that asyncssh has no post-quantum key exchange,
which is the opposite of the truth. Version 0.1.1 reads bytes literals that
are plain ASCII and skips binary data such as DER prefixes. It adds 62
findings in asyncssh and changes nothing in the other five reports. A test
fixture (`tests/fixtures/python/ssh_bytes_names.py`) keeps it fixed.

**The 62 added findings were all checked by hand**, not sampled. All 62 are
correct: each names the algorithm the scanner says, with the right usage.
Most are RSA, ECDSA, EdDSA and DSA signature names in algorithm tables and
comparisons such as `sig_algorithm == b'ssh-rsa'`. Six are ML-KEM parameter
tables in `crypto/pq.py`, and the rest are the key-exchange registrations in
`kex_dh.py`.

### Remaining misses

- **Names built by concatenation.** mina-sshd defines
  `SNTRUP761_25519_SHA512_OPENSSH = SNTRUP761_25519_SHA512 + "@openssh.com"`
  (`BuiltinDHFactories.java:611`). asyncssh builds its classical names the
  same way: `b'ecdh-sha2-' + curve_id` and `b'diffie-hellman-' + name`. That is
  why asyncssh shows only 12 classical key-exchange findings while the other
  libraries show 16 to 33. The scanner does not follow data flow, so it sees
  the parts but not the whole name. This is a known limit, also listed in
  `check_pq_names.py`.
- **References through enums.** mina-sshd's default preference list refers to
  `BuiltinDHFactories.mlkem768x25519` and similar enum members
  (`BaseBuilder.java:88-94`). Those lines are not reported. The definitions
  are, at `BuiltinDHFactories.java:607-610` and in `BuiltinKEM.java`.
- **The classical half of a hybrid** is still reported as classical. Examples
  are the X25519 calls inside x/crypto's `ssh/mlkem.go:65` and paramiko's
  `kex_mlkem.py:84`, and `curve_name = "X25519"` in jsch's
  `DH25519MLKEM768.java:33`. These findings are correct but need no migration
  work.

## Limits of this study

- Recall was measured for one kind of finding: hybrid key-exchange names
  written as literals. It says nothing about recall for classical algorithms
  in general. The concatenation case above shows that recall there is lower.
- The answer key is one person's reading of six codebases, checked line by
  line for the 20 literals. It is not checked against running servers.
- A source scan shows what a library can offer, not what a deployment
  negotiates. That depends on the crypto backend (see "Turned on when"), on
  configuration, and on the peer.

## Reproduce

```sh
git clone --depth 1 https://github.com/ronf/asyncssh
git -C asyncssh fetch --depth 1 origin 352f2ff455814513310a839e4a6a9014bfd3eab6
git -C asyncssh checkout --detach FETCH_HEAD
cd asyncssh && pqscan . -f json -o asyncssh.json
```

Do the same for the other five, with the commits in the table. Then run
`python results/ssh-pq/check_pq_names.py DIR`, where `DIR` holds the six
reports named as in [`scans/`](scans/). To see the 0.1.0 miss, install tag
`v0.1.0` and repeat the scan.
