# pqscan: ignore-file  -- API tables for the Python detector, not crypto use
"""Python detector, built on the ``ast`` module.

Names are resolved through the file's imports, so ``rsa.generate_private_key``
is reported only when ``rsa`` really is ``cryptography...asymmetric.rsa``
(and ``rsa.encrypt`` only when ``rsa`` is the python-rsa package). Type
annotations are skipped; isinstance checks and other references to key types
are reported with medium confidence.

If a public-key module is imported but none of its uses is recognised, one
low-confidence ``py.import`` finding is emitted for the import, so code that
reaches the API in ways the tables do not model is still inventoried.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from pq_migration_scanner.detectors.common import (
    HIGH,
    JOSE_ALGS,
    JOSE_CURVES,
    LOW,
    MED,
    FileContext,
    K,
    S,
    U,
    classify_jwk,
    curve_name,
    member_curve_hit,
    string_literal_hits,
)
from pq_migration_scanner.models import PQ_FAMILIES, Confidence, Usage


@dataclass(frozen=True, slots=True)
class Sym:
    family: str
    usage: Usage
    what: str
    confidence: Confidence = HIGH
    call_only: bool = False
    usage_from_context: bool = False


@dataclass(frozen=True, slots=True)
class Mod:
    rule: str
    label: str
    symbols: dict[str, Sym]
    default: Sym | None = None  # any other symbol of the module
    fallback: Sym | None = None  # import with no recognised use


def _same(names: tuple[str, ...], sym: Sym) -> dict[str, Sym]:
    return dict.fromkeys(names, sym)


ASYM = "cryptography.hazmat.primitives.asymmetric"
_LOADERS = (
    "load_pem_private_key",
    "load_der_private_key",
    "load_pem_public_key",
    "load_der_public_key",
    "load_ssh_private_key",
    "load_ssh_public_key",
)

MODULES: dict[str, Mod] = {
    # --- pyca/cryptography -------------------------------------------------
    f"{ASYM}.rsa": Mod(
        "py.cryptography",
        "cryptography",
        {
            "generate_private_key": Sym("rsa", U, "RSA key generation"),
            **_same(
                ("RSAPublicNumbers", "RSAPrivateNumbers"), Sym("rsa", U, "RSA key construction")
            ),
        },
        default=Sym("rsa", U, "RSA key type reference", MED),
        fallback=Sym("rsa", U, "imports the RSA module", LOW),
    ),
    f"{ASYM}.ec": Mod(
        "py.cryptography",
        "cryptography",
        {
            **_same(
                ("generate_private_key", "derive_private_key"), Sym("ec", U, "EC key generation")
            ),
            "ECDSA": Sym("ecdsa", S, "ECDSA signature"),
            "ECDH": Sym("ecdh", K, "ECDH key agreement"),
        },
        default=Sym("ec", U, "elliptic-curve key or curve reference", MED),
        fallback=Sym("ec", U, "imports the EC module", LOW),
    ),
    f"{ASYM}.dsa": Mod(
        "py.cryptography",
        "cryptography",
        _same(("generate_private_key", "generate_parameters"), Sym("dsa", S, "DSA key generation")),
        default=Sym("dsa", S, "DSA key type reference", MED),
        fallback=Sym("dsa", S, "imports the DSA module", LOW),
    ),
    f"{ASYM}.dh": Mod(
        "py.cryptography",
        "cryptography",
        _same(
            ("generate_parameters", "DHParameterNumbers", "DHPublicNumbers", "DHPrivateNumbers"),
            Sym("dh", K, "Diffie-Hellman parameters or keys"),
        ),
        default=Sym("dh", K, "Diffie-Hellman key type reference", MED),
        fallback=Sym("dh", K, "imports the DH module", LOW),
    ),
    **{
        f"{ASYM}.{name}": Mod(
            "py.cryptography",
            "cryptography",
            _same(
                (f"{cls}PrivateKey", f"{cls}PublicKey"),
                Sym("xdh", K, f"{cls} key agreement key"),
            ),
            default=Sym("xdh", K, f"{cls} reference", MED),
            fallback=Sym("xdh", K, f"imports the {cls} module", LOW),
        )
        for name, cls in (("x25519", "X25519"), ("x448", "X448"))
    },
    **{
        f"{ASYM}.{name}": Mod(
            "py.cryptography",
            "cryptography",
            _same((f"{cls}PrivateKey", f"{cls}PublicKey"), Sym("eddsa", S, f"{cls} signing key")),
            default=Sym("eddsa", S, f"{cls} reference", MED),
            fallback=Sym("eddsa", S, f"imports the {cls} module", LOW),
        )
        for name, cls in (("ed25519", "Ed25519"), ("ed448", "Ed448"))
    },
    f"{ASYM}.padding": Mod(
        "py.cryptography",
        "cryptography",
        {
            "OAEP": Sym("rsa", K, "RSA-OAEP encryption", call_only=True),
            "PSS": Sym("rsa", S, "RSA-PSS signature", call_only=True),
            "PKCS1v15": Sym(
                "rsa", U, "RSA PKCS#1 v1.5 padding", call_only=True, usage_from_context=True
            ),
        },
        fallback=Sym("rsa", U, "imports RSA padding", LOW),
    ),
    "cryptography.hazmat.primitives.serialization": Mod(
        "py.cryptography",
        "cryptography",
        _same(_LOADERS, Sym("unspecified", U, "public/private key loading", LOW, call_only=True)),
    ),
    # --- PyCryptodome / PyCryptodomex ------------------------------------------
    "Crypto.PublicKey.RSA": Mod(
        "py.pycryptodome",
        "PyCryptodome",
        _same(("generate", "import_key", "importKey", "construct"), Sym("rsa", U, "RSA key")),
        default=Sym("rsa", U, "RSA key reference", MED),
        fallback=Sym("rsa", U, "imports Crypto.PublicKey.RSA", LOW),
    ),
    "Crypto.PublicKey.ECC": Mod(
        "py.pycryptodome",
        "PyCryptodome",
        _same(("generate", "import_key", "construct"), Sym("ec", U, "ECC key")),
        default=Sym("ec", U, "ECC key reference", MED),
        fallback=Sym("ec", U, "imports Crypto.PublicKey.ECC", LOW),
    ),
    "Crypto.PublicKey.DSA": Mod(
        "py.pycryptodome",
        "PyCryptodome",
        _same(("generate", "import_key", "importKey", "construct"), Sym("dsa", S, "DSA key")),
        default=Sym("dsa", S, "DSA key reference", MED),
        fallback=Sym("dsa", S, "imports Crypto.PublicKey.DSA", LOW),
    ),
    "Crypto.Cipher.PKCS1_OAEP": Mod(
        "py.pycryptodome",
        "PyCryptodome",
        {"new": Sym("rsa", K, "RSA-OAEP encryption")},
        default=Sym("rsa", K, "RSA-OAEP reference", MED),
        fallback=Sym("rsa", K, "imports PKCS1_OAEP", LOW),
    ),
    "Crypto.Cipher.PKCS1_v1_5": Mod(
        "py.pycryptodome",
        "PyCryptodome",
        {"new": Sym("rsa", K, "RSA PKCS#1 v1.5 encryption")},
        default=Sym("rsa", K, "RSA PKCS#1 v1.5 encryption reference", MED),
        fallback=Sym("rsa", K, "imports Cipher.PKCS1_v1_5", LOW),
    ),
    **{
        f"Crypto.Signature.{name}": Mod(
            "py.pycryptodome",
            "PyCryptodome",
            {"new": Sym("rsa", S, "RSA signature")},
            default=Sym("rsa", S, "RSA signature reference", MED),
            fallback=Sym("rsa", S, f"imports Signature.{name}", LOW),
        )
        for name in ("pkcs1_15", "PKCS1_v1_5", "pss", "PKCS1_PSS")
    },
    "Crypto.Signature.DSS": Mod(
        "py.pycryptodome",
        "PyCryptodome",
        {"new": Sym("unspecified", S, "DSA/ECDSA signature (DSS)")},
        fallback=Sym("unspecified", S, "imports Signature.DSS (DSA/ECDSA)", LOW),
    ),
    "Crypto.Signature.eddsa": Mod(
        "py.pycryptodome",
        "PyCryptodome",
        {"new": Sym("eddsa", S, "EdDSA signature")},
        fallback=Sym("eddsa", S, "imports Signature.eddsa", LOW),
    ),
    "Crypto.Protocol.DH": Mod(
        "py.pycryptodome",
        "PyCryptodome",
        {"key_agreement": Sym("ecdh", K, "ECDH key agreement")},
        fallback=Sym("ecdh", K, "imports Protocol.DH", LOW),
    ),
    # --- python-rsa -------------------------------------------------------------
    "rsa": Mod(
        "py.rsa",
        "python-rsa",
        {
            "newkeys": Sym("rsa", U, "RSA key generation"),
            **_same(("encrypt", "decrypt"), Sym("rsa", K, "RSA encryption")),
            **_same(("sign", "verify", "sign_hash"), Sym("rsa", S, "RSA signature")),
            **_same(("PublicKey", "PrivateKey"), Sym("rsa", U, "RSA key")),
        },
        fallback=Sym("rsa", U, "imports python-rsa", LOW),
    ),
    # --- paramiko ---------------------------------------------------------------
    "paramiko": Mod(
        "py.paramiko",
        "paramiko",
        {
            "RSAKey": Sym("rsa", S, "SSH RSA key"),
            "DSSKey": Sym("dsa", S, "SSH DSA key"),
            "ECDSAKey": Sym("ecdsa", S, "SSH ECDSA key"),
            "Ed25519Key": Sym("eddsa", S, "SSH Ed25519 key"),
        },
    ),
    **{
        f"paramiko.{module}": Mod(
            "py.paramiko",
            "paramiko",
            {},
            default=Sym(family, S, f"SSH {name} key"),
            fallback=Sym(family, S, f"imports paramiko.{module}", LOW),
        )
        for module, family, name in (
            ("rsakey", "rsa", "RSA"),
            ("dsskey", "dsa", "DSA"),
            ("ecdsakey", "ecdsa", "ECDSA"),
            ("ed25519key", "eddsa", "Ed25519"),
        )
    },
    **{
        f"paramiko.{module}": Mod(
            "py.paramiko",
            "paramiko",
            {},
            default=Sym(family, K, f"SSH {name} key exchange"),
            fallback=Sym(family, K, f"imports paramiko.{module}", LOW),
        )
        for module, family, name in (
            ("kex_group1", "dh", "Diffie-Hellman group 1"),
            ("kex_group14", "dh", "Diffie-Hellman group 14"),
            ("kex_group16", "dh", "Diffie-Hellman group 16"),
            ("kex_gex", "dh", "Diffie-Hellman group exchange"),
            ("kex_ecdh_nist", "ecdh", "ECDH"),
            ("kex_curve25519", "xdh", "Curve25519"),
        )
    },
    # --- JWT ----------------------------------------------------------------------
    "jwt.algorithms": Mod(
        "py.jwt",
        "PyJWT",
        {
            "RSAAlgorithm": Sym("rsa", S, "JWT RSA algorithm"),
            "RSAPSSAlgorithm": Sym("rsa", S, "JWT RSA-PSS algorithm"),
            "ECAlgorithm": Sym("ecdsa", S, "JWT ECDSA algorithm"),
            "OKPAlgorithm": Sym("eddsa", S, "JWT EdDSA algorithm"),
        },
    ),
    "jose.backends": Mod(
        "py.jwt",
        "python-jose",
        {
            "RSAKey": Sym("rsa", U, "JOSE RSA key"),
            "ECKey": Sym("ec", U, "JOSE EC key"),
        },
    ),
    # --- other libraries ------------------------------------------------------------
    "ecdsa": Mod(
        "py.libs",
        "python-ecdsa",
        {
            **_same(("SigningKey", "VerifyingKey"), Sym("ecdsa", S, "ECDSA key")),
            "ECDH": Sym("ecdh", K, "ECDH key agreement"),
        },
        fallback=Sym("ecdsa", S, "imports python-ecdsa", LOW),
    ),
    "nacl.public": Mod(
        "py.libs",
        "PyNaCl",
        _same(
            ("PrivateKey", "PublicKey", "Box", "SealedBox"),
            Sym("xdh", K, "Curve25519 public-key box"),
        ),
        fallback=Sym("xdh", K, "imports nacl.public", LOW),
    ),
    "nacl.signing": Mod(
        "py.libs",
        "PyNaCl",
        _same(("SigningKey", "VerifyKey"), Sym("eddsa", S, "Ed25519 signing key")),
        fallback=Sym("eddsa", S, "imports nacl.signing", LOW),
    ),
    "OpenSSL.crypto": Mod(
        "py.libs",
        "pyOpenSSL",
        {
            "TYPE_RSA": Sym("rsa", U, "RSA key type"),
            "TYPE_DSA": Sym("dsa", S, "DSA key type"),
        },
    ),
}

_JOSE_CONSTANTS = "jose.constants.ALGORITHMS."
_ALIASES = {"Cryptodome": "Crypto"}  # PyCryptodomex installs under another name
_KEYWORD_CONTEXT = {"encrypt": K, "decrypt": K, "sign": S, "verify": S}


def _normalize(qualname: str) -> str:
    head, _, rest = qualname.partition(".")
    if head in _ALIASES:
        return f"{_ALIASES[head]}.{rest}" if rest else _ALIASES[head]
    return qualname


def lookup(qualname: str) -> tuple[str, Mod] | None:
    """Longest module key that ``qualname`` falls under."""
    parts = qualname.split(".")
    for i in range(len(parts), 0, -1):
        key = ".".join(parts[:i])
        if key in MODULES:
            return key, MODULES[key]
    return None


class _Analyzer:
    def __init__(self, ctx: FileContext, tree: ast.AST) -> None:
        self.ctx = ctx
        self.tree = tree
        self.aliases: dict[str, str] = {}
        self.imports: list[tuple[str, int, int]] = []  # (module key, line, col)
        self.used: set[str] = set()
        self.parents: dict[int, ast.AST] = {}
        self.skip: set[int] = set()  # annotation nodes, folded JWK alg values

    # -- setup ------------------------------------------------------------------

    def prepare(self) -> None:
        for node in ast.walk(self.tree):
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
            if isinstance(node, ast.Import):
                for alias in node.names:
                    target = _normalize(alias.name)
                    if alias.asname:
                        self.aliases[alias.asname] = target
                    else:
                        head = alias.name.split(".")[0]
                        self.aliases[head] = _normalize(head)
                    self._record_import(target, node)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                module = _normalize(node.module)
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    target = f"{module}.{alias.name}"
                    self.aliases[alias.asname or alias.name] = target
                    self._record_import(target, node)
            for annotation in _annotations(node):
                self.skip.update(id(n) for n in ast.walk(annotation))

    def _record_import(self, target: str, node: ast.stmt) -> None:
        found = lookup(target)
        if found and found[1].fallback is not None:
            self.imports.append((found[0], node.lineno, node.col_offset))

    # -- analysis -------------------------------------------------------------

    def run(self) -> None:
        self.prepare()
        for node in ast.walk(self.tree):
            if id(node) in self.skip:
                continue
            if isinstance(node, (ast.Name, ast.Attribute)):
                self._reference(node)
                self._curve_member(node)
            elif isinstance(node, ast.Dict):
                self._dict_jwk(node)
            elif isinstance(node, ast.Call):
                self._call(node)
        for node in ast.walk(self.tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, (str, bytes))
                and id(node) not in self.skip
            ):
                self._string(node)
        self._import_fallbacks()

    def _qualname(self, node: ast.AST) -> str | None:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name) or node.id not in self.aliases:
            return None
        parts.append(self.aliases[node.id])
        return ".".join(reversed(parts))

    def _reference(self, node: ast.Name | ast.Attribute) -> None:
        if not isinstance(node.ctx, ast.Load):
            return
        parent = self.parents.get(id(node))
        if isinstance(parent, ast.Attribute) and parent.value is node:
            return  # only the longest attribute chain is classified
        qualname = self._qualname(node)
        if qualname is None:
            return
        if qualname.startswith(_JOSE_CONSTANTS):
            self._jose_constant(node, qualname[len(_JOSE_CONSTANTS) :])
            return
        found = lookup(qualname)
        if found is None:
            return
        key, mod = found
        if qualname == key:
            return  # the module object itself
        rest = qualname[len(key) + 1 :].split(".")
        sym = mod.symbols.get(rest[0], mod.default)
        if sym is None:
            return
        is_call = isinstance(parent, ast.Call) and parent.func is node
        if sym.call_only and not is_call:
            return
        self.used.add(key)
        usage = self._usage_from_context(node) if sym.usage_from_context else sym.usage
        confidence = sym.confidence
        if confidence == HIGH and not is_call and len(rest) == 1:
            # A bare class or function name (a registry entry, a Union member,
            # an isinstance target) shows support, not necessarily use.
            confidence = MED
        local = ast.unparse(node)
        self.ctx.add(
            mod.rule,
            sym.family,
            usage,
            confidence,
            node.lineno,
            self._column(node),
            f"{sym.what} ({mod.label}: {local})",
            curve=curve_name(rest[0]),  # ec.SECP256R1 -> P-256
        )

    def _curve_member(self, node: ast.Name | ast.Attribute) -> None:
        """Library members that name a curve: ecdsa.NIST256p, KeySpec.ECC_NIST_P256."""
        if not isinstance(node.ctx, ast.Load):
            return
        if isinstance(node, ast.Attribute):
            member = node.attr
            owner_name = getattr(node.value, "attr", None) or getattr(node.value, "id", "")
        elif node.id in self.aliases:  # imported by name: from ecdsa import NIST256p
            member = node.id
            owner_name = self.aliases[node.id].rpartition(".")[0].rpartition(".")[2]
        else:
            return
        hit = member_curve_hit(member, owner_name)
        if hit is not None:
            self.ctx.add_hit(hit, node.lineno, self._column(node))

    def _jose_constant(self, node: ast.AST, name: str) -> None:
        """python-jose ``ALGORITHMS.RS256`` style constants."""
        if name in JOSE_ALGS:
            family, usage = JOSE_ALGS[name]
            self.ctx.add(
                "jose.alg",
                family,
                usage,
                HIGH,
                node.lineno,
                self._column(node),
                f"JOSE alg {name} (python-jose ALGORITHMS)",
                curve=JOSE_CURVES.get(name, ""),
            )

    def _usage_from_context(self, node: ast.AST) -> Usage:
        current = self.parents.get(id(node))
        while current is not None and not isinstance(current, ast.stmt):
            if isinstance(current, ast.Call) and isinstance(current.func, ast.Attribute):
                usage = _KEYWORD_CONTEXT.get(current.func.attr)
                if usage is not None:
                    return usage
            current = self.parents.get(id(current))
        return U

    def _call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "set_ecdh_curve":
            curve = ""
            if node.args and isinstance(node.args[0], ast.Constant):
                curve = str(node.args[0].value)
            family = "xdh" if curve.lower() in ("x25519", "x448") else "ecdh"
            self.ctx.add(
                "py.ssl",
                family,
                K,
                HIGH,
                node.lineno,
                self._column(node),
                f"TLS ECDH curve set explicitly ({curve or 'non-literal'})",
                curve=curve_name(curve),
            )
        fields = {
            kw.arg: kw.value.value
            for kw in node.keywords
            if kw.arg and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)
        }
        if "kty" in fields:
            kty_node = next(kw.value for kw in node.keywords if kw.arg == "kty")
            self._emit_jwk(fields["kty"], fields, kty_node)
            self.skip.update(
                id(kw.value) for kw in node.keywords if kw.arg in ("alg", "kty", "crv", "use")
            )

    def _dict_jwk(self, node: ast.Dict) -> None:
        fields: dict[str, str] = {}
        nodes: dict[str, ast.AST] = {}
        for key, value in zip(node.keys, node.values, strict=False):
            if (
                isinstance(key, ast.Constant)
                and isinstance(key.value, str)
                and isinstance(value, ast.Constant)
                and isinstance(value.value, str)
            ):
                fields[key.value] = value.value
                nodes[key.value] = value
        if "kty" in fields:
            self._emit_jwk(fields["kty"], fields, nodes["kty"])
            self.skip.update(id(nodes[k]) for k in ("alg", "kty", "crv", "use") if k in nodes)

    def _emit_jwk(self, kty: str, fields: dict[str, str], at: ast.AST) -> None:
        classified = classify_jwk(kty, fields)
        if classified is None:
            return
        family, usage, what, curve = classified
        rule = "pq.in-use" if family in PQ_FAMILIES else "jose.jwk"
        self.ctx.add(rule, family, usage, HIGH, at.lineno, self._column(at), what, curve=curve)

    def _string(self, node: ast.Constant) -> None:
        if isinstance(self.parents.get(id(node)), ast.Expr):
            return  # docstrings and other bare strings
        value = node.value
        if isinstance(value, bytes):
            # SSH code often names algorithms in bytes (asyncssh: b"curve25519-sha256");
            # anything that is not plain ASCII is binary data, not a name.
            try:
                value = value.decode("ascii")
            except UnicodeDecodeError:
                return
        line_text = self.ctx.line_text(node.lineno)
        for hit in string_literal_hits(value, line_text):
            line = node.lineno + value.count("\n", 0, hit.start)
            text = self.ctx.line_text(line)
            col = text.find(hit.token)
            column = col + 1 if col >= 0 else self._column(node)
            self.ctx.add_hit(hit, line, column)

    def _import_fallbacks(self) -> None:
        seen: set[str] = set()
        for key, line, col in self.imports:
            if key in self.used or key in seen:
                continue
            seen.add(key)
            mod = MODULES[key]
            sym = mod.fallback
            if sym is None:
                continue
            self.ctx.add(
                "py.import",
                sym.family,
                sym.usage,
                sym.confidence,
                line,
                col + 1,
                f"{sym.what} ({key}); no recognised call in this file",
            )

    def _column(self, node: ast.AST) -> int | None:
        col = getattr(node, "col_offset", None)
        if col is None:
            return None
        # ast offsets count UTF-8 bytes; report Unicode code points.
        line = self.ctx.line_text(node.lineno)
        return len(line.encode("utf-8")[:col].decode("utf-8", errors="ignore")) + 1


def _annotations(node: ast.AST) -> list[ast.AST]:
    out: list[ast.AST] = []
    if isinstance(node, ast.arg) and node.annotation is not None:
        out.append(node.annotation)
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns is not None:
        out.append(node.returns)
    elif isinstance(node, ast.AnnAssign):
        out.append(node.annotation)
    return out


def detect(ctx: FileContext) -> None:
    try:
        tree = ast.parse(ctx.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        ctx.parse_error = f"{type(exc).__name__}: {exc}".splitlines()[0][:200]
        return
    _Analyzer(ctx, tree).run()
