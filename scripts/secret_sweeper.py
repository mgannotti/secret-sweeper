#!/usr/bin/env python3
"""secret-sweeper — find credentials in a working tree, report them masked.

A committed credential is not a bug you fix by deleting the line. The moment it
lands in a working tree it is one `git push` from history, and history is
forever: removing it from the current files removes it from exactly one of the
places it now lives. The only real remedy is rotation — revoke the value, issue
a new one, move the new one out of the tree and into a secret store. Every
finding here says so, because "delete it" is the advice that leaves the door
open.

The second rule is absolute and it shapes the whole tool: **a scanner for
secrets must never itself emit a secret.** Not in the JSON, not in the Markdown,
not in the HTML, not in an evidence field, not on stdout. Every value this finds
is passed through :func:`scoutkit.mask` first, which yields a locator and a
stable fingerprint and nothing usable. A finding is enough to go fix the leak
and never enough to exploit it.

Offline. Read-only. The working tree is evidence and is never modified, and no
value it contains is ever reproduced.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from scoutkit import (  # noqa: E402
    Finding,
    Report,
    Severity,
    charset_of,
    classify_path,
    fingerprint,
    iter_repo_files,
    looks_like_placeholder,
    mask,
    relative_label,
    shannon_entropy,
)
from scoutkit.cli import run  # noqa: E402
from scoutkit.code import is_probably_binary  # noqa: E402
from scoutkit.io import EvidenceError, read_json, read_text  # noqa: E402

SKILL = "secret-sweeper"
TITLE = "Secret Sweeper — credentials in the tree, reported masked and never in the clear"

# Below this, a random-looking string is more likely to be an id or a hash than
# a key. It is the boundary of the tier where the false positives live, so it is
# a knob (--min-entropy) rather than a hidden constant.
DEFAULT_MIN_ENTROPY = 3.5
# An entropy-only candidate shorter than this is almost always a commit sha, a
# UUID fragment, or a content hash — noise, not a secret.
MIN_ENTROPY_LENGTH = 24
# A file larger than this is not hand-authored source; scanning it produces
# megabytes of entropy noise, not credentials.
MAX_SCAN_BYTES = 1_000_000
# How many low-confidence entropy findings reach the report before the rest are
# summarized. Uncapped, this tier alone can run to thousands on a real
# repository and bury every high-confidence finding above it.
DEFAULT_ENTROPY_CAP = 25

_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")

# High-confidence provider shapes. Each capturing group 1 is the value to mask.
_PROVIDERS: list[tuple[str, re.Pattern[str]]] = [
    ("an AWS access key id", re.compile(r"\b(A(?:KIA|SIA)[0-9A-Z]{16})\b")),
    ("a Slack token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})")),
    ("a GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b")),
    ("a Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("a JSON Web Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})")),
    ("an Azure shared key", re.compile(r"(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/=]{20,})")),
]

# A credential written into a `name = value` (or `name: value`) assignment.
#
# Three properties matter, and each was learned by running this against real
# repositories:
#
#   1. The separator may only span spaces and tabs. `\s*` crosses newlines, so a
#      YAML key on one line paired with the token on the next and reported every
#      `author:` block in the tree as a credential.
#   2. The keyword must end the identifier, or be followed by a separator. A
#      loose trailing class let `auth` match inside `_AUTHOR_LINE`.
#   3. The value cannot contain the punctuation that only appears in code.
#      Braces and `$` stay allowed because `${API_KEY}` is exactly the unfilled
#      placeholder SS008 exists to report; parentheses and brackets do not, and
#      `_implausible_value` catches what survives, so `SECRET = re.compile(...)`
#      is not reported as a leak.
_ASSIGN = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?P<key>[A-Za-z0-9_]{0,20}?(?:password|passwd|pwd|secret(?:[_-]?key)?|api[_-]?key|apikey|"
    r"access[_-]?key|access[_-]?token|auth(?:orization|[_-]?token)?|"
    r"client[_-]?secret|private[_-]?key|token)(?:[_-][A-Za-z0-9]{1,20})?)"
    r"[ \t]*[:=][ \t]*[\"']?(?P<value>[^\s\"',;()\[\]\\]{6,})",
    re.IGNORECASE,
)

# A dotted identifier is a reference to code, not a secret: `re.compile`,
# `os.environ`, `process.env`, `settings.DEFAULT`.
_CODE_VALUE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
# Values that are configuration vocabulary or code words rather than credentials.
# Everything here was observed as a false positive on a real repository.
_NON_SECRET_VALUES = frozenset({
    "true", "false", "none", "null", "nil", "bearer", "basic", "digest",
    "required", "optional", "string", "integer", "number", "boolean", "object",
    "array", "default", "enabled", "disabled", "always", "never", "auto",
    "public", "private", "readonly", "unset", "undefined", "inherit",
    "frozenset", "dict", "list", "tuple", "lambda", "function", "return",
    "import", "require", "process", "console", "self", "super", "print",
    "format", "bytes", "json", "yaml", "struct", "record", "class", "static",
    "export", "declare", "interface", "namespace", "extends", "implements",
})
# Markup that wraps a value in prose: `like this`, "like this", 'like this'.
_VALUE_WRAPPER = "`\"'*_"


def _implausible_value(value: str) -> bool:
    """True when a matched value is plainly code, markup, or config vocabulary."""
    text = (value or "").strip().strip(_VALUE_WRAPPER)
    if not text:
        return True
    return bool(_CODE_VALUE.match(text)) or text.lower() in _NON_SECRET_VALUES

# scheme://user[:password]@host — a connection string carrying identity.
_URL_CRED = re.compile(
    r"\b(?P<scheme>[a-z][a-z0-9+.\-]*)://(?P<user>[^:@/\s]+)(?::(?P<pw>[^@/\s]+))?@",
    re.IGNORECASE,
)
# Only these schemes make a bare user@ worth reporting; https://user@ and
# git@ ssh remotes are ordinary and would be pure noise.
_LEAK_SCHEMES = frozenset({
    "postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongodb+srv",
    "redis", "rediss", "amqp", "amqps", "ftp", "ftps", "sftp", "ldap", "ldaps",
    "jdbc", "db2", "oracle", "mssql", "clickhouse",
})

# Runs of key-like characters, the raw material for the entropy fallback.
_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{%d,}" % MIN_ENTROPY_LENGTH)

# A placeholder that still announces a value was meant to land here.
_SUBSTITUTION = re.compile(
    r"\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|%[A-Za-z_]+%"
    r"|change[-_ ]?me|your[-_ ]?(?:api[-_ ]?)?(?:key|token|secret|password)",
    re.IGNORECASE,
)

# Files that are templates, not live config: a secret shape here is usually a
# stand-in, so it is reported at lower confidence.
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tmpl")
_TEMPLATE_NAMES = frozenset({
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.local.example",
})
_ENV_EXEMPT = frozenset({
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
})

# Files that are hashes by design. The entropy tier over a lockfile reports one
# finding per integrity digest — thousands of them, none a credential — which
# buries every real finding in the run.
_ENTROPY_EXEMPT_NAMES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "pipfile.lock", "go.sum", "cargo.lock", "gemfile.lock",
    "composer.lock", "packages.lock.json", "paket.lock", "flake.lock",
})
# Roles where a random-looking run of characters is content, not configuration:
# a base64 image in a README, a checksum in a changelog, a fixture blob.
_ENTROPY_EXEMPT_ROLES = frozenset({"docs", "asset"})


# --- classification helpers ------------------------------------------------

def _is_template(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return name in _TEMPLATE_NAMES or any(name.endswith(s) for s in _TEMPLATE_SUFFIXES)


def _is_fixture(rel: str) -> bool:
    return classify_path(rel) == "test" or "/fixtures/" in f"/{rel}" or "/fixture/" in f"/{rel}"


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


# A credential written inside a comment is nearly always the *documentation* of a
# credential — a pattern being described, an example being shown. It is not
# always: people do comment out real values. So a comment lowers confidence
# rather than suppressing the finding.
_COMMENT_LINE = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|--|;|>)")


def _in_comment(text: str, index: int) -> bool:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    line = text[start:end if end != -1 else len(text)]
    return bool(_COMMENT_LINE.match(line))


# --- gitignore (deliberately simplified) -----------------------------------

def _gitignore_patterns(root: Path) -> list[str] | None:
    path = root / ".gitignore"
    if not path.is_file():
        return None
    patterns: list[str] = []
    for raw in read_text(path).splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        patterns.append(line.rstrip("/"))
    return patterns


def _ignored(rel: str, patterns: list[str]) -> bool:
    base = rel.rsplit("/", 1)[-1]
    for pat in patterns:
        needle = pat[1:] if pat.startswith("/") else pat
        if (fnmatch(rel, needle) or fnmatch(base, needle)
                or rel == needle or rel.startswith(needle + "/")
                or fnmatch(rel, needle + "/*")):
            return True
    return False


# --- allowlist -------------------------------------------------------------

class Allowlist:
    def __init__(self, fingerprints: set[str], paths: list[str]) -> None:
        self.fingerprints = fingerprints
        self.paths = paths

    def suppresses(self, rel: str, fp: str | None) -> bool:
        if fp is not None and fp in self.fingerprints:
            return True
        for pat in self.paths:
            if fnmatch(rel, pat) or rel.startswith(pat.rstrip("*").rstrip("/") + "/"):
                return True
        return False


def _load_allowlist(path: str | None) -> Allowlist:
    if not path:
        return Allowlist(set(), [])
    data = read_json(path)
    if not isinstance(data, dict):
        raise EvidenceError(f"{Path(path).name}: allowlist must be a JSON object")
    fps = {str(f).strip() for f in data.get("fingerprints", []) if str(f).strip()}
    paths = [str(p).strip() for p in data.get("paths", []) if str(p).strip()]
    return Allowlist(fps, paths)


# --- detection -------------------------------------------------------------

class Hit:
    """One candidate credential, before allowlisting and emission."""

    __slots__ = ("code", "severity", "title", "detail", "rel", "line", "value",
                 "recommendation", "kind")

    def __init__(self, code, severity, title, detail, rel, line, value, recommendation, kind):
        self.code = code
        self.severity = severity
        self.title = title
        self.detail = detail
        self.rel = rel
        self.line = line
        self.value = value
        self.recommendation = recommendation
        self.kind = kind


_ROTATE = ("Rotate it: revoke this value at the provider and issue a new one — "
           "deleting the line does not remove it from git history. ")
_MOVE = ("Move the replacement out of the tree into an environment variable or a "
         "secret manager and read it at runtime.")


def _scan_file(rel: str, text: str, min_entropy: float) -> list[Hit]:
    hits: list[Hit] = []
    claimed: set[str] = set()
    fixture, template = _is_fixture(rel), _is_template(rel)
    # Documentation is full of credential-shaped text that is code *examples*
    # rather than live configuration — `api_key = "sk-..."` in a README is a
    # tutorial, not a leak. Scanning a docs-heavy repository at full confidence
    # produced hundreds of high-severity findings and not one real credential,
    # so docs share the reduced-confidence tier with fixtures and templates.
    documentation = classify_path(rel) == "docs"
    low_confidence = fixture or documentation
    context = ("test scaffolding" if fixture
               else "documentation" if documentation
               else "a template")

    # SS001 — a private key.
    for m in _PEM.finditer(text):
        if low_confidence:
            hits.append(Hit("SS006", Severity.MEDIUM, "A private-key block in " + context,
                            f"A PEM private-key block appears inside {context}. Usually a "
                            f"fabricated example — but a real key does not become safe by "
                            f"being pasted somewhere illustrative.",
                            rel, _line_of(text, m.start()), m.group(0),
                            "Confirm it is fabricated. If it was ever real, " + _ROTATE.lower(),
                            "secret"))
        else:
            hits.append(Hit("SS001", Severity.CRITICAL, "A private key is in the tree",
                            "A PEM private-key block is committed here. A private key in a "
                            "working tree is a key that has left its owner's control.",
                            rel, _line_of(text, m.start()), m.group(0),
                            _ROTATE + "Generate a fresh key pair and distribute the new public "
                            "key; treat this private key as compromised.", "secret"))

    # SS002 — a known provider credential. In test scaffolding and documentation
    # the same shape is nearly always an example: a security tool's own suite has
    # to contain the patterns it detects, and a tutorial has to show what a key
    # looks like. Reporting those as CRITICAL makes the tool block on its own
    # repository, which is how a scanner gets switched off — so those contexts
    # drop to the SS006 tier and keep the provider name, rather than being
    # suppressed outright.
    for label, pattern in _PROVIDERS:
        for m in pattern.finditer(text):
            value = m.group(1)
            if looks_like_placeholder(value):
                continue
            claimed.add(value)
            if low_confidence:
                hits.append(Hit("SS006", Severity.MEDIUM, f"A provider credential in {context}",
                                f"This matches the shape of {label}, inside {context}. "
                                f"Usually fabricated — but example credentials are copied "
                                f"from production more often than anyone admits.",
                                rel, _line_of(text, m.start(1)), value,
                                "Confirm it is fabricated. If it was ever real, " + _ROTATE.lower(),
                                "secret"))
            else:
                hits.append(Hit("SS002", Severity.CRITICAL, "A provider credential is exposed",
                                f"This matches the shape of {label} — a high-confidence provider "
                                f"credential, not a lookalike.",
                                rel, _line_of(text, m.start(1)), value,
                                _ROTATE + _MOVE, "secret"))

    # Assignment secrets and the placeholders that stand in for them.
    for m in _ASSIGN.finditer(text):
        key, value = m.group("key"), m.group("value")
        line = _line_of(text, m.start("value"))
        if looks_like_placeholder(value):
            if _SUBSTITUTION.search(value):
                hits.append(Hit("SS008", Severity.LOW, "An unfilled placeholder credential",
                                f"`{key}` is set to a substitution placeholder that was never "
                                f"filled in. Harmless now, but it marks where a real value is "
                                f"expected — and where one is later pasted in by hand.",
                                rel, line, value,
                                "Wire this to configuration so the value is supplied at "
                                "deploy time; a hand-substituted secret is how leaks start.",
                                "placeholder"))
            continue
        if shannon_entropy(value) < 2.0:
            continue
        if _implausible_value(value):
            continue
        claimed.add(value)
        commented = _in_comment(text, m.start("value"))
        if low_confidence or commented:
            where = "a comment" if commented and not low_confidence else context
            hits.append(Hit("SS006", Severity.MEDIUM, f"A credential in {where}",
                            f"`{key}` carries a real-looking value inside {where}. Lower "
                            f"confidence — an example, most likely — but example credentials "
                            f"are copied from production more often than anyone admits.",
                            rel, line, value,
                            _ROTATE + "If it is genuinely synthetic, replace it with an obvious "
                            "placeholder so the scanner and the next reader can both relax.",
                            "secret"))
        elif template:
            hits.append(Hit("SS004", Severity.HIGH, "A real credential in a config template",
                            f"`{key}` in a template file holds a value that does not look like a "
                            f"placeholder. Templates are committed and copied widely.",
                            rel, line, value,
                            _ROTATE + "Replace it with a placeholder and document the real key "
                            "name; " + _MOVE, "secret"))
        else:
            hits.append(Hit("SS004", Severity.HIGH, "A credential assigned in source",
                            f"`{key}` is assigned a live-looking value in a source file. A secret "
                            f"in code ships everywhere the code ships.",
                            rel, line, value, _ROTATE + _MOVE, "secret"))

    # Connection strings: an embedded password is a secret; a bare username is a leak.
    for m in _URL_CRED.finditer(text):
        scheme, user, pw = m.group("scheme").lower(), m.group("user"), m.group("pw")
        if pw and not looks_like_placeholder(pw):
            claimed.add(pw)
            code, sev = (("SS006", Severity.MEDIUM)
                         if low_confidence or _in_comment(text, m.start())
                         else ("SS004", Severity.HIGH))
            hits.append(Hit(code, sev, "A password embedded in a connection string",
                            f"A {scheme} URL carries an inline password. Connection strings get "
                            f"logged, copied into tickets, and pasted into chat.",
                            rel, _line_of(text, m.start("pw")), pw,
                            _ROTATE + "Keep the password in a secret store and assemble the URL "
                            "at runtime.", "secret"))
        elif not pw and scheme in _LEAK_SCHEMES:
            hits.append(Hit("SS007", Severity.LOW, "A username in a connection string",
                            f"A {scheme} URL names a user ({mask(user)}) with no password. Not a "
                            f"credential, but it leaks a valid account name and the service it "
                            f"opens — half of what an attacker needs.",
                            rel, _line_of(text, m.start("user")), user,
                            "Parameterize the username too; do not ship account identity in a "
                            "committed URL.", "leak"))

    # SS005 — high entropy, matching nothing above. The false-positive tier, so
    # it is skipped entirely where random-looking strings are the file's whole
    # purpose rather than a mistake.
    if (rel.rsplit("/", 1)[-1].lower() in _ENTROPY_EXEMPT_NAMES
            or classify_path(rel) in _ENTROPY_EXEMPT_ROLES):
        return hits

    for m in _TOKEN.finditer(text):
        token = m.group(0)
        if token in claimed or any(token in c or c in token for c in claimed):
            continue
        if looks_like_placeholder(token):
            continue
        cs = charset_of(token)
        if cs not in {"hex", "base64ish"}:
            continue
        if not (any(ch.isdigit() for ch in token) and any(ch.isalpha() for ch in token)):
            continue
        if shannon_entropy(token) < min_entropy:
            continue
        hits.append(Hit("SS005", Severity.MEDIUM, "A high-entropy string with no known shape",
                        f"A {len(token)}-character {cs} string here is random enough to be a key "
                        f"but matches no provider pattern. This tier is where the false positives "
                        f"live — it could equally be a hash or an id.",
                        rel, _line_of(text, m.start()), token,
                        "Confirm by eye whether it is a secret. If it is, " + _ROTATE.lower()
                        + _MOVE, "secret"))
    return hits


# --- analysis --------------------------------------------------------------

def analyze(args: argparse.Namespace) -> Report:
    root = Path(args.input)
    min_entropy = float(getattr(args, "min_entropy", DEFAULT_MIN_ENTROPY) or DEFAULT_MIN_ENTROPY)
    allow = _load_allowlist(getattr(args, "allowlist", None))

    report = Report(skill=SKILL, subject=root.name)

    gitignore = _gitignore_patterns(root) if root.is_dir() else None

    scanned = 0
    skipped_binary = 0
    env_files: list[tuple[str, bool]] = []  # (rel, ignored)
    all_hits: list[Hit] = []
    suppressed = 0

    for path in iter_repo_files(root):
        rel = relative_label(path, root) if root.is_dir() else path.name
        name = path.name.lower()

        if name == ".env" or (name.startswith(".env.") and name not in _ENV_EXEMPT):
            ignored = bool(gitignore) and _ignored(rel, gitignore)
            env_files.append((rel, ignored))

        if is_probably_binary(path):
            skipped_binary += 1
            continue
        try:
            if path.stat().st_size > MAX_SCAN_BYTES:
                continue
        except OSError:
            continue

        text = read_text(path)
        scanned += 1
        all_hits.extend(_scan_file(rel, text, min_entropy))

    # Fingerprint everything once; allowlist by fingerprint or path; then emit.
    fp_files: dict[str, set[str]] = defaultdict(set)
    fp_mask: dict[str, str] = {}
    emitted: list[tuple[Hit, str, str]] = []  # (hit, fp, masked)

    for hit in all_hits:
        value = (hit.value or "").strip().strip("\"'")
        fp = fingerprint(value) if value else None
        if allow.suppresses(hit.rel, fp):
            suppressed += 1
            continue
        masked = mask(hit.value)
        emitted.append((hit, fp or "", masked))
        if fp and hit.kind == "secret":
            fp_files[fp].add(hit.rel)
            fp_mask.setdefault(fp, masked)

    def _add(hit: Hit, fp: str, masked: str) -> None:
        report.add(Finding(
            code=hit.code, severity=hit.severity, title=hit.title, detail=hit.detail,
            locator=f"{hit.rel}:{hit.line}", evidence=masked, recommendation=hit.recommendation,
            metadata={"fingerprint": fp, "charset": charset_of((hit.value or "").strip()),
                      "role": classify_path(hit.rel)},
        ))

    ordered = sorted(emitted, key=lambda e: (e[0].rel, e[0].line, e[0].code))
    entropy_cap = int(getattr(args, "max_entropy_findings", DEFAULT_ENTROPY_CAP)
                      or DEFAULT_ENTROPY_CAP)
    entropy_shown = 0
    entropy_total = 0
    for hit, fp, masked in ordered:
        # SS005 is the low-confidence tier. Uncapped it can run to thousands on a
        # real repository and bury every high-confidence finding above it, which
        # is how a secret scanner gets switched off.
        if hit.code == "SS005":
            entropy_total += 1
            if entropy_shown >= entropy_cap:
                continue
            entropy_shown += 1
        _add(hit, fp, masked)

    if entropy_total > entropy_shown:
        report.note(
            f"{entropy_total} high-entropy candidates (SS005) were found and the first "
            f"{entropy_shown} are listed. That tier is the one where false positives live, "
            f"so it is capped rather than allowed to bury the findings above it. Raise "
            f"--max-entropy-findings to see more, or --min-entropy to tighten what qualifies."
        )

    # SS003 — a live .env that git is not ignoring.
    for rel, ignored in sorted(env_files):
        if ignored or allow.suppresses(rel, None):
            if allow.suppresses(rel, None):
                suppressed += 1
            continue
        if gitignore is None:
            detail = ("A `.env` file is present. There is no `.gitignore` to confirm it is "
                      "excluded, so it may be committed — this tool reads the tree, not git, "
                      "and cannot see for certain.")
        else:
            detail = ("A `.env` file is present and no `.gitignore` rule excludes it, so it is on "
                      "track to be committed with whatever secrets it holds.")
        report.add(Finding(
            code="SS003", severity=Severity.HIGH, title="A .env file is not gitignored",
            detail=detail, locator=rel, evidence=Path(rel).name,
            recommendation="Add it to .gitignore now, and if it was ever committed, rotate every "
                           "value inside it — the file is in history even after you remove it.",
            metadata={"gitignore": "absent" if gitignore is None else "present"},
        ))

    # SS009 — the same secret in more than one file.
    for fp in sorted(f for f, files in fp_files.items() if len(files) >= 2):
        files = sorted(fp_files[fp])
        report.add(Finding(
            code="SS009", severity=Severity.MEDIUM, title="One credential copied across files",
            detail=f"The same secret (fingerprint {fp}) appears in {len(files)} files: "
                   f"{', '.join(files[:4])}{'…' if len(files) > 4 else ''}. A credential that has "
                   f"been copied is one that gets missed when it is time to rotate.",
            locator=f"{len(files)} files", evidence=fp_mask[fp],
            recommendation="Rotate once, then replace every copy with a single runtime lookup so "
                           "there is one place to change next time.",
            metadata={"fingerprint": fp, "files": files},
        ))

    distinct = sorted({fp for fp, files in fp_files.items()})
    report.sections = {
        "credentials": sorted(
            ({"code": h.code, "locator": f"{h.rel}:{h.line}", "masked": m, "fingerprint": fp}
             for h, fp, m in emitted if h.kind == "secret"),
            key=lambda c: (c["locator"], c["code"]),
        ),
        "env_files": [{"path": rel, "gitignored": ignored} for rel, ignored in sorted(env_files)],
        "duplicated_fingerprints": [fp for fp in distinct if len(fp_files[fp]) >= 2],
    }
    report.summary = {
        "files_scanned": scanned,
        "files_skipped_binary": skipped_binary,
        "secrets_masked": sum(1 for h, _, _ in emitted if h.kind == "secret"),
        "distinct_fingerprints": len(distinct),
        "allowlisted_suppressed": suppressed,
        "gitignore": "absent" if gitignore is None else "present",
        "min_entropy": min_entropy,
    }

    report.note("Every value this found is masked before it reaches any artifact. No secret is "
                "reproduced in the JSON, the Markdown, the HTML, or on stdout — a finding locates "
                "a leak and never leaks it again.")
    report.note("A committed credential must be ROTATED, not merely deleted. Removing it from the "
                "working tree does not remove it from git history; the value is compromised the "
                "moment it is committed.")
    report.note("SS005 is the high-entropy tier and it over-reports by design: a content hash, a "
                "UUID, or a base64 asset can all look like a key. Treat it as a prompt to look, "
                "not a verdict.")
    report.note("This reads the working tree, not git history. A secret already removed from the "
                "current files but still reachable in history is invisible here — scan history "
                "separately before declaring a repository clean.")
    if any(env for env in env_files) and gitignore is None:
        report.note("A .env file is present but there is no .gitignore to check it against, so "
                    "whether it is committed cannot be confirmed from the tree alone.")
    if suppressed:
        report.note(f"{suppressed} finding(s) were suppressed by the allowlist, matched on "
                    f"fingerprint or path — never on the secret value itself.")
    if scanned == 0:
        report.note("No readable text files were found under the given path.")

    report.decide_verdict()
    return report


def _extend(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--allowlist", default=None,
                        help="path to a JSON allowlist of reviewed fingerprints and paths")
    parser.add_argument("--min-entropy", type=float, default=DEFAULT_MIN_ENTROPY,
                        help=f"entropy floor for the SS005 fallback (default: {DEFAULT_MIN_ENTROPY})")
    parser.add_argument("--max-entropy-findings", type=int, default=DEFAULT_ENTROPY_CAP,
                        help=f"how many SS005 findings to list before summarizing the rest "
                             f"(default: {DEFAULT_ENTROPY_CAP})")


def main(argv: list[str] | None = None) -> int:
    return run(
        argv, skill=SKILL, title=TITLE,
        description="Find credentials in a working tree and report them masked, never in the clear.",
        analyze=analyze, extend=_extend,
    )


if __name__ == "__main__":
    raise SystemExit(main())
