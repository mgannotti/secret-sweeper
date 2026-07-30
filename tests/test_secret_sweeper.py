"""Tests for secret-sweeper.

The single most important test here is ``test_a_planted_secret_never_reaches_any
_artifact``: a scanner for credentials that reproduces one has become a leak.
Every fabricated credential below is assembled from parts at runtime so the test
files themselves carry no scannable secret, and none is longer-lived than the
test that builds it.
"""

from __future__ import annotations

import json

import pytest

from secret_sweeper import TITLE, analyze
from scoutkit.io import EvidenceError
from scoutkit.redaction import fingerprint
from scoutkit.render import render_html, render_markdown


class Args:
    def __init__(self, **kw):
        self.input = kw.pop("input")
        self.allowlist = kw.pop("allowlist", None)
        self.min_entropy = kw.pop("min_entropy", 3.5)
        for k, v in kw.items():
            setattr(self, k, v)


# Assembled from parts so no whole credential is ever a literal in this file.
AWS = "AKIA" + "GJT7QN2P" + "R4LX9WD3"
AWS_FP = fingerprint(AWS)
PW = "hunter" + "2primary"
HEX = "abcdef0123456789" + "abcdef0123456789"
ENTROPY_TOKEN = "Zk9qP2m" + "Vr7sB4wX" + "1nL8yT3c" + "H6dG5aF0" + "eJ2iU4oQ"


def codes(report):
    return {f.code for f in report.findings}


# --- the absolute rule -----------------------------------------------------

def test_a_planted_secret_never_reaches_any_artifact(repo):
    root = repo({
        "src/config.py": f'aws_key = "{AWS}"\npassword = "{PW}"\n',
        ".env": f"SECRET_TOKEN={HEX}\n",
    })
    report = analyze(Args(input=str(root)))

    js = json.dumps(report.to_dict(), sort_keys=True, ensure_ascii=False)
    md = render_markdown(report, title=TITLE)
    html = render_html(report, title=TITLE)

    for artifact_name, artifact in (("json", js), ("markdown", md), ("html", html)):
        for secret in (AWS, PW, HEX):
            assert secret not in artifact, f"{secret!r} leaked into {artifact_name}"

    # It was detected — only masked. The fingerprint is present, the value is not.
    assert AWS_FP in js
    assert "SS002" in codes(report)


# --- SS001 / SS002: the high-confidence tier -------------------------------

def test_a_pem_private_key_is_critical(repo):
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEpAIB" + "A" * 40 + "\n-----END RSA PRIVATE KEY-----\n"
    report = analyze(Args(input=str(repo({"deploy/id_rsa": pem}))))
    assert "SS001" in codes(report)
    assert report.verdict == "block"


def test_a_provider_key_is_critical(repo):
    report = analyze(Args(input=str(repo({"src/aws.py": f'KEY = "{AWS}"\n'}))))
    assert "SS002" in codes(report)


def test_a_provider_key_in_a_fixture_is_reported_at_lower_confidence(repo):
    """Still reported, no longer critical.

    Changed after dogfooding: a security tool's own suite must contain the
    patterns it detects, so treating a fixture key as CRITICAL made this skill
    return verdict=block on its own repository. A scanner that cries wolf on the
    repo it lives in is a scanner that gets switched off. The finding survives at
    the SS006 tier and keeps the provider name, so nothing is hidden — it just
    stops blocking.
    """
    report = analyze(Args(input=str(repo({"tests/fixtures/creds.py": f'K = "{AWS}"\n'}))))
    found = codes(report)
    assert "SS006" in found
    assert "SS002" not in found
    assert report.verdict != "block"
    finding = next(f for f in report.findings if f.code == "SS006")
    assert "AWS" in finding.detail, "the provider must still be named"


def test_a_provider_key_in_documentation_is_reported_at_lower_confidence(repo):
    """A README showing what a key looks like is a tutorial, not a leak.

    Found by dogfooding against a docs-heavy repository: 350 high-severity
    findings, every one of them a code example in a markdown file.
    """
    report = analyze(Args(input=str(repo({"docs/setup.md": f'api_key = "{AWS}"\n'}))))
    found = codes(report)
    assert "SS006" in found
    assert "SS002" not in found and "SS004" not in found


def test_a_commented_out_credential_is_reported_at_lower_confidence(repo):
    report = analyze(Args(input=str(repo({"src/cfg.py": '# api_key = "Zk93Lm22Qp51Rt"\n'}))))
    found = codes(report)
    assert "SS006" in found
    assert "SS004" not in found


def test_the_detectors_own_source_does_not_report_itself(repo):
    """The three shapes that made this skill flag its own implementation."""
    source = (
        "# A dotted identifier is a reference to code, not a secret: `re.compile`,\n"
        "_NON_SECRET_VALUES = frozenset({\n"
        "# scheme://user[:password]@host - a connection string\n"
        '_AUTHOR_LINE = re.compile(r"^Author:")\n'
    )
    report = analyze(Args(input=str(repo({"src/detector.py": source}))))
    loud = [f for f in report.findings if f.severity in ("critical", "high")]
    assert not loud, f"detector source self-reported: {[f.locator for f in loud]}"


def test_a_yaml_key_does_not_pair_with_the_next_line(repo):
    """`\\s*` crossed newlines and made every `author:` block a credential."""
    report = analyze(Args(input=str(repo({"cfg/skill.yaml": "author:\n  alias: someone\n"}))))
    assert not codes(report)


def test_a_lockfile_is_exempt_from_the_entropy_tier(repo):
    digests = "\n".join(f'"integrity": "sha512-{i}aB9xQ7zK2mP4vL8nR3tY6wE1uI5oA0sD"' for i in range(40))
    report = analyze(Args(input=str(repo({"package-lock.json": digests}))))
    assert "SS005" not in codes(report)


def test_the_entropy_tier_is_capped(repo):
    tokens = "\n".join(f'blob{i} = "aB9xQ7zK2mP4vL8nR3tY6wE1uI5oA{i:03d}"' for i in range(60))
    report = analyze(Args(input=str(repo({"src/blobs.py": tokens})), max_entropy_findings=5))
    assert len([f for f in report.findings if f.code == "SS005"]) <= 5
    assert any("capped" in n.lower() or "listed" in n.lower() for n in report.notes)


# --- SS003: the unignored .env ---------------------------------------------

def test_a_dotenv_without_gitignore_is_flagged(repo):
    report = analyze(Args(input=str(repo({".env": f"PASSWORD={PW}\n"}))))
    assert "SS003" in codes(report)
    assert report.summary["gitignore"] == "absent"
    assert any("cannot" in n.lower() or "no .gitignore" in n.lower() for n in report.notes)


def test_a_gitignored_dotenv_is_not_flagged(repo):
    report = analyze(Args(input=str(repo({
        ".env": f"PASSWORD={PW}\n",
        ".gitignore": ".env\n",
    }))))
    assert "SS003" not in codes(report)


# --- SS004 / SS006: assignments in source vs fixtures ----------------------

def test_a_credential_in_source_is_high(repo):
    report = analyze(Args(input=str(repo({"src/app.py": f'password = "{PW}"\n'}))))
    finding = next(f for f in report.findings if f.code == "SS004")
    assert finding.severity == "high"


def test_a_credential_in_a_fixture_is_medium(repo):
    report = analyze(Args(input=str(repo({"tests/test_login.py": f'password = "{PW}"\n'}))))
    assert "SS006" in codes(report)
    assert "SS004" not in codes(report)


# --- SS005: the entropy fallback and its silence ---------------------------

def test_a_high_entropy_string_with_no_pattern_is_medium(repo):
    report = analyze(Args(input=str(repo({"src/blob.py": f'cache_id = ["{ENTROPY_TOKEN}"]\n'}))))
    assert "SS005" in codes(report)


def test_a_low_entropy_string_is_not_flagged(repo):
    report = analyze(Args(input=str(repo({"src/marker.py": 'marker = "abcabcabcabcabcabcabcabc"\n'}))))
    assert "SS005" not in codes(report)


def test_raising_min_entropy_silences_the_fallback(repo):
    files = {"src/blob.py": f'cache_id = ["{ENTROPY_TOKEN}"]\n'}
    assert "SS005" in codes(analyze(Args(input=str(repo(files)))))
    assert "SS005" not in codes(analyze(Args(input=str(repo(files)), min_entropy=6.5)))


# --- SS007 / SS008: leaks and placeholders ---------------------------------

def test_a_connection_string_username_without_password_is_low(repo):
    report = analyze(Args(input=str(repo({"config/db.yaml": "url: postgres://appuser@db.host:5432/app\n"}))))
    assert "SS007" in codes(report)


def test_a_connection_string_password_is_high(repo):
    report = analyze(Args(input=str(repo({"src/db.py": 'DSN = "postgres://u:s3cr3tpw42@db.host/app"\n'}))))
    assert "SS004" in codes(report)
    js = json.dumps(report.to_dict(), sort_keys=True, ensure_ascii=False)
    assert "s3cr3tpw42" not in js


def test_an_unfilled_substitution_placeholder_is_low(repo):
    report = analyze(Args(input=str(repo({"src/config.py": 'api_key = "${API_KEY}"\n'}))))
    found = codes(report)
    assert "SS008" in found
    assert "SS004" not in found
    assert "SS002" not in found


def test_an_obvious_placeholder_is_silent(repo):
    report = analyze(Args(input=str(repo({"src/config.py": 'token = "xxxxxxxx"\n'}))))
    found = codes(report)
    assert "SS004" not in found
    assert "SS008" not in found


# --- SS009: one secret, many files -----------------------------------------

def test_the_same_secret_in_two_files_is_reported(repo):
    report = analyze(Args(input=str(repo({
        "src/a.py": f'K = "{AWS}"\n',
        "src/b.py": f'K = "{AWS}"\n',
    }))))
    assert "SS009" in codes(report)
    assert AWS_FP in report.sections["duplicated_fingerprints"]


# --- allowlisting: fingerprint and path ------------------------------------

def test_allowlist_suppresses_by_fingerprint(repo, write):
    root = repo({"src/config.py": f'K = "{AWS}"\n'})
    allow = write("allow.json", json.dumps({"fingerprints": [AWS_FP]}))
    report = analyze(Args(input=str(root), allowlist=str(allow)))
    assert "SS002" not in codes(report)
    assert report.summary["allowlisted_suppressed"] >= 1


def test_allowlist_suppresses_by_path(repo, write):
    root = repo({"tests/fixtures/creds.py": f'K = "{AWS}"\n'})
    allow = write("allow.json", json.dumps({"paths": ["tests/fixtures/**"]}))
    report = analyze(Args(input=str(root), allowlist=str(allow)))
    assert "SS002" not in codes(report)
    assert report.summary["allowlisted_suppressed"] >= 1


# --- skips, errors, reproducibility, template ------------------------------

def test_binary_files_are_skipped(repo):
    report = analyze(Args(input=str(repo({"assets/logo.png": AWS}))))
    assert "SS002" not in codes(report)
    assert report.summary["files_skipped_binary"] >= 1


def test_a_clean_tree_passes(repo):
    report = analyze(Args(input=str(repo({"src/math.py": "def add(a, b):\n    return a + b\n"}))))
    assert not report.findings
    assert report.verdict == "pass"


def test_a_missing_directory_is_an_evidence_error(repo):
    root = repo({"placeholder.txt": "x"})
    with pytest.raises(EvidenceError):
        analyze(Args(input=str(root / "does-not-exist")))


def test_the_report_is_reproducible(repo):
    files = {"src/config.py": f'aws = "{AWS}"\npassword = "{PW}"\n', ".env": f"TOKEN={HEX}\n"}
    root = repo(files)
    first = analyze(Args(input=str(root))).to_dict()
    second = analyze(Args(input=str(root))).to_dict()
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_the_bundled_allowlist_template_suppresses_by_fingerprint(repo, template):
    # The template ships the fingerprint of this exact assembled key.
    root = repo({"src/config.py": f'aws_key = "{AWS}"\n'})
    assert "SS002" in codes(analyze(Args(input=str(root))))

    allow = template("secret-sweeper", "allowlist.example.json")
    report = analyze(Args(input=str(root), allowlist=str(allow)))
    assert "SS002" not in codes(report)
    assert report.summary["allowlisted_suppressed"] >= 1
