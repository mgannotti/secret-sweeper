---
name: secret-sweeper
description: Scan a source working tree for committed credentials — provider keys, private keys, tokens, connection strings, and high-entropy strings — and report every one MASKED, never in the clear. Trigger when the user says "/secret-sweeper", "scan for secrets", "are there any credentials in this repo", "check for leaked API keys", "did we commit a secret", or points at a checkout and asks whether it is safe to publish. This reads a SOURCE WORKING TREE on disk. To check an outbound message, email, or draft before sending it, use /output-sanitizer instead; to find credentials already printed into log files, use /error-triage. It reads the current files, not git history — a secret already deleted from the tree but still reachable in history is out of scope.
---

# Secret Sweeper

The dangerous thing about a committed credential is not that it is visible — it
is that it is *durable*. The moment a key lands in a working tree it is one push
from history, and git history does not forget. Deleting the line makes the
current checkout look clean while the value stays live and reachable in every
clone and every backup. So the only honest remediation is rotation: revoke the
value, issue a new one, and keep the new one out of the tree entirely. Every
finding here repeats that, because "remove the line" is the fix that feels done
and isn't.

This tool also obeys one rule without exception: **it never emits a secret.**
Every value it finds is passed through the shared `mask()` helper first, which
produces a locator and a stable fingerprint — `AKI…len=20 fp=ec24008b2a07` — and
nothing an attacker can use. A finding tells you where to go and proves two
findings are the same secret, and it does that without ever reproducing the
value in the JSON, the Markdown, the HTML, or on stdout.

## What this is not

- **`/output-sanitizer`** inspects an outbound message or draft you are about to
  send. This inspects a working tree already on disk.
- **`/error-triage`** clusters log files and redacts credentials it finds in
  them. This scans *source*, not logs.

## Inputs

- **A directory** — the root of a working tree. Files are walked with the shared
  `iter_repo_files`, so dependency and build trees (`node_modules`, `.venv`,
  `dist`, …) are skipped and never counted as secrets.
- **`--allowlist <path>`** — a JSON file of reviewed false positives:
  `{"fingerprints": ["ec24008b2a07"], "paths": ["tests/fixtures/**"]}`. Entries
  match on **fingerprint or path, never on the value** — the allowlist never
  contains a secret either. `templates/allowlist.example.json` is a starting
  point.
- **`--min-entropy <float>`** — the floor for the entropy fallback (default
  `3.5`). Raise it to quiet the SS005 tier; lower it to catch more and drown in
  false positives.
- **`--max-entropy-findings <int>`** — how many SS005 findings reach the report
  before the rest are counted in a note (default `25`).

## How to run it

```
python scripts/secret_sweeper.py --input path/to/worktree --outdir out/secret-sweeper
python scripts/secret_sweeper.py --input . --allowlist allowlist.json --outdir out/secret-sweeper
```

Artifacts are JSON, Markdown, and a self-contained HTML report. A CRITICAL
finding sets the verdict to `block`.

## What it detects

- `SS001` **CRITICAL** — a private key file or PEM `BEGIN … PRIVATE KEY` block.
- `SS002` **CRITICAL** — a provider credential matching a high-confidence pattern
  (AWS `AKIA…`, Slack `xox…`, GitHub `ghp_…`, Google `AIza…`, a JWT, an Azure
  shared key), in ordinary source or configuration.
- `SS003` **HIGH** — a `.env` file that is present and not excluded by
  `.gitignore`. If there is no `.gitignore`, the report says it cannot confirm
  either way rather than assuming.
- `SS004` **HIGH** — a credential assigned in a source file, or a live-looking
  value in a config template, or a password embedded in a connection string.
- `SS005` **MEDIUM** — a high-entropy string matching no known pattern. **This is
  the false-positive tier** — a content hash, a UUID, or a base64 asset all land
  here — so it is a prompt to look, not a verdict. Lockfiles, documentation, and
  binary assets are exempt from it entirely, and it is capped (see below).
- `SS006` **MEDIUM** — the reduced-confidence tier: the same shapes as `SS001`,
  `SS002`, and `SS004`, but found in **test scaffolding, documentation, or a
  commented-out line**. Still reported, still names the provider — it just does
  not block.
- `SS007` **LOW** — a connection string that names a user with no password: an
  account-name leak, not a credential. The username is masked too.
- `SS008` **LOW** — an unfilled substitution placeholder (`${API_KEY}`,
  `<your-token>`): it marks where a real value is expected and later pasted by
  hand.
- `SS009` **MEDIUM** — the same fingerprint in more than one file. A credential
  that has been copied is one that gets missed at rotation time.

Every finding carries a recommendation that names where the value should live
(an environment variable or a secret store) and reminds you to **rotate, not just
delete**.

## Limits — state these when you report

- **This reads the working tree, not git history.** A secret removed from the
  current files but still reachable in an earlier commit is invisible here. Scan
  history separately before you call a repository clean.
- **SS005 over-reports, and that is structural.** Entropy cannot tell a key from
  a hash. Expect false positives in that tier and say so — raising
  `--min-entropy` trades recall for quiet. It is capped at 25 findings per run
  (`--max-entropy-findings`) with the remainder counted in a note, because
  uncapped it reached four figures on a real repository and buried everything
  above it.
- **Context lowers severity, and can be wrong.** A credential in a test file, a
  markdown page, or a commented-out line is reported as `SS006` rather than
  critical, on the assumption it is an example. Sometimes it is not: people
  comment out real values, and fixture credentials get copied from production.
  Nothing is suppressed — read the `SS006` list before you call the repo clean.
- **A fingerprint is not anonymity for a weak secret.** `fp=` is derived with
  PBKDF2 and a fixed salt, so it is stable enough to allowlist against but
  expensive to search. That is a cost, not a wall: a four-digit PIN or a
  dictionary word is still recoverable offline by someone who has the report.
  Exact lengths are withheld below 20 characters for the same reason. Treat a
  findings report as sensitive — it is a map of where the credentials are.
- **Fingerprints changed in v1.1.0.** An allowlist written against v1.0.0
  suppresses nothing now; rebuild it from a fresh report.
- **Documentation is exempt from the assignment tier for the same reason.** A
  README showing `api_key = "sk-…"` is a tutorial. Against a docs-heavy
  repository this rule was the difference between 350 high-severity findings and
  one.
- **`.gitignore` handling is deliberately simplified.** It honors plain patterns
  and basenames but does not implement negation (`!`) or the full precedence
  rules of gitignore. Treat SS003 as "look at this", not a git oracle.
- **Detection is pattern- and entropy-based**, so a secret with no recognizable
  shape and ordinary-looking entropy (a short passphrase, a natural-language
  token) can slip through. Absence of findings is not proof of cleanliness.
- **Binary and very large files are skipped**, so a credential baked into a
  compiled artifact or an oversized data file is out of scope.

## Guardrails

Reads a directory of text files and an optional allowlist. Writes three
artifacts to the output directory and nothing else. No network, no git
invocation, no modification of the tree it scans. **No secret value is ever
written to any artifact or to stdout** — everything is masked, and that property
has a dedicated test asserting a planted value appears in none of the three
rendered outputs.
