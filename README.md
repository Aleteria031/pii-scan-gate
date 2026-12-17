# pii-scan-gate

A pre-commit gate that catches the most common way personal data leaks into a git repository: the raw file is ignored, but a file derived from it is not.

A typical case: `.gitignore` excludes `*.pdf`, so the scanned patient or participant records stay out of git. But `fixtures/ground-truth/sample-01.json`, which was extracted from `sample-01.pdf` and holds the same names, birth dates, and phone numbers, is tracked. Looking at `.gitignore` alone, the project seems protected. This gate looks for tracked derivative files (`.json`, `.csv`, `.db`, … under paths such as `fixtures/`, `ground-truth/`, `golden/`, `datasets/`) whose same-name source file exists in the working tree and is ignored, and blocks the commit.

It also scans tracked or staged content for PII and secrets: resident registration numbers, phone numbers, dates of birth near a label, emails, secret-looking assignments, and real names from a list you supply. Patterns are tuned for Korean data (Korean ID numbers, phone formats, name matching with a Korean particle filter), but the `.gitignore` check is language-independent.

The folder is also a Claude Code [Agent Skill](https://code.claude.com/docs/en/skills): `SKILL.md` tells the agent to run the gate right before `git init`, a first commit, or adding fixtures and ground-truth data.

## Install

Requirements: Python 3 and the `git` command. The gate itself uses the standard library only. Optional:

- [PyMuPDF](https://pypi.org/project/PyMuPDF/) to read `.pdf` files (also needed by the self-test)
- `hwp5html` (from [pyhwp](https://pypi.org/project/pyhwp/)) to read Hangul `.hwp` files
- Tesseract for `--ocr` on scanned PDFs

Without an extractor, those files are counted as skipped or unreadable in the result, never silently treated as clean.

```
git clone https://github.com/Aleteria031/pii-scan-gate.git
cd pii-scan-gate
python examples/gitignore_hole_demo.py
```

To use it as a Claude Code skill, put the folder at `.claude/skills/pii-scan-gate/` in your project, or at `~/.claude/skills/pii-scan-gate/` for all projects.

## Usage

Right before a commit, scan only the lines you are adding:

```
python scripts/scan_pii_gate.py --repo . --names @names.txt --staged-diff
```

- `--staged-diff`: added lines of staged files (recommended before each commit). Files already in history are not re-flagged on every commit.
- `--staged`: full content of staged files.
- no scope flag: every tracked file (periodic audit).
- `--names`: real names to look for, comma-separated or `@file` (commas and newlines both work). Without it the name check is off, and the result says so in `realname_scan`.
- `--allow-email-sha256 FILE`: emails that may be public, one lowercase SHA-256 per line.
- `--ocr`: OCR scanned PDFs with no text layer (slow).

Exit codes: `0` PASS, `1` BLOCK, `2` usage or environment error. Output is one JSON object. Read `summary` before trusting a clean result: it states how many files were read, skipped, or unreadable. Holes are listed in `gitignore_holes`, PII findings in `pii_violations`.

To run it on every commit, call it from `.git/hooks/pre-commit`:

```
#!/bin/sh
exec python path/to/scan_pii_gate.py --repo . --staged-diff --names @path/to/names.txt
```

Keep the names file outside the repository.

## Self-test

```
python scripts/scan_pii_gate.py --self-test
python examples/gitignore_hole_demo.py
```

The first runs 143 synthetic cases for the patterns, filters, and file readers and prints JSON ending with `"verdict": "PASS"`. It needs PyMuPDF. The second builds three throwaway git repositories with synthetic files and checks that the gate blocks the leaky one, passes the sealed one, and does not report a hole when no raw source file exists. It prints `RESULT: PASS (5/5)`.

Tested with Python 3.14 on Windows (both commands). On Linux (WSL2) only the demo was run, because PyMuPDF was not installed there; without PyMuPDF the self-test stops with `ModuleNotFoundError: No module named 'fitz'`. macOS has not been checked.

## Limitations

- Check A only finds derivatives with the **same file stem** as the ignored source. A derivative renamed to `case01.json` is not linked to `sample-01.pdf`.
- Derivative detection relies on extension and path hints (`fixture`, `ground-truth`, `golden`, `sample`, `seed`, `dataset`). Other folder names are not checked.
- PII patterns are regular expressions, not a trained model. Names are found only from your list. Large lists (1,000+) and two-character Korean names produce false positives; the result separates exact hits from spaced-out hits to help review.
- Binary and UTF-16 files are scanned in full even with `--staged-diff`, because git has no line diff for them.
- Files without an extension are skipped (and counted).
- This repository contains synthetic PII-shaped strings in its self-test, so the gate flags its own source by design.

## Related tools

- [Presidio](https://github.com/data-privacy-stack/presidio) is a full PII detection and anonymization framework. It already includes Korean recognizers (resident and foreign registration numbers, driver's license, passport, business registration number). Use it if you need broad text analysis or anonymization.
- [detect-secrets](https://github.com/Yelp/detect-secrets) and [ggshield](https://github.com/GitGuardian/ggshield) are pre-commit secret scanners with far wider secret coverage than the simple secret heuristic here.
- [ko-pii](https://github.com/Marker-Inc-Korea/ko-pii) detects and pseudonymizes Korean PII in text.

None of these, as far as we found, checks for the ignored-source / tracked-derivative asymmetry. That check is the main reason this gate exists.

## License

MIT. See [LICENSE](LICENSE).
