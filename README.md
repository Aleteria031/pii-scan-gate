# pii-scan-gate

A single-file Python command-line tool that you run before `git commit`. It blocks two things: personal data and secrets in the files you are committing, and an easily overlooked leak where the raw file is ignored but a file derived from it is not.

A typical case of that leak: `.gitignore` excludes `*.pdf`, so the scanned patient or participant records stay out of git. But `fixtures/ground-truth/sample-01.json`, which was extracted from `sample-01.pdf` and holds the same names, birth dates, and phone numbers, is tracked. Looking at `.gitignore` alone, the project seems protected.

The gate runs two checks:

- **`.gitignore` check**: finds tracked derivative files (extensions `.json .jsonl .csv .txt .ndjson .db .sqlite .sqlite3` whose path contains `fixture`, `ground-truth`, `ground_truth`, `groundtruth`, `golden`, `sample`, `seed`, or `dataset`) when a source file with the same name and extension `.pdf .hwp .hwpx .docx .doc .xlsx .xls .zip` exists in the working tree and is ignored. This check is language-independent.
- **PII check**: scans tracked or staged content for resident registration numbers, phone numbers, dates of birth near a label, emails, secret-looking assignments, and real names from a list you supply. Patterns are tuned for Korean data: Korean ID numbers and phone formats, and a particle filter: a short Korean name that is immediately followed by a grammatical particle (the Korean equivalent of "of", "to", "or") is treated as part of an ordinary word and not reported. This removes the most frequent false positive of substring name matching, at the cost of also missing a real name written with a particle.

The folder is also a Claude Code [Agent Skill](https://code.claude.com/docs/en/skills): `SKILL.md` tells the agent to run the gate right before `git init`, a first commit, or adding fixtures and ground-truth data.

## Install

Requirements: Python 3 (tested with 3.14; older versions not checked; use `python3` if that is your command name) and the `git` command. The gate itself uses the standard library only. Optional:

- [PyMuPDF](https://pypi.org/project/PyMuPDF/) to read `.pdf` files (also needed by the self-test): `pip install pymupdf`
- `hwp5html` (from [pyhwp](https://pypi.org/project/pyhwp/)) to read Hangul `.hwp` files: `pip install pyhwp`
- Tesseract for `--ocr` on scanned PDFs

If a `.pdf` or `.hwp` file is in scope and its extractor is missing, the file is reported as unreadable and the gate exits 1 (BLOCK). Other binary files (images, archives) have no extractor; they are counted under `skipped` and do not change the exit code.

```
git clone https://github.com/Aleteria031/pii-scan-gate.git
cd pii-scan-gate
python examples/gitignore_hole_demo.py
```

To use it as a Claude Code skill, put the folder at `.claude/skills/pii-scan-gate/` in your project, or at `~/.claude/skills/pii-scan-gate/` for all projects.

## Usage

Point `--repo` at the repository you want to check, not at this tool's folder. Minimal run (every tracked file, no name list):

```
python scripts/scan_pii_gate.py --repo /path/to/your-repo
```

Right before a commit, scan only the lines you are adding and look for real names. Keep the name list outside the checked repository. It is plain UTF-8 text with names separated by commas or newlines:

```
python scripts/scan_pii_gate.py --repo /path/to/your-repo --names @/path/outside/names.txt --staged-diff
```

- `--staged-diff`: added lines of staged files (recommended before each commit). Files already in history are not re-flagged on every commit.
- `--staged`: full content of staged files.
- no scope flag: every tracked file (periodic audit).
- `--names`: real names to look for, comma-separated or `@file` (commas and newlines both work). Without it the name check is off, and the result says so in `realname_scan`.
- `--allow-email-sha256 FILE`: emails that may be public, one SHA-256 hex digest per line, computed on the lowercased address without surrounding spaces: `python -c "import hashlib; print(hashlib.sha256('author@example.org'.lower().encode()).hexdigest())"`
- `--ocr`: OCR scanned PDFs with no text layer (slow).

Exit codes: `0` PASS, `1` BLOCK (a hole, a PII finding, or an unreadable file), `2` usage or environment error. Output is one JSON object. Read `summary` before trusting a PASS: it states how many files were read, skipped, or unreadable, and skipped files were not checked. Holes are listed in `gitignore_holes`, PII findings in `pii_violations`.

To run it on every commit, save this as `.git/hooks/pre-commit` in the repository you want to protect (inside a hook, `--repo .` is that repository):

```
#!/bin/sh
exec python /path/to/pii-scan-gate/scripts/scan_pii_gate.py --repo . --staged-diff --names @/path/outside/names.txt
```

On Linux, macOS, and WSL make it executable: `chmod +x .git/hooks/pre-commit`.

## Self-test

```
python scripts/scan_pii_gate.py --self-test
python examples/gitignore_hole_demo.py
```

The first runs 143 synthetic cases for the patterns, filters, and file readers and prints JSON ending with `"verdict": "PASS"`. It needs PyMuPDF. The second builds three throwaway git repositories with synthetic files and checks that the gate blocks the leaky one, passes the sealed one, and does not report a hole when no raw source file exists. It prints `RESULT: PASS (5/5)`.

Tested with Python 3.14 on Windows 11 (PyMuPDF 1.27) and on Ubuntu under WSL2 (PyMuPDF 2.2, installed in a virtual environment): both commands pass on both systems, with the same 143/143 self-test result. Without PyMuPDF the self-test stops with `ModuleNotFoundError: No module named 'fitz'`. macOS has not been checked.

## Limitations and no warranty

This gate is a helper, not a guarantee. It finds PII with regular expressions and a name list you supply, so it can miss personal data that does not match those patterns (for example a name not on your list, an unusual number format, or text inside an image). A PASS does not mean that your repository meets any law, regulation, or data protection requirement, and neither this tool nor its output is legal or compliance advice. The software is provided "as is", without warranty of any kind (see [LICENSE](LICENSE)).

Known gaps:

- The `.gitignore` check only finds derivatives with the **same file stem** as the ignored source. A derivative renamed to `case01.json` is not linked to `sample-01.pdf`.
- Derivative detection relies on the extension and path hint lists above (a hint matches anywhere in the lowercased path, so `fixture` also matches `fixtures/`). Other folder names are not checked.
- PII patterns are regular expressions, not a trained model. Names are found only from your list. Large lists (1,000+) and two-character Korean names produce false positives; the result separates exact hits from spaced-out hits to help review.
- Binary and UTF-16 files are scanned in full even with `--staged-diff`, because git has no line diff for them.
- Files without an extension are skipped (and counted).
- This repository contains synthetic PII-shaped strings in its self-test, so the gate flags its own source by design.

## Optional dependencies and licenses

The gate is MIT licensed and uses only the Python standard library. The optional file readers are separate projects under different licenses. They are not bundled with or vendored into this repository; if you want them, you install them yourself:

| Package | Used for | License (checked 2026-12-18 on PyPI and in the upstream repository) |
|---|---|---|
| [PyMuPDF](https://github.com/pymupdf/PyMuPDF) | reading `.pdf` files, self-test | AGPL-3.0, or a commercial license from Artifex |
| [pyhwp](https://github.com/mete0r/pyhwp) (`hwp5html`) | reading `.hwp` files | AGPL-3.0 (upstream LICENSE file; PyPI lists AGPL-3.0-or-later) |

The gate imports PyMuPDF inside its own process and calls `hwp5html` as an external command. Check whether these licenses fit your use before installing them. `--ocr` also needs a Tesseract binary that you install separately; its license is not covered here.

## Related tools

- [Presidio](https://github.com/data-privacy-stack/presidio) is a full PII detection and anonymization framework. It already includes Korean recognizers (resident and foreign registration numbers, driver's license, passport, business registration number). Use it if you need broad text analysis or anonymization.
- [detect-secrets](https://github.com/Yelp/detect-secrets) and [ggshield](https://github.com/GitGuardian/ggshield) are pre-commit secret scanners with far wider secret coverage than the simple secret heuristic here.
- [ko-pii](https://github.com/Marker-Inc-Korea/ko-pii) detects and pseudonymizes Korean PII in text.

None of these, as far as we found, checks for the ignored-source / tracked-derivative asymmetry. That check is the main reason this gate exists.

## License

MIT. See [LICENSE](LICENSE).
