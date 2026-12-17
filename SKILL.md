---
name: pii-scan-gate
description: 'Pre-commit gate that scans a git repository for PHI/PII and secrets, and for .gitignore asymmetry holes (the raw source file extension is ignored, but a derived fixture/JSON/DB with the same stem is tracked). Use right before git init, the first commit, or reviewing staged changes in projects that handle medical or personal data, and right before adding ground-truth, fixture, golden, or dataset files to version control. Triggers: "PHI scan", "PII check", "check personal data before commit", "find .gitignore holes", "check for real names". The moment you are about to commit right after git add is itself a trigger.'
---

# pii-scan-gate: block PHI/PII before it enters git history

A gate that stops personal data **before it reaches git history**. All logic lives in `scripts/scan_pii_gate.py` (single file, standard library only; optional extractors listed below).

## When

- Right after `git init`, **before the first commit**. PHI that enters history cannot be removed without rewriting history (`git filter-repo`).
- Right before tracking data under `fixtures/`, `ground-truth/`, `golden/`, `datasets/`.
- After staging, right before committing (`--staged-diff`).

## Why

A common leak pattern: `.gitignore` excludes the raw PDF, but `fixtures/ground-truth/sample-01.json`, which holds the same names, birth dates, and phone numbers, is tracked. Looking only at the raw file, the project seems protected while the derivative leaks. This gate detects that asymmetry mechanically.

## Two checks

| Check | What | Typical case |
|---|---|---|
| **A. gitignore-hole** | A derivative (`.json/.jsonl/.db/.sqlite/.csv/.txt` under a `fixture/ground-truth/golden/sample/seed/dataset` path) is tracked while a **source file with the same stem exists in the working tree** and is ignored by `.gitignore` | raw `.pdf` ignored, derived `.json` tracked |
| **B. pii-scan** | Tracked or staged content checked for Korean resident/foreign registration numbers, phone numbers, dates of birth (label nearby), emails, secret literals, and real names from `--names` | names also match the spaced-out form used in signature fields |

**Korean particle filter**: substring matching of short Korean names produces false positives when a common syllable is followed by a particle or conjunction. A name directly followed by one is not counted. Trade-off: a real name followed by a particle is also suppressed, so pass `--names` accurately.

## Procedure

1. **Pick the repository root** (the folder with `.git`).
2. **Collect real names**. Accuracy of the name check depends on `--names`. Pass names comma-separated or as `@file` (commas and newlines both split). Do not include placeholder names; they only add noise.
3. **Run the gate**:
   ```bash
   python scripts/scan_pii_gate.py --repo "<repo>" --names @names.txt --staged-diff
   ```
   - `--staged-diff`: recommended right before a commit. Check B looks only at **added lines** of staged files. Check A still runs per file.
   - `--staged`: full content of staged files.
   - neither: every tracked file (periodic audit).
   - `--ocr`: OCR scanned PDFs with no extractable text (slow; audit only). Without it those files are reported as unreadable and block.
   - `--allow-email-sha256 <file>`: emails allowed to be public (for example, published author contacts), one lowercase SHA-256 per line. Plain values are never stored.
   - Exit codes: `0` PASS, `1` BLOCK, `2` usage or environment error.
4. **Read the result**:
   - `gitignore_holes` non-empty: ignore the derivative too, or anonymize it before tracking.
   - `pii_violations` non-empty: anonymize (names to codes, remove or mask contacts and birth dates) and rerun.
   - Check `summary` first: `targets = read + skipped + unreadable`. A result of zero violations means little if few files were actually read.
   - `realname_scan` says whether the name check ran. A PASS with `off(--names not given)` is not evidence that no names are present.
5. **Rerun after fixing** and commit only after PASS (exit 0). For a first commit, leave raw cases out, anonymize, then add them.

## Self-test

```bash
python scripts/scan_pii_gate.py --self-test
```

Prints JSON with `passed`, `failed`, and `verdict`. Only exit 0 counts as PASS. The self-test needs PyMuPDF (`fitz`). `python examples/gitignore_hole_demo.py` reproduces check A end to end in throwaway repositories.

## Boundaries

- Binary documents: `.docx`, `.pptx`, `.xlsx`, `.hwpx` are read in memory from their XML; `.pdf` needs PyMuPDF; `.hwp` needs the `hwp5html` command. No extracted plain-text copy is written to disk. Files with no extractor are counted under `skipped.binary_no_extractor`.
- Files without an extension are skipped on purpose and counted.
- Text with `\uXXXX` escapes (for example `json.dumps` with `ensure_ascii`) is unescaped before scanning. UTF-16 files with a BOM are decoded as UTF-16.
- Binary and UTF-16 files are scanned in full even with `--staged-diff`, because git has no line diff for them.
- Large name lists (1,000+) make the spaced-out name pattern match ordinary prose. Results split hits into `names_solid` and `names_spaced_only`; read spaced-only hits in context. Two-character names collide with common Korean nouns; run them separately and read every hit.
- Category values that leak into a roster (education, sex, job title, column labels) are removed from the name list and reported in `names_excluded_category`.
- This repository itself contains synthetic PII-shaped test strings (`010-1234-5678`, sample dates). The gate is expected to flag them; review that every match is synthetic.
- The gate detects exposure only. Anonymization is done by your own project scripts.
