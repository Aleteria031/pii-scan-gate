#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pre-commit PHI and secret scanning gate.

Run two checks in a single pass.

  A) gitignore-hole: Detect cases where .gitignore excludes sensitive source
     files (.pdf, .hwp, .docx, etc.) but derivatives containing the same
     sensitive information (JSON fixtures, runtime databases, ground truth)
     are tracked or staged, exposing their contents.
     One observed example involved an ignored source PDF whose derivative,
     fixtures/ground-truth/sample-01.json, remained exposed.

  B) pii-scan: Scan tracked or staged text files for patterns identifying
     real names, contact information, and dates of birth. Detect names with
     spaces between characters, as commonly written in signature fields.
     Filter Korean particle suffixes to reduce false positives caused by
     ordinary words that resemble names.

This file is the single source of truth for the scanning logic.

Exit codes: 0 = no violations, 1 = violations detected (block commit),
2 = usage or environment error.
Output is always JSON. Force UTF-8 on stdout to avoid cp949 console errors.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile

# Avoid UnicodeEncodeError when printing Korean text or symbols on cp949 consoles.
if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="")

# --- Check A: Gaps in .gitignore coverage -----------------------------------

# Source extensions typically excluded by .gitignore due to size or sensitivity.
_SENSITIVE_SOURCE_EXT = {".pdf", ".hwp", ".hwpx", ".docx", ".doc", ".xlsx", ".xls", ".zip"}

# Extension and path indicators for derivatives likely to contain the same data.
_DERIVED_EXT = {".json", ".jsonl", ".db", ".sqlite", ".sqlite3", ".csv", ".txt", ".ndjson"}
_DERIVED_PATH_HINTS = (
    "fixture", "fixtures", "ground-truth", "ground_truth", "groundtruth",
    "golden", "sample", "samples", "seed", "seeds", "datasets", "dataset",
)

# --- Check B: PII patterns --------------------------------------------------

# Phone numbers: mobile (hyphens, no separators, or dots), landline, and service numbers.
_RE_PHONE = re.compile(
    r"(?<!\d)("
    r"01[016789][\s.\-]?\d{3,4}[\s.\-]?\d{4}"      # Mobile
    r"|0(?:2|[3-6][1-5]|70)[\s.\-]?\d{3,4}[\s.\-]?\d{4}"  # Landline
    r"|1(?:5|6|8)\d{2}[\s.\-]?\d{4}"               # Service number
    r")(?!\d)"
)

# ISO-8601 timestamps with seconds, fractional seconds, and offsets can match
# the landline pattern inside "HH:MM:SS.fffffff". For example, part of
# "33:02.8756944" resembles a Seoul landline number.
# Requiring a nearby label, as for dates of birth, would miss standalone phone
# numbers, which are already PII. Exclude only matches contained entirely
# within timestamp spans to preserve detection elsewhere.
_RE_ISO_TS = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:\d{2})?"
)

# DOI suffixes can resemble landline numbers. Exclude only matches within DOI tokens.
_RE_DOI = re.compile(r"(?i)\b10\.\d{4,9}/[-._;()/:A-Z0-9]+")

# Digits in NCBI accession numbers (RefSeq `XM_003456789`, GenBank, etc.)
# can resemble landline numbers. A single NGS gene expression spreadsheet
# accounted for 14,809 of 15,070 phone matches in XLSX files.
# These values occur in string cells, so narrowing extraction would leave
# the false positives in place and repeatedly block commits of the file.
# As with timestamps, DOIs, and hashes, exclude only fully contained matches.
# A positive control verifies that nearby phone numbers remain detectable.
_RE_ACCESSION = re.compile(r"(?<![A-Za-z0-9_])[A-Z]{2}_\d{6,}(?:\.\d+)?")


# Digit sequences within hexadecimal hashes (SHA-256, SHA-1, or MD5) can
# resemble landline numbers. For example, the rules_v0.4.json hash in
# EXPECTED_SHA256.json, `11c06e2d5d06150256306c048d62cb5d...`, contains
# `06150256306`, which matches the format 061-5025-6306.
# Repeated updates to the rules would otherwise trigger recurring false alarms.
# Exclude only matches contained entirely within a hash span.
# Require at least one hexadecimal letter [a-f] so purely numeric sequences
# cannot be mistaken for hashes and conceal potential phone numbers.
_RE_HEXRUN = re.compile(
    r"(?<![0-9a-fA-F])(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])"
)


# Exclude matches fully contained in three recurring sources of false positives:
# date-suffixed artifact IDs (`P02-20261023`), path-derived asset IDs, and labeled PMIDs.
_RE_DATED_ID = re.compile(r"[A-Za-z]+\d*-(?:19|20)\d{6}(?!\d)")
_RE_ASSET_ID = re.compile(r"\basset-[0-9a-f]{12}\b")
_RE_PMID = re.compile(r"(?i)\bpmid\b[\"']?\s*[:=]?\s*[\"']?\d{1,9}")


def _hash_spans(text, exact_len=None):
    spans = [(m.start(), m.end()) for m in _RE_HEXRUN.finditer(text)]
    if exact_len is not None:
        spans = [(start, end) for start, end in spans if end - start == exact_len]
    return spans


def _phone_hits(text):
    """Exclude phone matches fully contained in timestamps, DOIs, accessions, IDs, or hashes."""
    skip_spans = [(m.start(), m.end()) for m in _RE_ISO_TS.finditer(text)]
    skip_spans += [(m.start(), m.end()) for m in _RE_DOI.finditer(text)]
    skip_spans += [(m.start(), m.end()) for m in _RE_ACCESSION.finditer(text)]
    for rx in (_RE_DATED_ID, _RE_ASSET_ID, _RE_PMID):
        skip_spans += [(m.start(), m.end()) for m in rx.finditer(text)]
    skip_spans += _hash_spans(text)
    hits = []
    for m in _RE_PHONE.finditer(text):
        if any(s <= m.start() and m.end() <= e for s, e in skip_spans):
            continue
        hits.append({"pos": m.start()})
    return hits

# Date of birth: years 1900 through 2099, with dot, slash, or hyphen separators.
# Require a nearby label because an unrestricted pattern also matches routine
# YYYY-MM-DD timestamps in commit dates, work logs, and other repository files.
_RE_DOB = re.compile(
    r"(?<!\d)(19|20)\d{2}[.\-/](0?[1-9]|1[0-2])[.\-/](0?[1-9]|[12]\d|3[01])(?!\d)"
)

# Count a date as a violation only if at least one label occurs in the surrounding window.
# Include lowercase "dob" to recognize JSON keys such as `"dob": "1975.03.12"`.
_DOB_LABELS = ("생년월일", "생년", "생일", "출생", "DOB", "dob", "Date of Birth", "date of birth")
_DOB_WINDOW = 20  # Characters before and after the match, covering nearby labels and JSON keys.


def _dob_hits(text):
    """Count only dates with a nearby birth date label to reduce false positives."""
    hits = []
    for m in _RE_DOB.finditer(text):
        window = text[max(0, m.start() - _DOB_WINDOW): m.end() + _DOB_WINDOW]
        if any(lbl in window for lbl in _DOB_LABELS):
            hits.append({"pos": m.start()})
    return hits

# Korean resident registration number (RRN), a high-priority violation.
_RE_RRN = re.compile(r"(?<!\d)\d{6}[\s\-]?[1-4]\d{6}(?!\d)")


def _rrn_dateish(digits):
    """Check whether the first six digits have plausible YYMMDD components.

    Resident and foreign registration numbers begin with a birth date.
    In a scan of 47 PDFs, all 40 apparent RRNs were patent registration
    numbers. For example, `1021992000000` (patent 10-2199200-0000) matches
    the pattern as `102199` followed by `2` and `000000`.
    Excluding prefixes `10` and `20` would cover only known patent and
    utility model formats. Checking the month and day instead uses a property
    of RRNs that also rules out other unrelated numeric identifiers.
    """
    mm, dd = int(digits[2:4]), int(digits[4:6])
    return 1 <= mm <= 12 and 1 <= dd <= 31


def _rrn_hits(text):
    skip_spans = _hash_spans(text, exact_len=64)
    return [
        m for m in _RE_RRN.finditer(text)
        if not any(start <= m.start() and m.end() <= end for start, end in skip_spans)
        and _rrn_dateish("".join(c for c in m.group() if c.isdigit()))
    ]

# Email addresses
_RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# Store only SHA-256 hashes of lowercase addresses approved for disclosure,
# such as published author contacts. The default set is empty.
# Supply --allow-email-sha256 <file> with one hash per line to populate it.
ALLOWED_EMAIL_SHA256 = set()


def _load_email_allowlist(path):
    """Add hashes to ALLOWED_EMAIL_SHA256. Reject entries other than 64 hex digits."""
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            h = ln.strip().lower()
            if not h or h.startswith("#"):
                continue
            if not re.fullmatch(r"[0-9a-f]{64}", h):
                raise ValueError("not a sha256 hex: %r" % ln.strip())
            ALLOWED_EMAIL_SHA256.add(h)

# Secret and token literals (a heuristic for key-value assignments).
_RE_SECRET = re.compile(
    r"(?i)(api[_\-]?key|secret|token|passwd|password|private[_\-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9/+_\-]{16,}"
)

# Korean particles and suffixes attached to ordinary two- or three-character
# words can produce false name matches. Exclude matches followed by these suffixes.
_JOSA_SUFFIX = (
    "료의", "에게", "또는", "으로", "에서", "부터", "까지", "처럼", "보다",
    "의", "가", "이", "은", "는", "을", "를", "과", "와", "도", "만", "에", "로",
    "님", "씨", "께", "한테",
)

# Extracting participant names from XLSX rosters can also pick up categorical
# values from the same table, including education, gender, occupation, position,
# and response values. These tokens can trigger thousands of matches in prose
# and demographic tables, making genuine name findings difficult to review.
# In one roster of 1,303 entries of at least three characters, a single degree
# category produced nine apparent links to participant demographic tables.
# Apply the filter here so every roster generator uses the same exclusions.
_ROSTER_CATEGORY_VALUES = frozenset((
    # Exclude column headers that were inadvertently parsed as names.
    # Two header values in a roster of 19 two-character entries accounted
    # for 96.6% of 23,383 contiguous matches.
    "이름", "성명", "참가자명", "성별", "학력", "직업", "직위", "자격", "연령",
    "연령대", "경력", "시력", "코드", "번호", "비고", "유효", "무효", "구분",
    # Education and degree categories found in extracted rosters.
    "무학", "초졸", "중졸", "고졸", "전문대졸", "대졸", "대학원졸",
    "전문학사", "학사", "석사", "박사", "수료", "재학", "휴학", "졸업",
    "고등학교", "전문대학", "대학교", "대학원", "석사과정", "박사과정",
    # Gender and response categories
    "남성", "여성", "남자", "여자", "해당없음", "해당사항없음", "없음", "있음",
    "기타", "미상", "무응답", "예", "아니오", "아니요", "성공", "실패",
    "가능", "불가능", "정상", "비정상", "양성", "음성", "보통", "만족", "불만족",
    # Occupations, job titles, and roles
    "의사", "간호사", "약사", "교수", "부교수", "조교수", "연구원", "연구교수",
    "학생", "주부", "회사원", "자영업", "무직", "전문의", "전공의", "인턴",
    "레지던트", "임상병리사", "방사선사", "물리치료사", "응급구조사",
    "센터장", "팀장", "과장", "부장", "실장", "원장", "대리", "사원", "차장",
    "참가자", "피험자", "대상자", "사용자", "평가자", "관찰자", "진행자",
    "일반인", "의료인", "비의료인", "건강인", "환자",
))

# Report categories filtered by _load_names in JSON so roster reductions remain visible.
NAMES_EXCLUDED_CATEGORY = []

TEXT_EXT = {
    ".txt", ".md", ".json", ".jsonl", ".ndjson", ".csv", ".tsv", ".py", ".ts",
    ".js", ".yaml", ".yml", ".xml", ".html", ".sql", ".env", ".ini", ".cfg", ".toml",
    # Skip counts revealed unscanned scripts, a common location for hardcoded
    # credentials, including 73 .sh files and 66 .ps1 files.
    ".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".r",
    ".svg", ".css", ".xhtml", ".log", ".patch", ".diff", ".out", ".scad",
}
# Files without extensions remain outside the scan. Of 207 such tracked files,
# 180 were empty `.gitkeep` files. The remaining 27 included VCS configuration
# files such as `.gitignore` and `.gitattributes`, plus `LICENSE` and `pre-commit`.
# Content sniffing offered little benefit. Skip counts keep this omission visible.
MAX_BYTES = 4_000_000  # Skip very large files. Check A separately covers binary derivatives such as runtime databases.

# Backup suffixes follow the underlying text extension, as in `settings.json.bak`
# or `goldenset_v1.json.bak-v1`. os.path.splitext sees only the final suffix,
# which can cause the entire file to be excluded from text scanning.
# One tracked backup contained participant names and had never been scanned.
# As with quoted Git paths, a skipped scan can appear identical to a clean scan.
_RE_BAK_SUFFIX = re.compile(r"^\.(bak|backup|orig|save|old|copy|prev|tmp)([-_.]?v?\d+)?$")


def _text_ext(path):
    """Return the underlying text extension after removing backup suffixes, or None.

    Accepting any text-like segment would cause binary files such as
    `report.0.pptx` and `a.json.pdf` to be decoded as UTF-8, producing
    false positives from arbitrary bytes. Strip only known backup suffixes.
    """
    stem, ext = os.path.splitext(path)
    for _ in range(3):  # Allow nested backup suffixes such as .json.bak.old.
        ext = ext.lower()
        if ext in TEXT_EXT:
            return ext
        if not _RE_BAK_SUFFIX.match(ext):
            return None
        stem, ext = os.path.splitext(stem)
    return None


# --- Binary document extraction ---------------------------------------------
# Binary extraction covered 1,343 of 2,070 previously skipped files.
# A full scan extracted 1,336 of those 1,343 files in 80 seconds (audit section 7.9).
# Avoid retaining extracted copies. Plaintext extracted from participant records
# is itself PHI. Even untracked copies can be indexed by graphify, synchronized,
# or accidentally included in a later `git add`.
# The OOXML and PDF extractors accept paths and return text in memory.
# Initial `.hwp` support was deferred because `hwp5txt` took 147 seconds for
# 253 files and returned only 1/47 of the text per file seen with DOCX,
# suggesting table content was lost. `python -m hwp5.hwp5txt` exited with
# code 0 and empty stdout, making every file appear clean. HWP extraction
# requires a positive control containing text in a table.
_OOXML_EXT = {".docx", ".pptx", ".xlsx", ".hwpx"}   # ZIP and XML, including OWPML in HWPX.
_EXTRACTABLE_EXT = _OOXML_EXT | {".pdf", ".hwp"}

# Limit the `.hwp` input file size before extraction. MAX_BYTES applies to
# extracted text and cannot prevent expensive processing of large inputs.
# Of 270 tracked HWP files totaling 324 MB, eight exceeded 1 MB. A single
# 62.6 MB file consumed 300 seconds of a 966-second scan before timing out.
# ponytail: This fixed limit targets one outlier. Reassess it if the size distribution changes.
HWP_MAX_INPUT = 8_000_000
HWP_TIMEOUT_SEC = 120
_RE_XMLTAG = re.compile(r"<[^>]+>")


def _ooxml_text(path):
    """Combine XML content from a ZIP archive after stripping tags.

    Replace tags with spaces. Removing them without a separator can join
    digits from adjacent cells into apparent phone numbers or RRNs absent
    from the original document.
    """
    out = []
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if name.lower().endswith((".xml", ".rels")):
                out.append(_RE_XMLTAG.sub(" ", zf.read(name).decode("utf-8", "replace")))
    return " ".join(out)


def _pdf_ocr_text(path):
    """Read scanned PDF images with Tesseract when explicitly enabled by `--ocr`.

    OCR is expensive. Processing 93 pages across 16 files took 284 seconds,
    about 2.5 times the 115-second full gate scan. Scanned documents rarely
    appear in the staged checks used before commits. OCR is mainly useful
    for full audits.
    Use the system Tesseract installation and `TESSDATA_PREFIX`. Missing
    components raise an exception so the file is reported as unreadable
    instead of silently returning zero findings.
    """
    import fitz
    fitz.TOOLS.mupdf_display_errors(False)
    out = []
    with fitz.open(path) as doc:
        for page in doc:
            out.append(page.get_textpage_ocr(language="kor+eng", dpi=200,
                                             full=True).extractText())
    return " ".join(out)


def _pdf_text(path):
    # Use the existing PyMuPDF dependency. Let ImportError propagate so the
    # caller reports the file as unreadable instead of returning zero findings.
    import fitz
    # MuPDF can write damaged-PDF warnings to stdout from native code.
    # Suppress them to keep stdout valid JSON for hooks and runners.
    # Five warning lines preceding the JSON once caused json.load to fail.
    fitz.TOOLS.mupdf_display_errors(False)
    with fitz.open(path) as doc:
        return " ".join(str(page.get_text()) for page in doc)


def _hwp_text(path):
    """Extract Hangul `.hwp` document content with `hwp5html`.

    Avoid `hwp5txt` because it loses text inside tables. In forms composed
    mainly of tables, comparisons yielded 50 versus 8,508 characters and
    258 versus 14,126 characters. `python -m hwp5.hwp5txt` also returned
    exit code 0 and empty stdout for all 253 files, making them appear clean.
    Use the HTML console entry point exclusively.
    Keep output in a temporary directory and remove it immediately afterward
    to avoid retaining plaintext copies.
    """
    with tempfile.TemporaryDirectory() as out:
        run = subprocess.run(["hwp5html", "--output", out, path],
                             capture_output=True, timeout=HWP_TIMEOUT_SEC,
                             env=dict(os.environ, PYTHONUTF8="1"))
        if run.returncode != 0:
            raise OSError("hwp5html rc=%d: %s" % (
                run.returncode, (run.stderr or b"")[:120].decode("utf-8", "replace")))
        chunks = []
        for root, _, names in os.walk(out):
            for name in names:
                if name.endswith((".html", ".xhtml")):
                    chunks.append(open(os.path.join(root, name), encoding="utf-8",
                                       errors="replace").read())
    doc = "\n".join(chunks)
    # Exclude the leading <style> block because measurements in mm can resemble phone numbers.
    body = doc.split("</style>")[-1] if "</style>" in doc else doc
    return _RE_XMLTAG.sub(" ", body).replace("&#13;", "\n")


def _binary_text(path, ext, ocr=False):
    if ext in _OOXML_EXT:
        return _ooxml_text(path)
    if ext == ".hwp":
        return _hwp_text(path)
    if ext == ".pdf":
        text = _pdf_text(path)
        # Empty extracted text suggests a scanned PDF. Retry only when OCR
        # is enabled to avoid duplicate text and unnecessary processing.
        if ocr and not text.strip():
            return _pdf_ocr_text(path)
        return text
    raise ValueError("No extractor available for extension: %s" % ext)


# Files read from HEAD blobs, reset on each call to check_b_pii. Distinguish
# files missing from the working tree from those successfully read from history.
HEAD_SOURCED = []


def _ole_magic(path):
    """Check for an OLE compound document to identify potentially encrypted OOXML.

    A password-protected `.docx` uses an OLE container (`EncryptedPackage`)
    in place of a ZIP archive, causing `zipfile` to raise
    `BadZipFile: File is not a zip file`. This message can suggest corruption
    even when the document is intact and simply requires a password.
    Three such files were fully readable after decryption. Reporting the
    correct cause helps reviewers choose decryption over file repair.
    """
    try:
        with open(path, "rb") as fh:
            return fh.read(8) == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    except OSError:
        return False


def _head_blob_text(cwd, f, ocr=False):
    """Read a tracked file missing from the working tree from its HEAD blob.

    Return None if retrieval fails. Deleting a working copy leaves its
    plaintext in history. An audit recovered all six missing tracked files
    through a separate script and found no real names in them.
    Avoid this fallback in diff mode. Staged deletions have no added lines,
    and scanning their full history would repeatedly block deletion commits
    because of pre-existing PII.
    """
    try:
        out = subprocess.run(["git", "-c", "core.quotepath=false", "show", "HEAD:" + f],
                             cwd=cwd, capture_output=True)
    except (FileNotFoundError, OSError):
        return None
    if out.returncode != 0:
        return None
    raw_ext = os.path.splitext(f)[1].lower()
    if _text_ext(f) is None and raw_ext in _EXTRACTABLE_EXT:
        # Binary extractors require a path. Remove the temporary file immediately afterward.
        with tempfile.TemporaryDirectory() as td:
            tp = os.path.join(td, "blob" + raw_ext)
            with open(tp, "wb") as fh:
                fh.write(out.stdout)
            return _binary_text(tp, raw_ext, ocr=ocr)
    return out.stdout.decode("utf-16" if out.stdout[:2] in _UTF16_BOMS else "utf-8", "replace")


# PowerShell 5.1 writes UTF-16 with a BOM by default when redirecting with `>`.
# Decoding as UTF-8 with replacement inserts NULs between characters, preventing
# matches for Korean text, phone numbers, and email addresses. Of 9,253 tracked
# text files, 67 used this encoding, including one with an email and two phones.
# Check only for a BOM. No BOM-less UTF-16 or cp949 files were observed.
# If encountered, report them as unreadable rather than guess the encoding
# and introduce false positives.
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")


def _is_utf16(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(2) in _UTF16_BOMS
    except OSError:
        return False


def _run_git(args, cwd):
    # Require core.quotepath=false. By default, Git quotes non-ASCII paths
    # and emits octal escapes such as `"_\354\266\224/..."`. Passing these
    # strings directly to os.path.join causes open() to raise OSError.
    # Silently skipping such errors can disable most scanning in repositories
    # with Korean paths. Two staged files with identical contents once produced
    # different results solely because one filename contained Korean characters.
    try:
        out = subprocess.run(
            ["git", "-c", "core.quotepath=false"] + args, cwd=cwd,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
    except FileNotFoundError:
        return None
    if out.returncode != 0:
        return None
    return out.stdout


def _listed_files(cwd, staged_only):
    """List staged files when staged_only is set, otherwise list all tracked files."""
    if staged_only:
        raw = _run_git(["diff", "--cached", "--name-only", "--diff-filter=ACM"], cwd)
    else:
        raw = _run_git(["ls-files"], cwd)
    if raw is None:
        return None
    return [f.strip() for f in raw.splitlines() if f.strip()]


def _added_lines_from_diff(raw):
    """Extract only added line contents from git diff output for independent testing.

    Skip `+++ b/path` headers and remove one leading `+` from added lines.
    Discard deleted lines (`-`), context, and hunk headers (`@@`).
    All contents of a new file are additions, preserving full coverage
    when the file is first committed.
    """
    out = []
    for ln in (raw or "").splitlines():
        if ln.startswith("+++"):
            continue
        if ln.startswith("+"):
            out.append(ln[1:])
    return "\n".join(out)


def _staged_added_text(cwd, path):
    """Return added text for one staged file, or None if Git fails."""
    raw = _run_git(["diff", "--cached", "-U0", "--", path], cwd)
    if raw is None:
        return None
    return _added_lines_from_diff(raw)


def _is_ignored(cwd, path):
    """Check whether .gitignore excludes the path."""
    out = subprocess.run(
        ["git", "check-ignore", "-q", path], cwd=cwd,
        capture_output=True, text=True,
    )
    return out.returncode == 0  # 0 = ignored


def name_pattern(name):
    """Match names with optional spaces between characters, as in anonymize.py."""
    return re.compile(r"\s*".join(re.escape(c) for c in name))


def _name_hits(text, names):
    """Find real name positions, excluding apparent matches followed by Korean particles."""
    hits = []
    for name in names:
        for m in name_pattern(name).finditer(text):
            # Skip following whitespace and check for particles or conjunctions.
            # Cover both attached particles and conjunctions following a space.
            tail = text[m.end():m.end() + 4].lstrip()
            if any(tail.startswith(j) for j in _JOSA_SUFFIX):
                continue  # Suppress false positives caused by particles or conjunctions.
            # A match is contiguous when its text exactly equals the roster name.
            # This reproduces the second audit pass, which searches for each
            # name without spaces. The same particle filter has already run.
            # A file qualifies for that pass if it has any contiguous match.
            # Classifying the existing matches avoids scanning the file again.
            hits.append({"name": name, "pos": m.start(),
                         "spaced": m.group(0) != name})
    return hits


_RE_UESC = re.compile(r"\\u([0-9a-fA-F]{4})")


def _unescape_u(text):
    """Decode `\\uXXXX` escape sequences into characters.

    The default `json.dumps` setting, ensure_ascii, stores Korean characters
    in this form. Scanning only the raw text misses real names and returns
    zero matches. This affected 30 of 1,960 files in one document archive.
    Leave `\\u` sequences without four hex digits unchanged, including
    Windows paths such as `C:\\users`.
    """
    if "\\u" not in text:
        return text
    return _RE_UESC.sub(lambda m: chr(int(m.group(1), 16)), text)


def scan_text(text, names):
    text = _unescape_u(text)
    findings = []
    for label, rx in (
        ("email", _RE_EMAIL), ("secret", _RE_SECRET),
    ):
        found = rx.findall(text)
        if label == "email":
            found = [e for e in found if hashlib.sha256(e.lower().encode("utf-8")).hexdigest() not in ALLOWED_EMAIL_SHA256]
        n = len(found)
        if n:
            findings.append({"kind": label, "count": n})
    rrn_n = len(_rrn_hits(text))
    if rrn_n:
        findings.append({"kind": "rrn", "count": rrn_n})
    phone_n = len(_phone_hits(text))
    if phone_n:
        findings.append({"kind": "phone", "count": phone_n})
    dob_n = len(_dob_hits(text))
    if dob_n:
        findings.append({"kind": "dob", "count": dob_n})
    if names:
        nh = _name_hits(text, names)
        if nh:
            findings.append(_realname_finding(nh))
    return findings


def _realname_finding(nh):
    """Classify contiguous name matches as the default second audit pass.

    In two audits, roughly 30% of initial matches contained spaces.
    Reviewers previously repeated the second pass manually. The gate can
    produce the same classification using its existing patterns and constants.

    Keep spaced matches because signature fields commonly separate the
    characters of a name with spaces. Preserve the existing count and names
    fields for consumers and append `*_solid` and `names_spaced_only`.
    The verdict remains unchanged. A file containing only spaced matches
    still counts as a violation.
    """
    solid = [h for h in nh if not h["spaced"]]
    all_names = {h["name"] for h in nh}
    solid_names = {h["name"] for h in solid}
    return {
        "kind": "realname",
        "count": len(nh),
        "names": sorted(all_names),
        # Names also found contiguously qualify for contextual review in the second audit pass.
        "count_solid": len(solid),
        "names_solid": sorted(solid_names),
        # Keep spaced-only names as violations even when an audit dismisses them as false positives.
        "names_spaced_only": sorted(all_names - solid_names),
    }


def check_a_gitignore_holes(cwd, files):
    """Find tracked derivatives whose corresponding source files are ignored."""
    holes = []
    for f in files:
        ext = os.path.splitext(f)[1].lower()
        low = f.lower()
        looks_derived = ext in _DERIVED_EXT and any(h in low for h in _DERIVED_PATH_HINTS)
        if not looks_derived:
            continue
        # Require an existing source file with the same stem that .gitignore
        # excludes. This avoids reporting hypothetical sources based on patterns alone.
        stem = os.path.splitext(f)[0]
        shadowed = []
        for sext in _SENSITIVE_SOURCE_EXT:
            probe = stem + sext
            if os.path.exists(os.path.join(cwd, probe)) and _is_ignored(cwd, probe):
                shadowed.append(sext)
        # Confirm that the tracked derivative itself remains exposed.
        if shadowed and not _is_ignored(cwd, f):
            holes.append({"derived": f, "shadowed_source_ext": sorted(shadowed)})
    return holes


def check_b_pii(cwd, files, names, diff_only=False, ocr=False):
    """With diff_only=True, scan only staged additions where line diffs are available.

    The gate aims to block PII before it enters history. Repeated full-file
    scans of previously committed files also flag existing PII, creating
    recurring alerts that can make the gate impractical.
    For example, a design document describing the PII patterns contained
    synthetic examples such as 010-1234-5678 that repeatedly triggered BLOCK.
    New files retain full coverage because every line is an addition.
    Use tracked mode without --staged for a full audit.
    """
    violations = []
    unreadable = []
    # Count skipped files by reason. Four defects previously made unscanned
    # files appear clean: stale corpus paths, ignored OSError exceptions,
    # quoted Git paths, and backup suffixes. All produced exit 0 and zero hits.
    # Reporting the counts and reasons makes future coverage gaps visible.
    skipped = {"non_text_ext": 0, "binary_no_extractor": 0, "oversize": 0,
               "staged_diff_unavailable": 0}
    del HEAD_SOURCED[:]          # Reset per call to keep file origins accurate across scans.
    read = 0
    for f in files:
        raw_ext = os.path.splitext(f)[1].lower()
        binary = _text_ext(f) is None and raw_ext in _EXTRACTABLE_EXT
        if _text_ext(f) is None and not binary:
            # Separate extensionless files, including empty `.gitkeep` files,
            # from binaries without extractors. The former have limited benefit
            # from scanning, while the latter may warrant future extractor support.
            skipped["binary_no_extractor" if raw_ext else "non_text_ext"] += 1
            continue
        ap = os.path.join(cwd, f)
        if binary:
            # Binary files lack line diffs, so scan the entire file even in staged mode.
            # This is an explicit exception to the added-lines-only rule.
            # Recommitting a binary containing existing PII intentionally triggers
            # BLOCK each time because the entire file represents the change.
            try:
                # Keep the size lookup inside the try block. A tracked file
                # missing from the working tree can raise FileNotFoundError
                # and terminate the scan before it produces any JSON.
                # Report missing files as unreadable when recovery fails.
                if raw_ext == ".hwp" and os.path.getsize(ap) > HWP_MAX_INPUT:
                    # Large HWP inputs can take minutes to extract. A 62.6 MB file timed out after 300 seconds.
                    skipped["oversize"] += 1
                    continue
                text = _binary_text(ap, raw_ext, ocr=ocr)
            except Exception as exc:
                # Report extraction failures, missing files, and missing libraries
                # as unreadable so an incomplete scan cannot appear clean.
                # A missing working copy may still have a readable HEAD blob.
                # Check path existence directly. PyMuPDF raises its own
                # FileNotFoundError derived from RuntimeError, for which
                # isinstance(exc, FileNotFoundError) returns False.
                # Checking the exception type previously missed four deleted PDFs.
                text = None
                if not diff_only and not os.path.exists(ap):
                    text = _head_blob_text(cwd, f, ocr=ocr)
                    if text is not None:
                        HEAD_SOURCED.append(f)
                if text is None:
                    detail = "%s: %s" % (type(exc).__name__, str(exc)[:160])
                    if isinstance(exc, zipfile.BadZipFile) and _ole_magic(ap):
                        detail += " — Possible encrypted OOXML (OLE EncryptedPackage). A password may be required."
                    unreadable.append({"file": f, "detail": detail})
                    continue
            if not text.strip():
                # Successful extraction can return zero characters, especially
                # for scanned PDFs. All 16 observed examples were signed activity
                # reports. Report them as unreadable to avoid a false clean result.
                unreadable.append({"file": f, "detail": "Extracted 0 characters — possible scanned document (OCR required)"})
                continue
            if len(text.encode("utf-8", "replace")) > MAX_BYTES:
                skipped["oversize"] += 1
                continue
        elif diff_only and not _is_utf16(ap):
            # Git treats UTF-16 as binary and returns `Binary files differ`
            # without added lines. Route UTF-16 files to the full scan below
            # to avoid counting an empty diff as a completed scan.
            text = _staged_added_text(cwd, f)
            if text is None:          # A failed Git diff differs from an empty string with zero additions.
                skipped["staged_diff_unavailable"] += 1
                continue
            if len(text.encode("utf-8", "replace")) > MAX_BYTES:
                skipped["oversize"] += 1
                continue
        else:
            try:
                if os.path.getsize(ap) > MAX_BYTES:
                    skipped["oversize"] += 1
                    continue
                with open(ap, encoding="utf-16" if _is_utf16(ap) else "utf-8",
                          errors="replace") as fh:
                    text = fh.read()
            except OSError as exc:
                # Silently continuing after read errors concealed the Git path
                # quoting defect for over two months. Record incomplete scans.
                text = None
                if not diff_only and not os.path.exists(ap):
                    text = _head_blob_text(cwd, f)
                    if text is not None:
                        HEAD_SOURCED.append(f)
                if text is None:
                    unreadable.append({"file": f, "detail": str(exc)[:200]})
                    continue
        read += 1
        fnd = scan_text(text, names)
        if fnd:
            violations.append({"file": f, "findings": fnd})
    return violations, unreadable, skipped, read


def realname_2nd_pass(violations):
    """Summarize files, name pairs, and hits for initial and contiguous matches.

    These counts were previously calculated manually for each audit.
    A pair consists of a file and a name. Subtracting contiguous pairs from
    initial pairs gives the spaced-only count. This subtraction affects
    the summary alone and leaves the violation list unchanged.
    """
    f1 = s1 = h1 = fs = ss = hs = 0
    for v in violations:
        for fnd in v["findings"]:
            if fnd["kind"] != "realname":
                continue
            f1 += 1
            s1 += len(fnd["names"])
            h1 += fnd["count"]
            if fnd["count_solid"]:
                fs += 1
                ss += len(fnd["names_solid"])
                hs += fnd["count_solid"]
    return {
        "stage1": {"files": f1, "pairs": s1, "hits": h1},
        "solid": {"files": fs, "pairs": ss, "hits": hs},
        "spaced_only_pairs": s1 - ss,
        "spaced_only_ratio": (round((s1 - ss) / s1, 3) if s1 else 0.0),
        "note": ("solid = file-name pairs with a contiguous match, selected for contextual review "
                 "in the second audit pass. Spaced-only pairs still affect the verdict because "
                 "signature fields commonly separate name characters with spaces."),
    }


NO_NAMES_WARNING = ("Real name scanning was skipped because --names was omitted. "
                    "A PASS is not evidence that no real names are present. Detection requires a name list.")


def _realname_scan_state(names):
    """Record whether name scanning ran so callers can distinguish it from zero findings."""
    return "on(%d names)" % len(names) if names else "off(--names not given)"


BINARY_FULL_SCAN_NOTE = ("Binary documents (OOXML, HWPX, PDF) and UTF-16 text lack line diffs, "
                         "so --staged-diff scans their entire contents. Recommitting a binary "
                         "containing existing PII intentionally triggers BLOCK each time.")


def _scan_warnings(names, diff_only=False):
    out = [] if names else [NO_NAMES_WARNING]
    if diff_only:
        out.append(BINARY_FULL_SCAN_NOTE)
    return out


def _summary_line(verdict, listed, read, skipped, unreadable, holes, pii):
    """Always show read, skipped, and unreadable counts together on one line.

    The number of listed files should equal the sum of these three counts.
    A discrepancy makes an unreported omission visible.
    """
    detail = " · ".join("%s %d" % (k, v) for k, v in skipped.items() if v) or "none"
    return ("%s | listed %d = read %d + skipped %d + unreadable %d | skip reasons: %s "
            "| gaps %d · violations %d"
            % (verdict, listed, read, sum(skipped.values()), unreadable,
               detail, holes, pii))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Pre-commit PHI and secret scanning gate")
    ap.add_argument("--repo", default=".", help="Git repository root (default: current directory)")
    ap.add_argument("--staged", action="store_true", help="Scan the entire contents of staged files only")
    ap.add_argument("--staged-diff", action="store_true",
                    help="Scan only staged additions where possible. Recommended before commits to avoid "
                         "repeatedly flagging existing PII. Check A still examines whole-file tracking status")
    ap.add_argument("--names", default="", help="Comma-separated list of real names to detect, or @path")
    ap.add_argument("--ocr", action="store_true",
                    help="Use Tesseract for scanned PDFs that yield no text. Full audits can be slow "
                         "(284 seconds for 93 pages across 16 files). Disabled by default. Without OCR, "
                         "these files remain unreadable and trigger BLOCK")
    ap.add_argument("--allow-email-sha256", default="",
                    help="File containing one SHA-256 hash per line for lowercase email addresses approved for disclosure")
    ap.add_argument("--self-test", action="store_true", help="Run self-tests with synthetic cases")
    args = ap.parse_args(argv)
    if args.allow_email_sha256:
        try:
            _load_email_allowlist(args.allow_email_sha256)
        except (OSError, ValueError) as e:
            print(json.dumps({"error": "allow-email-sha256: %s" % e}, ensure_ascii=False))
            return 2

    if args.self_test:
        return _self_test()

    cwd = os.path.abspath(args.repo)
    names = _load_names(args.names)

    # --staged-diff limits the file list to staged files, where staged additions exist.
    staged_scope = args.staged or args.staged_diff
    files = _listed_files(cwd, staged_scope)
    if files is None:
        print(json.dumps({"error": "Git is unavailable or the directory is not a Git repository", "repo": cwd},
                         ensure_ascii=False))
        return 2

    # Check A uses the file list even in diff mode. A newly tracked derivative
    # can expose sensitive data regardless of how many lines were added.
    holes = check_a_gitignore_holes(cwd, files)
    pii, unreadable, skipped, files_read = check_b_pii(
        cwd, files, names, diff_only=args.staged_diff, ocr=args.ocr)
    verdict = "BLOCK" if (holes or pii or unreadable) else "PASS"

    result = {
        "repo": cwd,
        "scope": "staged-diff" if args.staged_diff else ("staged" if args.staged else "tracked"),
        "files_scanned": len(files),
        # files_scanned counts listed files. Preserve the field name for existing
        # consumers and report the actual read, skipped, and unreadable counts.
        # Their sum must equal the listed count. A discrepancy indicates a coverage gap.
        "files_read": files_read,
        # Files missing from the working tree and read from HEAD blobs count as
        # successfully read. Their plaintext remains in repository history.
        "files_read_from_head": list(HEAD_SOURCED),
        "skipped": skipped,
        "summary": _summary_line(verdict, len(files), files_read, skipped,
                                 len(unreadable), len(holes), len(pii)),
        # Name scanning requires a roster. A PASS without a roster can create
        # false confidence. The same files once passed without --names and
        # produced 11 real name findings with a three-name roster.
        # Preserve the existing verdict and explicitly report scan coverage.
        "realname_scan": _realname_scan_state(names),
        # Excluded roster categories include education, gender, occupation, and position.
        # Any entries here indicate that the roster generator admitted non-name values.
        "names_excluded_category": list(NAMES_EXCLUDED_CATEGORY),
        # Automatically calculate the contiguous-match counts previously compiled by hand.
        "realname_2nd_pass": realname_2nd_pass(pii),
        "warnings": _scan_warnings(names, diff_only=args.staged_diff),
        "gitignore_holes": holes,
        "pii_violations": pii,
        # Any unreadable file triggers a BLOCK verdict. Treating incomplete
        # scans as clean previously concealed a coverage failure for two months.
        "unreadable": unreadable,
        "verdict": verdict,
    }
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 1 if (holes or pii) else 0


def _load_names(spec):
    """Parse inline names or an @file using both commas and newlines as separators.

    Two safeguards address previously observed failures.
      1. Splitting an @file only on newlines treats a single comma-separated
         line as one long name. This silently disables matching and once
         produced a false clean result across 3,042 repository files.
      2. Returning an empty list on read failure allows a mistyped path to
         suppress scanning. Exit with code 2 for usage or environment errors.
    """
    if not spec:
        return []
    if spec.startswith("@"):
        path = spec[1:]
        try:
            with open(path, encoding="utf-8") as fh:
                raw = fh.read()
        except OSError as exc:
            print(json.dumps({"error": "names_file_unreadable", "path": path,
                              "detail": str(exc)}, ensure_ascii=False))
            sys.exit(2)
    else:
        raw = spec
    items = [s.strip() for s in re.split(r"[,\r\n]+", raw) if s.strip()]
    # Record excluded category values so reductions in the roster remain visible.
    del NAMES_EXCLUDED_CATEGORY[:]
    NAMES_EXCLUDED_CATEGORY.extend(
        sorted({s for s in items if s in _ROSTER_CATEGORY_VALUES}))
    return [s for s in items if s not in _ROSTER_CATEGORY_VALUES]


def _self_test():
    """Test scanning logic, including patterns and particle filtering, directly."""
    cases = []

    def check(desc, cond):
        cases.append({"case": desc, "ok": bool(cond)})

    # Detect names with spaces between characters.
    check("Detect a name with spaces between characters",
          bool(_name_hits("서명: 박 다 온 (인)", ["박다온"])))
    check("Detect a contiguous real name",
          bool(_name_hits("연구책임자 홍길동", ["홍길동"])))

    # Suppress false positives when a Korean particle follows a potential name.
    check("Suppress a false positive from a possessive suffix", not _name_hits("자료의 내용", ["자료"]))
    check("Suppress a false positive from a dative particle", not _name_hits("환자에게 안내", ["환자"]))
    check("Suppress a false positive from a following conjunction", not _name_hits("동의 또는 거부", ["동의"]))
    check("Suppress a false positive from a topic particle", not _name_hits("보호자는 서명", ["보호자"]))
    # A genuine name followed by a particle can be indistinguishable from
    # these false positives. Supply an accurate list of names.

    # Exercise the same _phone_hits function used by scan_text for all phone formats.
    check("Detect a hyphenated mobile number", bool(_phone_hits("010-1234-5678")))
    check("Detect a dot-separated mobile number", bool(_phone_hits("010.1234.5678")))
    check("Detect a landline with area code 02", bool(_phone_hits("02-123-4567")))
    check("Detect a landline with area code 031", bool(_phone_hits("031-123-4567")))
    check("Detect a service number starting with 1588", bool(_phone_hits("1588-1234")))
    check("Ignore a numeric sequence unrelated to phones", not _phone_hits("주문번호 20250717001"))
    # Regression cases for timestamp false positives in hook heartbeat logs.
    check("Ignore apparent landlines in ISO timestamps with fractional seconds and an offset",
          not _phone_hits("﻿2026-07-18T21:33:02.8756944+09:00"))
    check("Ignore apparent phone numbers in ISO timestamps with whole seconds",
          not _phone_hits("2026-07-18T21:33:02+09:00"))
    check("Detect a phone number next to a timestamp",
          bool(_phone_hits("2026-07-18T21:33:02.8756944+09:00 문의 010-1234-5678")))

    # Regression cases for DOI suffixes resembling landlines in manuscript revisions.
    check("Ignore apparent landlines inside a DOI",
          not _phone_hits("doi:10.1234/0311234567"))
    check("Ignore apparent landlines inside a DOI URL",
          not _phone_hits("https://doi.org/10.1234/031-123-4567"))
    check("Detect a phone number next to a DOI",
          bool(_phone_hits("doi:10.1234/0311234567 문의 031-123-4567")))

    # Regression cases for hexadecimal hash false positives in EXPECTED_SHA256.json.
    _HASH = "11c06e2d5d06150256306c048d62cb5d37927e238fce6613ff720dc70c787a47"
    check("Ignore an apparent phone number in an observed SHA-256 hash", not _phone_hits(_HASH))
    check("Ignore an apparent phone number in a JSON hash value",
          not _phone_hits('"rules_json_sha256": "%s"' % _HASH))
    check("Detect a phone number next to a hash",
          bool(_phone_hits('"sha": "%s", "tel": "010-1234-5678"' % _HASH)))
    # Guard against excessive exclusions by requiring a hexadecimal letter.
    # Embedding a phone number inside a longer digit sequence would test
    # the existing _RE_PHONE boundaries ((?<!\d)/(?!\d)) before hash exclusion.
    # Test the span rule and detection of adjacent phone numbers separately.
    check("Exclude purely numeric sequences from hash spans", not _RE_HEXRUN.search("0" * 64))
    check("Detect a phone number next to a purely numeric sequence",
          bool(_phone_hits("주문번호 " + "1" * 40 + " 문의 010-1234-5678")))
    check("Keep phone matches inside short hexadecimal sequences of at most 31 characters",
          bool(_phone_hits("ab" + "0212345678" + "cd")))

    # Test --staged-diff addition parsing independently of Git.
    _DIFF = (
        "diff --git a/x.md b/x.md\n"
        "--- a/x.md\n"
        "+++ b/x.md\n"
        "@@ -1,2 +1,2 @@\n"
        "-옛줄 010-1111-2222\n"
        "+새줄 010-1234-5678\n"
        " 문맥줄 031-123-4567\n"
    )
    _added = _added_lines_from_diff(_DIFF)
    check("Extract only added line contents from a diff", _added == "새줄 010-1234-5678")
    check("Exclude the `+++` diff header", "b/x.md" not in _added)
    check("Exclude deleted lines and context from a diff",
          "010-1111-2222" not in _added and "031-123-4567" not in _added)
    # A new file consists entirely of additions, preserving full coverage on its first commit.
    check("Extract the entire contents of a new file from its diff",
          _added_lines_from_diff("+++ b/n.md\n@@ -0,0 +1,2 @@\n+A\n+B\n") == "A\nB")

    # Date-of-birth detection requires a nearby label to avoid matching routine dates.
    check("Detect a DOB preceded by a Korean label", bool(_dob_hits("생년월일 1990.01.01")))
    check("Detect a DOB after a Korean label and colon", bool(_dob_hits("생년월일: 1990.01.01")))
    check("Detect a DOB under the JSON key 'dob'", bool(_dob_hits('"dob": "1975.03.12"')))
    check("Detect a DOB followed by its label", bool(_dob_hits("1985-12-31 (생년월일)")))
    check("Ignore an unlabeled date in a work log heading",
          not _dob_hits("## 19:12 · 인프라 점검 · 2026-07-18 판정 완료"))
    check("Ignore unlabeled commit and release dates",
          not _dob_hits("커밋 2026-07-18 초기화, 다음 릴리즈 2026-08-01 예정"))
    check("Ignore a standalone date without a DOB label", not _dob_hits("1985-12-31"))

    # Resident registration numbers
    check("Detect an RRN", bool(_RE_RRN.search("900101-1234567")))
    _RRN_HASH = "3dc304f508beb5d111069df4aa3ab546a926b80f1626802432937fc2c165d620"
    check("Ignore an apparent RRN inside a SHA-256 hash",
          not any(f["kind"] == "rrn" for f in scan_text(_RRN_HASH, [])))
    check("Detect an RRN next to a SHA-256 hash",
          any(f["kind"] == "rrn" for f in scan_text(_RRN_HASH + " 900101-1234567", [])))

    # Test both positive and negative cases for date checks that exclude unrelated numeric IDs.
    _PAT = "예시 장치 및 방법(1021992000000) 예시 영상 처리 방법(1022882000000)"
    check("Ignore patent registration numbers with an invalid month of 21",
          not any(f["kind"] == "rrn" for f in scan_text(_PAT, [])))
    check("Detect an RRN next to patent registration numbers",
          any(f["kind"] == "rrn" for f in scan_text(_PAT + " 900101-1234567", [])))
    check("Reject day 32 at the upper day boundary", not _rrn_hits("901232-1234567"))
    check("Reject month 00 at the lower month boundary", not _rrn_hits("900001-1234567"))
    check("Detect December 31 within the valid component ranges", bool(_rrn_hits("901231-1234567")))
    check("Detect an RRN without a hyphen", bool(_rrn_hits("9001011234567")))
    check("Exclude foreign registration number formats with second-part prefixes 5 through 8",
          not _rrn_hits("900101-5234567"))

    # Secrets
    check("Detect a secret literal",
          bool(_RE_SECRET.search('api_key = "sk-abcdef0123456789abcd"')))

    # Indicators of derivatives in .gitignore checks
    check("Recognize a derived fixture path",
          "ground-truth" in "fixtures/ground-truth/sample-01.json".lower())

    # Guard against newline-only @file parsing and silent fallback on read errors.
    check("Parse comma-separated inline names", _load_names("김가나,이다라") == ["김가나", "이다라"])
    import tempfile
    _td = tempfile.mkdtemp()
    _one = os.path.join(_td, "one_line.txt")
    with open(_one, "w", encoding="utf-8") as fh:
        fh.write("김가나,이다라,박마바")
    check("Parse a single comma-separated line in an @file as separate names",
          _load_names("@" + _one) == ["김가나", "이다라", "박마바"])
    _multi = os.path.join(_td, "multi_line.txt")
    with open(_multi, "w", encoding="utf-8") as fh:
        fh.write("김가나\n이다라\n\n박마바\n")
    check("Preserve newline-separated name parsing in an @file",
          _load_names("@" + _multi) == ["김가나", "이다라", "박마바"])
    _mixed = os.path.join(_td, "mixed.txt")
    with open(_mixed, "w", encoding="utf-8") as fh:
        fh.write("김가나, 이다라\n박마바\n")
    check("Parse mixed commas and newlines in an @file", _load_names("@" + _mixed) == ["김가나", "이다라", "박마바"])
    try:
        _load_names("@" + os.path.join(_td, "__absent__.txt"))
        _absent_exit = None
    except SystemExit as exc:
        _absent_exit = exc.code
    check("Exit with code 2 when the names file is missing", _absent_exit == 2)

    # Make skipped name scans explicit to prevent misinterpretation of a PASS.
    check("Report realname_scan as off without names", _realname_scan_state([]) == "off(--names not given)")
    check("Report realname_scan as on with names", _realname_scan_state(["김가나", "이다라"]) == "on(2 names)")
    check("Issue one warning when names are absent", _scan_warnings([]) == [NO_NAMES_WARNING])
    check("Negative control: issue no warning when names are supplied", _scan_warnings(["김가나"]) == [])
    check("Explicitly warn against interpreting PASS as evidence of no real names", "PASS" in NO_NAMES_WARNING
          and "is not evidence" in NO_NAMES_WARNING)

    # Roster filtering prevents education categories from entering the name list.
    check("Exclude education categories from the roster",
          _load_names("김가나,전문학사,이다라") == ["김가나", "이다라"])
    check("Record excluded categories so roster reductions remain visible",
          NAMES_EXCLUDED_CATEGORY == ["전문학사"])
    check("Exclude gender and job title categories",
          _load_names("남성,센터장,박마바") == ["박마바"])
    check("Exclude column headers that were parsed as names",
          _load_names("이름,유효,성명,박마바") == ["박마바"]
          and NAMES_EXCLUDED_CATEGORY == sorted({"이름", "유효", "성명"}))
    check("Negative control: preserve ordinary names",
          _load_names("김가나,이다라") == ["김가나", "이다라"]
          and NAMES_EXCLUDED_CATEGORY == [])
    check("Negative control: preserve longer names containing a category value",
          _load_names("남성훈") == ["남성훈"])
    check("Report name scanning as off when every roster entry is excluded",
          _realname_scan_state(_load_names("전문학사,학사")) == "off(--names not given)")

    # Classify contiguous matches automatically in the second name audit pass.
    _rn = lambda t: [f for f in scan_text(t, ["박다온"]) if f["kind"] == "realname"][0]
    _solid = _rn("담당 박다온 확인")
    check("Second pass: count a contiguous name as a solid match",
          _solid["count_solid"] == 1 and _solid["names_solid"] == ["박다온"]
          and _solid["names_spaced_only"] == [])
    _sp = _rn("서명: 박 다 온 (인)")
    check("Second pass: list a spaced-only name with zero solid matches",
          _sp["count_solid"] == 0 and _sp["names_solid"] == []
          and _sp["names_spaced_only"] == ["박다온"])
    check("Second pass: retain spaced-only matches as violations",
          _sp["count"] == 1 and _sp["names"] == ["박다온"])
    _mix = _rn("서명: 박 다 온 (인) / 담당 박다온")
    check("Second pass: count a name as solid when both forms occur in one file",
          _mix["count"] == 2 and _mix["count_solid"] == 1
          and _mix["names_spaced_only"] == [])
    check("Negative control: exclude a contiguous name followed by a particle",
          not [f for f in scan_text("박다온의 자료", ["박다온"])
               if f["kind"] == "realname"])
    # Decode \uXXXX escapes so ensure_ascii JSON remains covered by name scanning.
    _esc = lambda s: "".join("\\u%04x" % ord(c) for c in s)
    check("Detect an escaped real name in ensure_ascii JSON",
          any(f["kind"] == "realname"
              for f in scan_text('{"signer": "%s"}' % _esc("홍길동"), ["홍길동"])))
    check("Negative control: ignore unrelated escaped characters and preserve incomplete \\u escapes",
          not scan_text('{"signer": "%s"}' % _esc("가나다"), ["홍길동"])
          and _unescape_u("~") == "~")
    _agg = realname_2nd_pass([{"file": "a.md", "findings": [_sp]},
                              {"file": "b.md", "findings": [_solid]}])
    check("Second-pass totals: two initial files and pairs, one solid file, pair, and hit, spaced-only ratio 0.5",
          _agg["stage1"]["files"] == 2 and _agg["stage1"]["pairs"] == 2
          and _agg["solid"]["files"] == 1 and _agg["solid"]["pairs"] == 1
          and _agg["solid"]["hits"] == 1
          and _agg["spaced_only_pairs"] == 1 and _agg["spaced_only_ratio"] == 0.5)
    check("Negative control: return zero totals when there are no real name violations",
          realname_2nd_pass([])["stage1"]["pairs"] == 0
          and realname_2nd_pass([])["spaced_only_ratio"] == 0.0)

    # Backup suffixes previously caused a .json.bak-v1 file containing PII to go unscanned.
    check("Strip the .bak backup suffix", _text_ext("a/settings.json.bak") == ".json")
    check("Strip the .bak-v1 backup suffix", _text_ext("a/goldenset_v1.json.bak-v1") == ".json")
    check("Strip the .orig backup suffix", _text_ext("a/conf.yaml.orig") == ".yaml")
    check("Strip nested backup suffixes from .json.bak.old", _text_ext("a/x.json.bak.old") == ".json")
    check("Preserve a regular text extension", _text_ext("a/notes.md") == ".md")
    check("Negative control: retain numeric path segments", _text_ext("a/report.0.pptx") is None)
    check("Negative control: reject a binary extension", _text_ext("a/scan.pdf") is None)
    check("Negative control: reject a text extension followed by a binary extension", _text_ext("a/a.json.pdf") is None)
    check("Negative control: reject a backup without an underlying text extension", _text_ext("a/archive.zip.bak") is None)

    # Skip counts revealed 216 omitted scripts and other text-based files.
    check("Include .sh scripts", _text_ext("a/deploy.sh") == ".sh")
    check("Include .ps1 scripts", _text_ext("a/run.ps1") == ".ps1")
    check("Include text-based .svg files", _text_ext("a/fig.svg") == ".svg")
    check("Include logs and patches", _text_ext("a/x.log") == ".log" and _text_ext("a/y.patch") == ".patch")
    check("Negative control: keep binary documents outside the text extension set",
          all(_text_ext("a/f" + e) is None for e in (".docx", ".pdf", ".hwp", ".pptx", ".xlsx", ".png")))
    check("Negative control: keep extensionless files outside the text extension set",
          _text_ext("a/.gitkeep") is None and _text_ext("a/LICENSE") is None)

    # Skip counts distinguish incomplete scans from clean results across multiple failure modes.
    global MAX_BYTES
    _sk_dir = tempfile.mkdtemp()
    for _n, _b in (("ok.md", "clean"), ("hit.md", "연락 010-1234-5678"),
                   ("big.md", "x" * 300), ("bin.png", "clean"),
                   ("deploy.sh", "curl -H 'x' http://h/ # 문의 010-1234-5678")):
        with open(os.path.join(_sk_dir, _n), "w", encoding="utf-8") as fh:
            fh.write(_b)
    _listed = ["ok.md", "hit.md", "big.md", "bin.png", "gone.md", "deploy.sh"]
    _keep, MAX_BYTES = MAX_BYTES, 100          # Make only big.md exceed the size limit.
    try:
        _v, _u, _sk, _rd = check_b_pii(_sk_dir, _listed, [])
    finally:
        MAX_BYTES = _keep
    check("Count skipped binaries without extractors", _sk["binary_no_extractor"] == 1)
    check("Count skipped oversized files", _sk["oversize"] == 1)
    check("Record a missing file separately as unreadable", len(_u) == 1)
    check("Count only successfully read files", _rd == 3)
    check("Reconcile listed files with read, skipped, and unreadable counts",
          len(_listed) == _rd + sum(_sk.values()) + len(_u))
    check("Negative control: preserve violations when other files are skipped", len(_v) == 2)
    check("Verify that scripts reach the scanner",
          any(v["file"] == "deploy.sh" for v in _v))
    check("Negative control: skip no files when all inputs are readable text",
          sum(check_b_pii(_sk_dir, ["ok.md", "hit.md"], [])[2].values()) == 0)
    _line = _summary_line("BLOCK", len(_listed), _rd, _sk, len(_u), 0, len(_v))
    check("Include skip reasons and counts in the summary",
          "binary_no_extractor 1" in _line and "oversize 1" in _line and "unreadable 1" in _line)
    check("Show the file count equation in the summary", "listed 6 = read 3 + skipped 2 + unreadable 1" in _line)
    # Distinguish an unavailable staged diff outside a Git repository from zero added lines.
    _dsk = check_b_pii(_sk_dir, ["ok.md", "hit.md"], [], diff_only=True)[2]
    check("Count unavailable staged diffs as skipped", _dsk["staged_diff_unavailable"] == 2)

    # Accession numbers accounted for 14,809 of 15,070 XLSX phone matches.
    # Use tokens that actually triggered false positives in an NGS table.
    # An invented example such as `XM_003456789` never matches the phone
    # pattern and would pass even with the exclusion disabled, as demonstrated
    # by a mutation test that unexpectedly returned exit code 0.
    check("Ignore a RefSeq accession previously matched as landline 02-445-2712",
          _RE_PHONE.search("XM_024452712") and not _phone_hits("XM_024452712"))
    check("Ignore an accession with a version suffix", not _phone_hits("XP_024308480.1"))
    check("Ignore a list of accession numbers", not _phone_hits("NM_001302545,XM_024452712"))
    check("Positive control: detect a phone number next to an accession",
          len(_phone_hits("XM_024452712 문의 010-1234-5678")) == 1)
    check("Negative control: retain matches after uppercase letters without an underscore",
          bool(_phone_hits("AB0212345678")))
    check("Negative control: detect an unseparated phone number outside an accession",
          bool(_phone_hits("연락처 01012345678")))

    # Three recurring sources of false positives
    check("Ignore a date-suffixed ID (P02-20261023)",
          _RE_PHONE.search("revision-rereview-a-P02-20261023") and not _phone_hits("revision-rereview-a-P02-20261023"))
    check("Ignore a path-derived asset ID", not _phone_hits('"asset_id": "asset-16000971c967"'))
    check("Ignore labeled PMIDs", not _phone_hits("PMID:18064739") and not _phone_hits('"pmid": "18064739"'))
    check("Positive control: detect a phone number next to all three ID formats",
          len(_phone_hits("P02-20261023 asset-16000971c967 PMID:18064739 문의 010-1234-5678")) == 1)
    check("Negative control: retain matches with a non-date suffix", bool(_phone_hits("ID-0212345678")))
    _probe = hashlib.sha256(b"author@example.org").hexdigest()
    ALLOWED_EMAIL_SHA256.add(_probe)
    try:
        check("Exclude allowlisted email hashes regardless of address capitalization",
              not [f for f in scan_text("문의 Author@Example.org", []) if f["kind"] == "email"])
        check("Positive control: detect an email address outside the allowlist",
              [f for f in scan_text("author@example.org a.b@example.com", []) if f["kind"] == "email"] == [{"kind": "email", "count": 1}])
    finally:
        ALLOWED_EMAIL_SHA256.discard(_probe)

    # Binary extraction extends coverage to 1,343 previously skipped files.
    _bin_dir = tempfile.mkdtemp()

    def _mkzip(name, members):
        p = os.path.join(_bin_dir, name)
        with zipfile.ZipFile(p, "w") as zf:
            for mn, mb in members.items():
                zf.writestr(mn, mb)
        return p

    _docx = _mkzip("pos.docx", {
        "word/document.xml":
            '<?xml version="1.0"?><w:document><w:p><w:t>담당자 연락 '
            '010-1234-5678</w:t></w:p></w:document>'})
    _xlsx = _mkzip("pos.xlsx", {
        "xl/sharedStrings.xml":
            '<?xml version="1.0"?><sst><si><t>hong@example.com</t></si></sst>'})
    # Negative control: replacing tags with empty strings would join adjacent
    # cell values into an artificial phone number resembling `02-1234-5678`.
    _neg = _mkzip("neg.xlsx", {
        "xl/sharedStrings.xml":
            '<?xml version="1.0"?><sst><si><t>02</t></si><si><t>1234</t></si>'
            '<si><t>5678</t></si></sst>'})
    with open(os.path.join(_bin_dir, "broken.docx"), "wb") as fh:
        fh.write(b"not a zip at all")
    with open(os.path.join(_bin_dir, "img.png"), "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n")
    _mkzip("blank.docx", {"word/document.xml": '<?xml version="1.0"?><w:document/>'})
    _blist = ["pos.docx", "pos.xlsx", "neg.xlsx", "broken.docx", "blank.docx",
              "img.png", "gone.pdf", ".gitkeep"]
    _bv, _bu, _bsk, _brd = check_b_pii(_bin_dir, _blist, [])
    _bhit = {v["file"] for v in _bv}
    check("Detect a phone number extracted from DOCX", "pos.docx" in _bhit)
    check("Detect an email address extracted from XLSX", "pos.xlsx" in _bhit)
    check("Negative control: spaces replacing tags prevent adjacent cells from forming a phone number", "neg.xlsx" not in _bhit)
    check("Report extraction failures as unreadable", any(u["file"] == "broken.docx" for u in _bu))
    check("Report empty extraction results as unreadable to prevent false clean results",
          any(u["file"] == "blank.docx" and "0 characters" in u["detail"] for u in _bu))
    check("Report a missing binary as unreadable separately from skipped files",
          any(u["file"] == "gone.pdf" for u in _bu))
    check("Count binaries without extractors separately", _bsk["binary_no_extractor"] == 1)
    check("Preserve the separate count for extensionless files", _bsk["non_text_ext"] == 1)
    check("Count only successful extractions as read", _brd == 3)
    check("Reconcile file counts when binary documents are included",
          len(_blist) == _brd + sum(_bsk.values()) + len(_bu))
    # Binary documents require full scans in staged-diff mode because they lack line diffs.
    _bv2, _, _bsk2, _brd2 = check_b_pii(_bin_dir, ["pos.docx", "ok.md"], [], diff_only=True)
    check("Scan entire binary documents even with --staged-diff",
          any(v["file"] == "pos.docx" for v in _bv2) and _brd2 == 1)
    check("Include a warning about full binary scans in diff mode",
          BINARY_FULL_SCAN_NOTE in _scan_warnings(["김가나"], diff_only=True)
          and BINARY_FULL_SCAN_NOTE not in _scan_warnings(["김가나"]))
    # Use only hwp5html for HWP extraction to preserve table content.
    global HWP_MAX_INPUT
    check("Negative control: exclude HWP from text extensions", _text_ext("a/f.hwp") is None)
    check("Include HWP in extractable document formats", ".hwp" in _EXTRACTABLE_EXT)
    with open(os.path.join(_bin_dir, "broken.hwp"), "wb") as fh:
        fh.write(b"not a hwp document at all")
    _hv, _hu, _hsk, _hrd = check_b_pii(_bin_dir, ["broken.hwp"], [])
    check("Report a damaged HWP file as unreadable",
          len(_hu) == 1 and _hrd == 0 and sum(_hsk.values()) == 0)
    _keep3, HWP_MAX_INPUT = HWP_MAX_INPUT, 5      # Make broken.hwp exceed the input size limit.
    try:
        _hsk2 = check_b_pii(_bin_dir, ["broken.hwp"], [])[2]
    finally:
        HWP_MAX_INPUT = _keep3
    check("Skip oversized HWP inputs before starting extraction",
          _hsk2["oversize"] == 1)
    check("Negative control: exclude HWP inputs within the limit from the oversize count", _hsk["oversize"] == 0)
    # Keep the size lookup inside the try block so missing HWP files cannot
    # terminate the gate. Twenty of 270 tracked HWP files were missing from the working tree.
    _hu3 = check_b_pii(_bin_dir, ["gone.hwp"], [])[1]
    check("Report a missing HWP file as unreadable without terminating the gate",
          len(_hu3) == 1 and _hu3[0]["file"] == "gone.hwp")

    # Distinguish encrypted OOXML from damaged files because they require different remedies.
    with open(os.path.join(_bin_dir, "enc.docx"), "wb") as fh:
        fh.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 32)
    _eu = check_b_pii(_bin_dir, ["enc.docx"], [])[1]
    check("Mention the potential password requirement for encrypted OOXML",
          len(_eu) == 1 and "password" in _eu[0]["detail"])
    check("Negative control: omit the password message for damaged non-OLE DOCX files",
          all("password" not in u["detail"] for u in check_b_pii(_bin_dir, ["broken.docx"], [])[1]))

    # HEAD fallback recovered all six tracked files missing from the working tree in an audit.
    _gdir = tempfile.mkdtemp()
    _git_ok = _run_git(["init", "-q"], _gdir) is not None
    if _git_ok:
        with open(os.path.join(_gdir, "gone.md"), "w", encoding="utf-8") as fh:
            fh.write("담당 연락 010-1234-5678")
        with open(os.path.join(_gdir, "stay.md"), "w", encoding="utf-8") as fh:
            fh.write("clean")
        _run_git(["add", "gone.md", "stay.md"], _gdir)
        _run_git(["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "t"], _gdir)
        os.remove(os.path.join(_gdir, "gone.md"))
        _hv2, _hu2, _hsk3, _hrd2 = check_b_pii(_gdir, ["gone.md", "stay.md"], [])
        check("Read a deleted tracked file from its HEAD blob",
              not _hu2 and _hrd2 == 2 and any(v["file"] == "gone.md" for v in _hv2))
        check("Record HEAD as the source of the recovered file", HEAD_SOURCED == ["gone.md"])
        check("Negative control: exclude files present in the working tree from the HEAD source list",
              "stay.md" not in HEAD_SOURCED)
        # Test binary recovery with a PDF. PyMuPDF raises its own
        # FileNotFoundError derived from RuntimeError, so the built-in
        # isinstance(exc, FileNotFoundError) check returns False.
        # A ZIP-based DOCX fixture raises the built-in exception and would
        # miss this regression. A mutation test passed with DOCX while four
        # deleted PDFs remained unreadable during a full scan.
        import fitz                                    # Same dependency as the extractor.
        _pdoc = fitz.open()
        _pdoc.new_page().insert_text((72, 96), "contact 010-1234-5678")
        with open(os.path.join(_gdir, "gone.pdf"), "wb") as fh:
            fh.write(_pdoc.tobytes())
        _pdoc.close()
        _run_git(["add", "gone.pdf"], _gdir)
        _run_git(["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "b"], _gdir)
        os.remove(os.path.join(_gdir, "gone.pdf"))
        _bhv, _bhu, _, _bhrd = check_b_pii(_gdir, ["gone.pdf"], [])
        check("Recover a deleted tracked PDF from HEAD based on path absence regardless of exception class",
              not _bhu and _bhrd == 1 and any(v["file"] == "gone.pdf" for v in _bhv)
              and HEAD_SOURCED == ["gone.pdf"])
        _dv = check_b_pii(_gdir, ["gone.md"], [], diff_only=True)[0]
        check("Negative control: avoid HEAD fallback in diff mode to prevent blocking deletions for existing PII",
              not HEAD_SOURCED and not _dv)
        # UTF-16 files with a BOM previously escaped scanning when decoded as UTF-8 with replacement.
        for _n, _b in (("u16.md", "서명 홍길동 010-1234-5678"), ("u16clean.md", "서명란 비어 있음")):
            with open(os.path.join(_gdir, _n), "w", encoding="utf-16") as fh:
                fh.write(_b)
        _uv = check_b_pii(_gdir, ["u16.md", "u16clean.md"], ["홍길동"])[0]
        check("Detect a real name and phone number in UTF-16 text with a BOM",
              any(v["file"] == "u16.md"
                  and {f["kind"] for f in v["findings"]} == {"realname", "phone"} for v in _uv))
        check("Negative control: accept clean UTF-16 content and avoid UTF-16 decoding without a BOM",
              all(v["file"] != "u16clean.md" for v in _uv)
              and not _is_utf16(os.path.join(_gdir, "stay.md")))
        _run_git(["add", "u16.md"], _gdir)
        check("Scan full UTF-16 files in staged-diff mode because Git treats them as binary",
              any(v["file"] == "u16.md"
                  for v in check_b_pii(_gdir, ["u16.md"], ["홍길동"], diff_only=True)[0]))
        _run_git(["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "u"], _gdir)
        os.remove(os.path.join(_gdir, "u16.md"))
        check("Preserve UTF-16 decoding when recovering a deleted tracked file from HEAD",
              any(f["kind"] == "realname"
                  for v in check_b_pii(_gdir, ["u16.md"], ["홍길동"])[0] for f in v["findings"]))
    check("Verify Git availability for HEAD fallback controls", _git_ok)

    # Apply MAX_BYTES to the extracted text size independently of the input file size.
    _keep2, MAX_BYTES = MAX_BYTES, 10
    try:
        _osk = check_b_pii(_bin_dir, ["pos.docx"], [])[2]
    finally:
        MAX_BYTES = _keep2
    check("Apply MAX_BYTES to extracted text", _osk["oversize"] == 1)

    passed = sum(1 for c in cases if c["ok"])
    result = {"self_test": True, "passed": passed, "total": len(cases),
              "verdict": "PASS" if passed == len(cases) else "FAIL",
              "failed": [c["case"] for c in cases if not c["ok"]]}
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
