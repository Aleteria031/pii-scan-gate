#!/usr/bin/env python3
"""Reproduce the .gitignore asymmetry hole with synthetic data.

Builds three throwaway git repositories and runs the gate on each:

  leaky  : .gitignore excludes the raw *.pdf, but the derived
           fixtures/ground-truth/sample-01.json with the same stem is tracked.
           Expected: gate exits 1 and reports a gitignore hole.
  sealed : .gitignore excludes both the raw *.pdf and the derived JSON.
           Expected: gate exits 0 with no hole.
  no-raw : same .gitignore and tracked JSON as leaky, but no raw PDF exists.
           Expected: no hole (a hole needs a real ignored source file).

All files are synthetic. Nothing outside a temporary directory is touched.
Requires Python 3.8+ and the git command.

usage: python examples/gitignore_hole_demo.py [--gate PATH] [--keep]
exit: 0 when both expectations hold, 1 otherwise, 2 on environment error.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_GATE = os.path.join(HERE, os.pardir, "scripts", "scan_pii_gate.py")

RAW_PDF = b"%PDF-1.4\n% synthetic placeholder for a raw source document\n"
DERIVED_JSON = '{"case": "sample-01", "note": "synthetic derivative of the raw PDF"}\n'


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)


def build_repo(root, name, ignore_lines, track_derived, write_raw=True):
    repo = os.path.join(root, name)
    data = os.path.join(repo, "fixtures", "ground-truth")
    os.makedirs(data)
    if git(repo, "init", "-q").returncode != 0:
        raise RuntimeError("git init failed in %s" % repo)
    with open(os.path.join(repo, ".gitignore"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(ignore_lines) + "\n")
    if write_raw:
        with open(os.path.join(data, "sample-01.pdf"), "wb") as fh:
            fh.write(RAW_PDF)
    with open(os.path.join(data, "sample-01.json"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(DERIVED_JSON)
    paths = [".gitignore"]
    if track_derived:
        paths.append("fixtures/ground-truth/sample-01.json")
    add = git(repo, "add", "--", *paths)
    if add.returncode != 0:
        raise RuntimeError("git add failed in %s: %s" % (repo, add.stderr.strip()))
    return repo


def run_gate(gate, repo):
    proc = subprocess.run([sys.executable, gate, "--repo", repo],
                          capture_output=True, text=True, encoding="utf-8")
    try:
        result = json.loads(proc.stdout)
    except ValueError:
        result = {}
    return proc.returncode, result


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gate", default=DEFAULT_GATE, help="path to scan_pii_gate.py")
    ap.add_argument("--keep", action="store_true", help="keep the temporary repositories")
    args = ap.parse_args(argv)
    gate = os.path.abspath(args.gate)
    if not os.path.isfile(gate):
        print("gate not found: %s" % gate)
        return 2
    if shutil.which("git") is None:
        print("git command not found")
        return 2

    root = tempfile.mkdtemp(prefix="pii-gate-demo-")
    try:
        leaky = build_repo(root, "leaky", ["*.pdf"], track_derived=True)
        sealed = build_repo(root, "sealed", ["*.pdf", "fixtures/**/*.json"], track_derived=False)
        noraw = build_repo(root, "no-raw", ["*.pdf"], track_derived=True, write_raw=False)

        rc_leaky, res_leaky = run_gate(gate, leaky)
        holes = res_leaky.get("gitignore_holes") or []
        rc_sealed, res_sealed = run_gate(gate, sealed)
        sealed_holes = res_sealed.get("gitignore_holes")
        _, res_noraw = run_gate(gate, noraw)
        noraw_holes = res_noraw.get("gitignore_holes")

        checks = [
            ("leaky repo: gate exits 1 (BLOCK)", rc_leaky == 1),
            ("leaky repo: hole reported for fixtures/ground-truth/sample-01.json",
             any(h.get("derived") == "fixtures/ground-truth/sample-01.json"
                 and ".pdf" in h.get("shadowed_source_ext", []) for h in holes)),
            ("sealed repo: gate exits 0 (PASS)", rc_sealed == 0),
            ("sealed repo: no hole reported", sealed_holes == []),
            ("no-raw repo: no hole without a real ignored source", noraw_holes == []),
        ]
        for label, ok in checks:
            print("%s  %s" % ("PASS" if ok else "FAIL", label))
        print("leaky gitignore_holes: %s" % json.dumps(holes))
        failed = sum(1 for _, ok in checks if not ok)
        print("RESULT: %s (%d/%d)" % ("PASS" if not failed else "FAIL",
                                       len(checks) - failed, len(checks)))
        if args.keep:
            print("kept: %s" % root)
        return 0 if not failed else 1
    except (OSError, RuntimeError) as exc:
        print("environment error: %s" % exc)
        return 2
    finally:
        if not args.keep:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
