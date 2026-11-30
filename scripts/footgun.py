"""Apply one footgun patch, run the suite, revert, and demand the expected failures.

Usage: python scripts/footgun.py <name>      (names: footguns/manifest.json)
       python scripts/footgun.py --all

A footgun disables one check. The suite must go red in exactly the tests the
manifest names (substring match on the pytest node id): a footgun that leaves an
expected test green ("missing") or breaks a test it should not ("unexpected")
exits 1. The mapping in the manifest is the observed one; tests are never edited
to fit it. Exit 2 means the run itself broke (patch did not apply, no report); a
failed revert also exits 2 and stops the run, leaving the patch applied.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "footguns" / "manifest.json").read_text(encoding="utf-8"))


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def failed_tests(junit: Path) -> list[str]:
    out = []
    for case in ET.parse(junit).getroot().iter("testcase"):
        if case.find("failure") is not None or case.find("error") is not None:
            out.append(f"{case.get('classname')}::{case.get('name')}")
    return out


def run_one(name: str) -> int:
    entry = MANIFEST[name]
    patch = ROOT / "footguns" / f"{name}.patch"
    if git("apply", "--check", str(patch)).returncode != 0:
        print(f"{name}: patch does not apply cleanly")
        return 2
    if git("apply", str(patch)).returncode != 0:
        print(f"{name}: git apply failed after a clean --check")
        return 2
    try:
        with tempfile.TemporaryDirectory() as tmp:
            junit = Path(tmp) / "junit.xml"
            subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                            f"--junitxml={junit}"], cwd=ROOT, capture_output=True, text=True)
            if not junit.exists():
                print(f"{name}: pytest wrote no report (infrastructure failure, not a verdict)")
                return 2
            failed = failed_tests(junit)
    finally:
        if git("apply", "-R", str(patch)).returncode != 0:
            # the working tree still carries the footgun: stop before any other run reads it
            print(f"{name}: git apply -R failed; the patch is still applied, "
                  "revert it by hand before running anything else", file=sys.stderr)
            raise SystemExit(2)
    expected = entry["expectedFailures"]
    missing = [e for e in expected if not any(e in f for f in failed)]
    unexpected = [f for f in failed if not any(e in f for e in expected)]
    status = "PASS" if not missing and not unexpected else "FAIL"
    print(f"{name}: {status} ({len(failed)} tests red)")
    for m in missing:
        print(f"  missing (stayed green): {m}")
    for u in unexpected:
        print(f"  unexpected failure: {u}")
    return 0 if status == "PASS" else 1


def main(argv: list[str]) -> int:
    names = list(MANIFEST) if argv == ["--all"] else argv
    if not names:
        print(__doc__)
        return 2
    codes = [run_one(n) for n in names]
    return max(codes)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
