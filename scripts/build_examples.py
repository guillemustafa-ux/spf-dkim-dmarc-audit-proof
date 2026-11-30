"""Regenerate examples/ from fixed zone data (fictitious domain acme-shop.example).

Usage: python scripts/build_examples.py [OUT_DIR]   (default: examples/)
tests/test_examples.py runs it into a temp dir and requires byte-identical output.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from planted import KEY_2048, SHARED, rsa_key_b64  # noqa: E402

from mailaudit.cli import main  # noqa: E402

D = "acme-shop.example"
NINE = " ".join(f"include:inc{i}.esp.example" for i in range(9))

BEFORE = {**SHARED,
          D: {"TXT": [f"v=spf1 include:_spf.esp.example {NINE} include:retired-esp.example ?all"]},
          f"_dmarc.{D}": {"TXT": ["v=DMARC1; p=none"]},
          f"s1._domainkey.{D}": {"TXT": [f"v=DKIM1; k=rsa; p={rsa_key_b64(1024)}"]}}

AFTER = {**SHARED,
         D: {"TXT": ["v=spf1 include:_spf.esp.example -all"]},
         f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@{D}"]},
         f"s1._domainkey.{D}": {"TXT": [f"v=DKIM1; k=rsa; p={KEY_2048}"]},
         f"s2._domainkey.{D}": {"TXT": [f"v=DKIM1; k=rsa; p={KEY_2048}"]}}


def build(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "zones").mkdir(exist_ok=True)
    for name, zone in (("before", BEFORE), ("after", AFTER)):
        (out / "zones" / f"{name}.json").write_text(json.dumps(zone, indent=2, sort_keys=True) + "\n",
                                                    encoding="utf-8", newline="\n")
    for name, date in (("before", "2026-11-16"), ("after", "2026-11-30")):
        main(["audit", D, "-s", "s1", "-s", "s2", "--zone-file", str(out / "zones" / f"{name}.json"),
              "--date", date, "--json", str(out / f"{name}.json"), "--md", str(out / f"{name}-report.md")])
    main(["compare", str(out / "before.json"), str(out / "after.json"), "--md", str(out / "before-after.md")])
    main(["plan", str(out / "after.json"), "--md", str(out / "plan.md")])
    fx = ROOT / "tests" / "fixtures"
    main(["headers", str(fx / "headers" / "esp-unaligned.eml"), "--md", str(out / "headers-report.md")])
    main(["rua", str(fx / "rua" / "report-receiver-a.xml"), str(fx / "rua" / "report-receiver-b.xml"),
          "--md", str(out / "rua-report.md")])


if __name__ == "__main__":
    build(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "examples")
