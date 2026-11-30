"""(e1) The committed examples are exactly what the code produces today."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_e1_committed_examples_are_reproducible(tmp_path):
    spec = importlib.util.spec_from_file_location("build_examples", ROOT / "scripts" / "build_examples.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.build(tmp_path)
    committed = ROOT / "examples"
    produced = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*") if p.is_file())
    assert produced == sorted(p.relative_to(committed) for p in committed.rglob("*") if p.is_file())
    for rel in produced:
        assert (tmp_path / rel).read_bytes() == (committed / rel).read_bytes(), rel


def test_e2_sample_before_after_numbers():
    text = (ROOT / "examples" / "before-after.md").read_text(encoding="utf-8")
    assert "<!-- compare-stats domain=acme-shop.example before=9 closed=7 open=2 new=2 -->" in text
