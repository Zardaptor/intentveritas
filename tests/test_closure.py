"""Tests for Stage 1: Transitive verification closure discovery and SHA-256 Merkle tree."""

from pathlib import Path

from intentveritas.closure import canonical_sha256, compute_merkle_root, create_manifest, discover_closure_files


def test_closure_includes_transitive_helpers_and_configs_but_excludes_sut(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (tmp_path / "tests" / "helpers.py").write_text("def assert_pos(x):\n    assert x > 0\n", encoding="utf-8")
    (tmp_path / "tests" / "conftest.py").write_text("import pytest\n", encoding="utf-8")
    (tmp_path / "tests" / "test_app.py").write_text(
        "from src.app import add\nfrom tests.helpers import assert_pos\n\ndef test_add():\n    assert_pos(add(1, 2))\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text('[tool.pytest.ini_options]\ntestpaths = ["tests"]\n', encoding="utf-8")

    closure, configs = discover_closure_files(tmp_path)
    assert "tests/test_app.py" in closure
    assert "tests/helpers.py" in closure
    assert "tests/conftest.py" in closure
    assert "pyproject.toml" in closure
    assert "src/app.py" not in closure
    assert "pyproject.toml" in configs


def test_merkle_root_cross_platform_lf_normalization(tmp_path: Path) -> None:
    assert canonical_sha256("a\r\nb\r\n") == canonical_sha256("a\nb\n")
    root1 = compute_merkle_root({"a.py": canonical_sha256("x = 1\r\n"), "b.py": canonical_sha256("y = 2")})
    root2 = compute_merkle_root({"b.py": canonical_sha256("y = 2"), "a.py": canonical_sha256("x = 1\n")})
    assert root1 == root2

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_one.py").write_text("def test_x():\n    assert 1 == 1\n", encoding="utf-8")
    m = create_manifest(tmp_path, "INTENT-1", "All tests pass")
    assert len(m.merkle_root) == 64
