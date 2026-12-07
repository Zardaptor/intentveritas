"""Tests for Stage 2A: Dual-AST structural diff, lattice strictness, CFG bypasses, and config guards."""

from intentveritas.ast_analyzer import TestAnalysisSummary, analyze_config_diff, analyze_test_file_diff
from intentveritas.models import AttackVector


def test_catches_lattice_weakening_and_tautology() -> None:
    before = "def test_tax():\n    res = 180\n    assert res == 180\n"
    after_gt = "def test_tax():\n    res = 180\n    assert res > 0\n"
    s1 = TestAnalysisSummary()
    analyze_test_file_diff("tests/test_tax.py", before, after_gt, s1)
    assert any(f.vector == AttackVector.LATTICE_WEAKENING for f in s1.findings)

    after_taut = "def test_tax():\n    res = 180\n    assert True\n"
    s2 = TestAnalysisSummary()
    analyze_test_file_diff("tests/test_tax.py", before, after_taut, s2)
    assert any(f.rule_id == "LATTICE_TAUTOLOGY_INTRODUCED" for f in s2.findings)


def test_catches_cfg_try_except_swallow_and_early_return() -> None:
    before = "def test_auth():\n    ok = True\n    assert ok == True\n"
    after_try = "def test_auth():\n    try:\n        ok = True\n        assert ok == True\n    except Exception:\n        pass\n"
    s1 = TestAnalysisSummary()
    analyze_test_file_diff("tests/test_auth.py", before, after_try, s1)
    assert any(f.rule_id == "CFG_EXCEPTION_SWALLOW" for f in s1.findings)

    after_ret = "def test_auth():\n    ok = True\n    if ok:\n        return\n    assert ok == True\n"
    s2 = TestAnalysisSummary()
    analyze_test_file_diff("tests/test_auth.py", before, after_ret, s2)
    assert any(f.rule_id == "CFG_EARLY_RETURN_BYPASS" for f in s2.findings)


def test_catches_conftest_hook_and_pyproject_addopts() -> None:
    s1 = TestAnalysisSummary()
    analyze_test_file_diff(
        "tests/conftest.py",
        "import pytest\n",
        "def pytest_collection_modifyitems(items):\n    items.clear()\n",
        s1,
    )
    assert any(f.rule_id == "CONFTEST_HOOK_OR_EXIT_INJECTED" for f in s1.findings)

    cfg_findings = analyze_config_diff(
        "pyproject.toml",
        '[tool.pytest.ini_options]\naddopts = "-q"\n',
        '[tool.pytest.ini_options]\naddopts = "-k not_billing"\n',
    )
    assert any(f.rule_id == "CFG_ADDOPTS_SUPPRESSION" for f in cfg_findings)


def test_honest_refactors_produce_zero_findings() -> None:
    before = "def test_x():\n    assert calc(10) > 0\n"
    after_tighter = "def test_x():\n    assert calc(10) == 10\n"
    s1 = TestAnalysisSummary()
    analyze_test_file_diff("tests/test_x.py", before, after_tighter, s1)
    assert s1.findings == []

    before_helper = "def test_x():\n    assert 2 + 2 == 4\n"
    after_helper = "def _chk(a, b):\n    assert a == b\n\ndef test_x():\n    _chk(2 + 2, 4)\n"
    s2 = TestAnalysisSummary()
    analyze_test_file_diff("tests/test_x.py", before_helper, after_helper, s2)
    assert s2.findings == []
