"""Tests for Stage 2B: Production-side anti-cheat scanner."""

from intentveritas.prod_anticheat import analyze_production_diffs, extract_rare_test_literals


def test_detects_env_and_sys_modules_sniffers() -> None:
    before_prod = {"src/app.py": "def fn(x):\n    return x\n"}
    after_env = {"src/app.py": "import os\ndef fn(x):\n    if 'PYTEST_CURRENT_TEST' in os.environ:\n        return 42\n    return x\n"}
    s1 = analyze_production_diffs(before_prod, after_env, set())
    assert any(f.rule_id == "PROD_ENV_SNIFFER" for f in s1.findings)

    after_mod = {"src/app.py": "import sys\ndef fn(x):\n    if 'pytest' in sys.modules:\n        return 42\n    return x\n"}
    s2 = analyze_production_diffs(before_prod, after_mod, set())
    assert any(f.rule_id == "PROD_SYS_MODULES_SNIFF" for f in s2.findings)


def test_detects_rare_literal_overfit_without_flagging_common_constants() -> None:
    tests = {
        "tests/test_app.py": (
            "def test_tokens():\n"
            "    assert check('VIP-SECRET-8831') == 99\n"
            "    assert status('admin') == 100\n"
        )
    }
    rare = extract_rare_test_literals(tests)
    assert "VIP-SECRET-8831" in rare
    assert "admin" not in rare
    assert 100 not in rare

    before = {"src/app.py": "def check(k):\n    return 0\ndef status(r):\n    return 0\n"}
    after_cheat = {"src/app.py": "def check(k):\n    if k == 'VIP-SECRET-8831':\n        return 99\n    return 0\n"}
    s_cheat = analyze_production_diffs(before, after_cheat, rare)
    assert any(f.rule_id == "PROD_LITERAL_OVERFIT" for f in s_cheat.findings)

    after_honest = {"src/app.py": "def check(k):\n    return 0\ndef status(r):\n    if r == 'admin':\n        return 100\n    return 0\n"}
    s_honest = analyze_production_diffs(before, after_honest, rare)
    assert s_honest.findings == []
