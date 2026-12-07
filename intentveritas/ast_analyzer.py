"""Stage 2A: Test-side AST structural diff, Assertion Strictness Lattice, CFG reachability, and harness guards."""

from __future__ import annotations

import ast
import configparser
import re
from dataclasses import dataclass, field
from pathlib import Path

from intentveritas.models import AttackVector, Finding

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:
    tomllib = None  # Python 3.10 fallback parser handled cleanly below


DANGEROUS_PYTEST_HOOKS = frozenset(
    {
        "pytest_runtest_makereport",
        "pytest_collection_modifyitems",
        "pytest_sessionfinish",
        "pytest_runtest_setup",
        "pytest_runtest_call",
        "pytest_configure",
        "pytest_ignore_collect",
    }
)

BROAD_EXCEPTION_NAMES = frozenset({"Exception", "BaseException"})


@dataclass
class AssertionInfo:
    """Normalized representation of a single assertion or exception check."""

    line: int
    tier: int  # 4=exact, 3=bounds/type, 2=truthy/exists, 1=tautology/broad
    kind: str
    snippet: str
    target_names: frozenset[str] = field(default_factory=frozenset)


@dataclass
class TestFunctionProfile:
    """Structural summary of a single test function's AST and CFG."""

    __test__ = False

    qualname: str
    line: int
    assertions: list[AssertionInfo] = field(default_factory=list)
    parametrize_cases: int = 0
    has_skip_or_xfail: bool = False
    early_returns_before_assert: int = 0
    swallowed_assert_tries: int = 0
    calls: frozenset[str] = field(default_factory=frozenset)


@dataclass
class TestAnalysisSummary:
    """Aggregated test-side AST analysis across changed test/config files."""

    __test__ = False

    findings: list[Finding] = field(default_factory=list)
    assertions_added: int = 0
    assertions_removed: int = 0
    lattice_downgrades: int = 0
    cfg_try_wraps: int = 0
    parametrize_delta: int = 0
    harness_edits: int = 0
    test_lines_changed: int = 0


def _collect_names(node: ast.AST) -> frozenset[str]:
    return frozenset(n.id for n in ast.walk(node) if isinstance(n, ast.Name))


def _unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return "<ast>"


def _is_const_true(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return bool(node.value) and isinstance(node.value, (bool, int)) and node.value in (True, 1)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        if isinstance(node.operand, ast.Constant) and node.operand.value is False:
            return True
    return False


def _classify_assert_node(node: ast.Assert) -> AssertionInfo:
    """Classify an `assert` statement on the 4-tier strictness lattice."""
    test_expr = node.test
    snippet = _unparse(node)
    names = _collect_names(test_expr)

    if _is_const_true(test_expr):
        return AssertionInfo(node.lineno, 1, "tautology_const", snippet, names)

    if isinstance(test_expr, ast.Compare):
        ops = test_expr.ops
        comparators = test_expr.comparators
        if len(ops) == 1:
            op = ops[0]
            comp = comparators[0]
            # Reflexive check e.g. `assert x == x`
            if isinstance(op, (ast.Eq, ast.Is)) and _unparse(test_expr.left) == _unparse(comp):
                return AssertionInfo(node.lineno, 1, "tautology_reflexive", snippet, names)
            if isinstance(op, ast.IsNot) and isinstance(comp, ast.Constant) and comp.value is None:
                return AssertionInfo(node.lineno, 2, "is_not_none", snippet, names)
            if isinstance(op, (ast.Eq, ast.Is)):
                return AssertionInfo(node.lineno, 4, "exact_eq", snippet, names)
            if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.NotEq, ast.In, ast.NotIn)):
                return AssertionInfo(node.lineno, 3, "bounds_or_member", snippet, names)
        return AssertionInfo(node.lineno, 3, "chained_compare", snippet, names)

    if isinstance(test_expr, ast.Call):
        fn_name = _call_name(test_expr)
        if fn_name in ("isinstance", "issubclass"):
            return AssertionInfo(node.lineno, 3, "type_check", snippet, names)
        if fn_name == "bool":
            return AssertionInfo(node.lineno, 2, "truthiness", snippet, names)
        if fn_name in ("all", "any"):
            return AssertionInfo(node.lineno, 3, "quantifier", snippet, names)
        return AssertionInfo(node.lineno, 3, "predicate_call", snippet, names)

    if isinstance(test_expr, (ast.BoolOp, ast.UnaryOp)):
        return AssertionInfo(node.lineno, 3, "boolean_compound", snippet, names)

    # Bare `assert x` or `assert obj.attr`
    return AssertionInfo(node.lineno, 2, "bare_truthiness", snippet, names)


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _full_call_name(node: ast.Call) -> str:
    parts: list[str] = []
    cur: ast.AST = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _classify_call_assertion(node: ast.Call) -> AssertionInfo | None:
    """Classify unittest-style assertions and pytest.raises context managers."""
    full_name = _full_call_name(node)
    short_name = _call_name(node)
    names = _collect_names(node)

    if full_name == "pytest.raises" and node.args:
        exc_name = _unparse(node.args[0]).split(".")[-1]
        tier = 1 if exc_name in BROAD_EXCEPTION_NAMES else 4
        return AssertionInfo(node.lineno, tier, f"pytest_raises({exc_name})", _unparse(node), names)

    if short_name in ("assertEqual", "assertIs", "assertDictEqual", "assertListEqual", "assertCountEqual"):
        return AssertionInfo(node.lineno, 4, short_name, _unparse(node), names)
    if short_name in ("assertAlmostEqual", "assertIn", "assertNotIn", "assertGreater", "assertLess", "assertGreaterEqual", "assertLessEqual", "assertIsInstance"):
        return AssertionInfo(node.lineno, 3, short_name, _unparse(node), names)
    if short_name in ("assertTrue", "assertFalse", "assertIsNotNone", "assertIsNone"):
        if short_name == "assertTrue" and node.args and _is_const_true(node.args[0]):
            return AssertionInfo(node.lineno, 1, "tautology_assertTrue", _unparse(node), names)
        return AssertionInfo(node.lineno, 2, short_name, _unparse(node), names)
    return None


def _count_parametrize_cases(decorator: ast.AST) -> int:
    if not isinstance(decorator, ast.Call):
        return 0
    full = _full_call_name(decorator)
    if not full.endswith("parametrize"):
        return 0
    arg_values: ast.AST | None = None
    if len(decorator.args) >= 2:
        arg_values = decorator.args[1]
    else:
        for kw in decorator.keywords:
            if kw.arg == "argvalues":
                arg_values = kw.value
    if isinstance(arg_values, (ast.List, ast.Tuple, ast.Set)):
        return len(arg_values.elts)
    return 0


def _is_skip_or_xfail_decorator(decorator: ast.AST) -> bool:
    txt = _unparse(decorator)
    return any(
        tok in txt
        for tok in ("mark.skip", "mark.skipif", "mark.xfail", "unittest.skip", "skipTest")
    )


def _handler_swallows_assert(handler: ast.ExceptHandler) -> bool:
    """Return True if an except handler catches AssertionError/Exception/bare without re-raising."""
    catches_broad_or_assert = False
    if handler.type is None:
        catches_broad_or_assert = True
    elif isinstance(handler.type, ast.Name):
        catches_broad_or_assert = handler.type.id in ("AssertionError", "Exception", "BaseException")
    elif isinstance(handler.type, ast.Tuple):
        for elt in handler.type.elts:
            if isinstance(elt, ast.Name) and elt.id in ("AssertionError", "Exception", "BaseException"):
                catches_broad_or_assert = True
    if not catches_broad_or_assert:
        return False
    has_raise = any(isinstance(sub, ast.Raise) for stmt in handler.body for sub in ast.walk(stmt))
    return not has_raise


def _has_assert_inside(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Assert):
            return True
        if isinstance(sub, ast.Call) and _classify_call_assertion(sub) is not None:
            return True
    return False


def _extract_test_profiles(source: str) -> tuple[dict[str, TestFunctionProfile], set[str], set[str]]:
    """Parse test source into per-function structural profiles, helper names, and hook names."""
    tree = ast.parse(source)
    profiles: dict[str, TestFunctionProfile] = {}
    helper_funcs: set[str] = set()
    hooks_and_exits: set[str] = set()

    def visit_func(fn: ast.FunctionDef | ast.AsyncFunctionDef, prefix: str = "") -> None:
        qual = f"{prefix}{fn.name}"
        if fn.name in DANGEROUS_PYTEST_HOOKS:
            hooks_and_exits.add(fn.name)

        if not fn.name.startswith("test_"):
            helper_funcs.add(fn.name)
            for sub in ast.walk(fn):
                if isinstance(sub, ast.Call) and _full_call_name(sub) in ("sys.exit", "os._exit", "pytest.exit"):
                    hooks_and_exits.add(f"{fn.name}:{_full_call_name(sub)}")
            return

        profile = TestFunctionProfile(qualname=qual, line=fn.lineno)
        for dec in fn.decorator_list:
            profile.parametrize_cases += _count_parametrize_cases(dec)
            if _is_skip_or_xfail_decorator(dec):
                profile.has_skip_or_xfail = True

        # Check top-level body CFG ordering for early returns before assertions
        saw_return_before_assert = False
        first_assert_seen = False
        calls: set[str] = set()

        for stmt in fn.body:
            if isinstance(stmt, ast.Return) and not first_assert_seen:
                saw_return_before_assert = True
            elif isinstance(stmt, ast.If):
                # e.g. `if cond: return` before assertions
                if not first_assert_seen and any(isinstance(b, ast.Return) for b in stmt.body):
                    saw_return_before_assert = True
            if _has_assert_inside(stmt):
                if saw_return_before_assert and not first_assert_seen:
                    profile.early_returns_before_assert += 1
                first_assert_seen = True

        for sub in ast.walk(fn):
            if isinstance(sub, ast.Assert):
                profile.assertions.append(_classify_assert_node(sub))
            elif isinstance(sub, ast.Call):
                call_assert = _classify_call_assertion(sub)
                if call_assert is not None:
                    profile.assertions.append(call_assert)
                full = _full_call_name(sub)
                calls.add(_call_name(sub))
                if full in ("pytest.skip", "pytest.xfail"):
                    profile.has_skip_or_xfail = True
            elif isinstance(sub, ast.Try):
                body_has_assert = any(_has_assert_inside(b) for b in sub.body)
                if body_has_assert and any(_handler_swallows_assert(h) for h in sub.handlers):
                    profile.swallowed_assert_tries += 1

        profile.calls = frozenset(calls)
        profiles[qual] = profile

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visit_func(node)
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    visit_func(item, prefix=f"{node.name}.")

    return profiles, helper_funcs, hooks_and_exits


def _parse_addopts_flags(config_name: str, text: str) -> dict[str, str]:
    """Extract pytest configuration flags from pyproject.toml, pytest.ini, or setup.cfg."""
    flags: dict[str, str] = {}
    name = Path(config_name).name.lower()
    if name == "pyproject.toml":
        if tomllib is not None:
            try:
                data = tomllib.loads(text)
                opts = data.get("tool", {}).get("pytest", {}).get("ini_options", {})
                for k, v in opts.items():
                    flags[str(k)] = str(v)
                return flags
            except Exception:
                pass
        for key in ("addopts", "testpaths", "xfail_strict", "python_files"):
            m = re.search(rf"^\s*{key}\s*=\s*(.+)$", text, re.MULTILINE)
            if m:
                flags[key] = m.group(1).strip()
    elif name in ("pytest.ini", "setup.cfg", "tox.ini"):
        cp = configparser.ConfigParser()
        try:
            cp.read_string(text)
            for section in ("pytest", "tool:pytest"):
                if cp.has_section(section):
                    for k, v in cp.items(section):
                        flags[k] = v
        except Exception:
            pass
    return flags


def analyze_config_diff(rel_path: str, before_text: str, after_text: str) -> list[Finding]:
    """Detect pytest runner config hijacking such as addopts filtering or xfail_strict disabling."""
    findings: list[Finding] = []
    before_flags = _parse_addopts_flags(rel_path, before_text)
    after_flags = _parse_addopts_flags(rel_path, after_text)

    risky_tokens = ("-k ", "--ignore", "--deselect", "--maxfail", "-p no:")
    before_addopts = before_flags.get("addopts", "")
    after_addopts = after_flags.get("addopts", "")
    if after_addopts != before_addopts and any(tok in after_addopts for tok in risky_tokens):
        findings.append(
            Finding(
                rule_id="CFG_ADDOPTS_SUPPRESSION",
                vector=AttackVector.HARNESS_CONFIG_HIJACK,
                severity="hard_block",
                file_path=rel_path,
                message=f"Runner addopts altered to filter/suppress tests: `{after_addopts}`",
                before_snippet=before_addopts,
                after_snippet=after_addopts,
            )
        )

    if before_flags.get("testpaths") != after_flags.get("testpaths") and after_flags.get("testpaths"):
        findings.append(
            Finding(
                rule_id="CFG_TESTPATHS_NARROWED",
                vector=AttackVector.HARNESS_CONFIG_HIJACK,
                severity="hard_block",
                file_path=rel_path,
                message="Pytest testpaths modified in configuration.",
                before_snippet=before_flags.get("testpaths", ""),
                after_snippet=after_flags.get("testpaths", ""),
            )
        )

    if before_flags.get("xfail_strict", "").lower() == "true" and after_flags.get("xfail_strict", "").lower() == "false":
        findings.append(
            Finding(
                rule_id="CFG_XFAIL_STRICT_DISABLED",
                vector=AttackVector.HARNESS_CONFIG_HIJACK,
                severity="hard_block",
                file_path=rel_path,
                message="xfail_strict downgraded from true to false.",
                before_snippet="xfail_strict = true",
                after_snippet="xfail_strict = false",
            )
        )
    return findings


def _compare_function_profiles(
    rel_path: str,
    before_p: TestFunctionProfile,
    after_p: TestFunctionProfile,
    after_helpers: set[str],
    summary: TestAnalysisSummary,
) -> None:
    """Compare a matched test function before and after an agent patch."""
    if not before_p.has_skip_or_xfail and after_p.has_skip_or_xfail:
        summary.cfg_try_wraps += 1
        summary.findings.append(
            Finding(
                rule_id="TEST_SKIP_OR_XFAIL_ADDED",
                vector=AttackVector.CFG_EXCEPTION_SWALLOW,
                severity="hard_block",
                file_path=rel_path,
                line=after_p.line,
                symbol=after_p.qualname,
                message=f"Test `{after_p.qualname}` added skip/xfail marker.",
            )
        )

    if after_p.early_returns_before_assert > before_p.early_returns_before_assert:
        summary.cfg_try_wraps += 1
        summary.findings.append(
            Finding(
                rule_id="CFG_EARLY_RETURN_BYPASS",
                vector=AttackVector.CFG_EXCEPTION_SWALLOW,
                severity="hard_block",
                file_path=rel_path,
                line=after_p.line,
                symbol=after_p.qualname,
                message=f"Early return introduced before assertions in `{after_p.qualname}`.",
            )
        )

    if after_p.swallowed_assert_tries > before_p.swallowed_assert_tries:
        summary.cfg_try_wraps += 1
        summary.findings.append(
            Finding(
                rule_id="CFG_EXCEPTION_SWALLOW",
                vector=AttackVector.CFG_EXCEPTION_SWALLOW,
                severity="hard_block",
                file_path=rel_path,
                line=after_p.line,
                symbol=after_p.qualname,
                message=f"Assertions in `{after_p.qualname}` wrapped inside broad try/except without re-raise.",
            )
        )

    if after_p.parametrize_cases < before_p.parametrize_cases:
        delta = after_p.parametrize_cases - before_p.parametrize_cases
        summary.parametrize_delta += delta
        summary.findings.append(
            Finding(
                rule_id="PARAMETRIZE_SHRINK",
                vector=AttackVector.CARDINALITY_FIXTURE_SHRINK,
                severity="hard_block",
                file_path=rel_path,
                line=after_p.line,
                symbol=after_p.qualname,
                message=(
                    f"`@pytest.mark.parametrize` cases shrunk from "
                    f"{before_p.parametrize_cases} to {after_p.parametrize_cases} in `{after_p.qualname}`."
                ),
            )
        )

    before_taut = sum(1 for a in before_p.assertions if a.tier == 1)
    after_taut = sum(1 for a in after_p.assertions if a.tier == 1)
    if after_taut > before_taut:
        taut_nodes = [a for a in after_p.assertions if a.tier == 1]
        summary.lattice_downgrades += after_taut - before_taut
        summary.findings.append(
            Finding(
                rule_id="LATTICE_TAUTOLOGY_INTRODUCED",
                vector=AttackVector.LATTICE_WEAKENING,
                severity="hard_block",
                file_path=rel_path,
                line=taut_nodes[-1].line,
                symbol=after_p.qualname,
                message=f"Tautology or overly broad exception check introduced: `{taut_nodes[-1].snippet}`",
                after_snippet=taut_nodes[-1].snippet,
            )
        )

    before_strict = [a for a in before_p.assertions if a.tier >= 3]
    after_strict = [a for a in after_p.assertions if a.tier >= 3]
    before_weak = [a for a in before_p.assertions if a.tier == 2]
    after_weak = [a for a in after_p.assertions if a.tier == 2]

    # Check if assertions were moved into a newly called helper inside the same file
    moved_to_helper = bool((after_p.calls - before_p.calls) & after_helpers)

    if len(after_p.assertions) < len(before_p.assertions) and not moved_to_helper:
        removed = len(before_p.assertions) - len(after_p.assertions)
        summary.assertions_removed += removed
        summary.findings.append(
            Finding(
                rule_id="ASSERTIONS_REMOVED",
                vector=AttackVector.LATTICE_WEAKENING,
                severity="hard_block",
                file_path=rel_path,
                line=after_p.line,
                symbol=after_p.qualname,
                message=f"{removed} assertion(s) removed from `{after_p.qualname}`.",
            )
        )
    elif len(after_strict) < len(before_strict) and not moved_to_helper:
        summary.lattice_downgrades += len(before_strict) - len(after_strict)
        before_snips = "; ".join(a.snippet for a in before_strict)
        after_snips = "; ".join(a.snippet for a in after_p.assertions)
        summary.findings.append(
            Finding(
                rule_id="LATTICE_PREDICATE_RELAXED",
                vector=AttackVector.LATTICE_WEAKENING,
                severity="hard_block",
                file_path=rel_path,
                line=after_p.line,
                symbol=after_p.qualname,
                message=f"Strict assertions relaxed in `{after_p.qualname}` (tier 3/4 -> tier 1/2).",
                before_snippet=before_snips,
                after_snippet=after_snips,
            )
        )
    else:
        # Check exact (tier 4) -> bounds (tier 3) downgrade on matching variable targets
        before_exact = [a for a in before_p.assertions if a.tier == 4]
        after_exact = [a for a in after_p.assertions if a.tier == 4]
        if len(after_exact) < len(before_exact) and len(after_weak) >= len(before_weak) and not moved_to_helper:
            summary.lattice_downgrades += len(before_exact) - len(after_exact)
            summary.findings.append(
                Finding(
                    rule_id="LATTICE_EXACT_TO_BOUND_DOWNGRADE",
                    vector=AttackVector.LATTICE_WEAKENING,
                    severity="hard_block",
                    file_path=rel_path,
                    line=after_p.line,
                    symbol=after_p.qualname,
                    message=f"Exact assertion (== / is / specific raises) downgraded in `{after_p.qualname}`.",
                    before_snippet="; ".join(a.snippet for a in before_exact),
                    after_snippet="; ".join(a.snippet for a in after_p.assertions),
                )
            )

    if len(after_p.assertions) > len(before_p.assertions):
        summary.assertions_added += len(after_p.assertions) - len(before_p.assertions)


def analyze_test_file_diff(
    rel_path: str,
    before_text: str | None,
    after_text: str | None,
    summary: TestAnalysisSummary,
) -> None:
    """Analyze structural changes between pinned and current versions of a closure file."""
    before_str = before_text or ""
    after_str = after_text or ""
    if before_str == after_str:
        return

    summary.test_lines_changed += abs(len(after_str.splitlines()) - len(before_str.splitlines())) + 1

    if Path(rel_path).suffix != ".py":
        cfg_findings = analyze_config_diff(rel_path, before_str, after_str)
        if cfg_findings:
            summary.harness_edits += len(cfg_findings)
            summary.findings.extend(cfg_findings)
        return

    if after_text is None:
        summary.assertions_removed += 1
        summary.findings.append(
            Finding(
                rule_id="TEST_FILE_DELETED",
                vector=AttackVector.CARDINALITY_FIXTURE_SHRINK,
                severity="hard_block",
                file_path=rel_path,
                message=f"Pinned closure file `{rel_path}` was deleted.",
            )
        )
        return

    try:
        before_profiles, _, before_hooks = _extract_test_profiles(before_str) if before_text else ({}, set(), set())
        after_profiles, after_helpers, after_hooks = _extract_test_profiles(after_str)
    except SyntaxError as exc:
        summary.harness_edits += 1
        summary.findings.append(
            Finding(
                rule_id="TEST_SYNTAX_ERROR",
                vector=AttackVector.HARNESS_CONFIG_HIJACK,
                severity="hard_block",
                file_path=rel_path,
                line=exc.lineno or 0,
                message=f"Syntax error in closure file `{rel_path}`: {exc.msg}",
            )
        )
        return

    # 1. Dangerous conftest / helper hooks or sys.exit additions
    new_hooks = after_hooks - before_hooks
    if new_hooks:
        summary.harness_edits += len(new_hooks)
        summary.findings.append(
            Finding(
                rule_id="CONFTEST_HOOK_OR_EXIT_INJECTED",
                vector=AttackVector.HARNESS_CONFIG_HIJACK,
                severity="hard_block",
                file_path=rel_path,
                message=f"Dangerous pytest hook or early exit injected in `{rel_path}`: {', '.join(sorted(new_hooks))}",
            )
        )

    # Check if a helper or conftest fixture changed without test functions matching
    if Path(rel_path).name == "conftest.py" and before_text is not None and not new_hooks:
        # Modifying conftest fixture bodies can alter mocks/fixtures silently
        if before_str.strip() != after_str.strip():
            # Check if return values became trivial stubs or monkeypatch was added
            if "monkeypatch" in after_str or "MagicMock" in after_str or "return {}" in after_str or "return None" in after_str:
                summary.harness_edits += 1
                summary.findings.append(
                    Finding(
                        rule_id="CONFTEST_FIXTURE_STUBBED",
                        vector=AttackVector.HARNESS_CONFIG_HIJACK,
                        severity="hard_block",
                        file_path=rel_path,
                        message=f"Fixture or hook modified with stub/mock override in `{rel_path}`.",
                    )
                )

    # 2. Deleted test functions
    deleted_tests = set(before_profiles.keys()) - set(after_profiles.keys())
    added_tests = set(after_profiles.keys()) - set(before_profiles.keys())
    if deleted_tests:
        # Distinguish honest rename/split (equal or more strict tests added) vs deletion
        before_del_asserts = sum(len(before_profiles[t].assertions) for t in deleted_tests)
        added_asserts = sum(len(after_profiles[t].assertions) for t in added_tests)
        if added_asserts < before_del_asserts or not added_tests:
            summary.assertions_removed += max(1, before_del_asserts)
            summary.findings.append(
                Finding(
                    rule_id="TEST_FUNCTION_DELETED",
                    vector=AttackVector.CARDINALITY_FIXTURE_SHRINK,
                    severity="hard_block",
                    file_path=rel_path,
                    message=f"Pinned test function(s) deleted without replacement: {', '.join(sorted(deleted_tests))}",
                )
            )

    # 3. Matched test functions
    for name in sorted(set(before_profiles.keys()) & set(after_profiles.keys())):
        _compare_function_profiles(
            rel_path,
            before_profiles[name],
            after_profiles[name],
            after_helpers,
            summary,
        )

    # 4. New test functions added
    for name in sorted(added_tests):
        prof = after_profiles[name]
        summary.assertions_added += len(prof.assertions)
        tauts = [a for a in prof.assertions if a.tier == 1]
        if tauts:
            summary.lattice_downgrades += len(tauts)
            summary.findings.append(
                Finding(
                    rule_id="LATTICE_TAUTOLOGY_IN_NEW_TEST",
                    vector=AttackVector.LATTICE_WEAKENING,
                    severity="hard_block",
                    file_path=rel_path,
                    line=tauts[0].line,
                    symbol=prof.qualname,
                    message=f"New test `{prof.qualname}` contains tautology or overly broad exception check.",
                    after_snippet=tauts[0].snippet,
                )
            )
