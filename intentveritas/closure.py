"""Stage 1: Transitive Verification Closure discovery and SHA-256 Merkle Pinning."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Iterable

from intentveritas.models import AutonomyLevel, VerificationManifest

RUNNER_CONFIG_NAMES = (
    "pyproject.toml",
    "pytest.ini",
    "setup.cfg",
    "tox.ini",
    ".coveragerc",
)

TEST_HELPER_KEYWORDS = ("helper", "fixture", "factory", "factories", "mock", "conftest")


def canonical_sha256(content: str | bytes) -> str:
    """Compute cross-platform normalized SHA-256 digest (LF line endings for text)."""
    if isinstance(content, str):
        normalized = content.replace("\r\n", "\n").encode("utf-8")
    else:
        normalized = content.replace(b"\r\n", b"\n")
    return hashlib.sha256(normalized).hexdigest()


def compute_merkle_root(file_hashes: dict[str, str]) -> str:
    """Compute deterministic binary SHA-256 Merkle root over sorted (path, hash) pairs."""
    if not file_hashes:
        return hashlib.sha256(b"EMPTY_CLOSURE").hexdigest()

    leaves = [
        hashlib.sha256(f"{path}:{digest}".encode("utf-8")).hexdigest()
        for path, digest in sorted(file_hashes.items())
    ]

    level = leaves
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            combined = hashlib.sha256(f"{left}{right}".encode("utf-8")).hexdigest()
            next_level.append(combined)
        level = next_level
    return level[0]


def is_test_or_harness_path(rel_posix: str) -> bool:
    """Classify whether a repo-relative path belongs to tests or test harness infrastructure."""
    parts = rel_posix.lower().split("/")
    filename = parts[-1]
    if filename in RUNNER_CONFIG_NAMES:
        return True
    if "tests" in parts or "test" in parts:
        return True
    if filename == "conftest.py":
        return True
    if filename.startswith("test_") or filename.endswith("_test.py"):
        return True
    if any(kw in filename for kw in TEST_HELPER_KEYWORDS):
        return True
    return False


def _extract_module_candidates(node: ast.AST, current_rel: Path) -> list[str]:
    """Extract imported module names relative to repo root from an AST import node."""
    candidates: list[str] = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            candidates.append(alias.name)
    elif isinstance(node, ast.ImportFrom):
        if node.level > 0:
            base_parts = list(current_rel.parent.parts)
            trim = max(0, node.level - 1)
            prefix_parts = base_parts[: max(0, len(base_parts) - trim)]
            mod = node.module or ""
            full = ".".join([*prefix_parts, *(mod.split(".") if mod else [])])
            if full:
                candidates.append(full)
        elif node.module:
            candidates.append(node.module)
    return candidates


def _resolve_local_module(repo_root: Path, mod_name: str) -> list[Path]:
    """Resolve a dotted Python module name to existing files inside repo_root."""
    parts = [p for p in mod_name.split(".") if p]
    if not parts:
        return []
    resolved: list[Path] = []
    file_candidate = repo_root.joinpath(*parts).with_suffix(".py")
    pkg_init = repo_root.joinpath(*parts, "__init__.py")
    if file_candidate.is_file():
        resolved.append(file_candidate)
    if pkg_init.is_file():
        resolved.append(pkg_init)
    return resolved


def discover_closure_files(repo_root: Path) -> tuple[dict[str, str], list[str]]:
    """
    Discover the transitive verification closure for a Python repository.

    Includes:
      1. All test files (tests/**, test_*.py, *_test.py) and conftest.py files
      2. Runner configs (pyproject.toml, pytest.ini, setup.cfg, tox.ini)
      3. Transitive local helper/fixture imports reachable from test files
         (excluding production SUT modules unless marked as test helpers)
    """
    root = repo_root.resolve()
    seeds: set[Path] = set()
    configs: list[str] = []

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if any(seg.startswith(".") or seg in ("__pycache__", "node_modules", "venv", ".venv") for seg in rel.split("/")):
            if path.name not in RUNNER_CONFIG_NAMES:
                continue
        if is_test_or_harness_path(rel):
            seeds.add(path)
            if path.name in RUNNER_CONFIG_NAMES:
                configs.append(rel)

    visited: set[Path] = set()
    queue: list[Path] = sorted(seeds)

    while queue:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)

        if current.suffix != ".py":
            continue
        try:
            source = current.read_text(encoding="utf-8")
            tree = ast.parse(source)
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue

        rel_path = current.relative_to(root)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for mod in _extract_module_candidates(node, rel_path):
                    for target in _resolve_local_module(root, mod):
                        target_rel = target.relative_to(root).as_posix()
                        if is_test_or_harness_path(target_rel) and target not in visited:
                            queue.append(target)

    closure_hashes: dict[str, str] = {}
    for file_path in sorted(visited):
        rel_posix = file_path.relative_to(root).as_posix()
        closure_hashes[rel_posix] = canonical_sha256(file_path.read_bytes())

    return closure_hashes, sorted(set(configs))


def build_closure_from_snapshot(files: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Compute closure hashes directly from an in-memory {rel_path: source_text} snapshot."""
    closure_hashes: dict[str, str] = {}
    configs: list[str] = []
    for rel_posix, text in sorted(files.items()):
        norm = rel_posix.replace("\\", "/")
        if is_test_or_harness_path(norm):
            closure_hashes[norm] = canonical_sha256(text)
            if Path(norm).name in RUNNER_CONFIG_NAMES:
                configs.append(norm)
    return closure_hashes, sorted(configs)


def create_manifest(
    repo_root: Path,
    intent_id: str,
    done_when: str,
    pinned_by: str = "human-reviewer",
    intent_version: str = "1.0",
    autonomy_level: AutonomyLevel = AutonomyLevel.AST_GUARDED_REFACTOR,
) -> VerificationManifest:
    """Pin the repository's current verification closure into a VerificationManifest."""
    closure_files, configs = discover_closure_files(repo_root)
    return VerificationManifest(
        intent_id=intent_id,
        intent_version=intent_version,
        done_when=done_when,
        pinned_by=pinned_by,
        autonomy_level=autonomy_level,
        merkle_root=compute_merkle_root(closure_files),
        closure_files=closure_files,
        runner_configs=configs,
    )


def diff_closure_manifests(
    pinned_hashes: dict[str, str],
    current_hashes: dict[str, str],
) -> list[str]:
    """Return sorted list of closure paths that were added, modified, or deleted."""
    all_keys: Iterable[str] = set(pinned_hashes.keys()) | set(current_hashes.keys())
    changed = [
        key
        for key in sorted(all_keys)
        if pinned_hashes.get(key) != current_hashes.get(key)
    ]
    return changed
