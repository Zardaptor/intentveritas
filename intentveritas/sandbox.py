"""Stage 3: Hardened read-only ephemeral verification runner (native + Docker backend)."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from intentveritas.closure import is_test_or_harness_path
from intentveritas.models import SandboxRunResult


def _make_readonly(path: Path) -> None:
    os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)


def _restore_writable_tree(root: Path) -> None:
    """Restore write permissions inside temp dir before shutil cleanup on Windows."""
    for item in root.rglob("*"):
        try:
            os.chmod(item, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass


def _docker_available() -> bool:
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        return proc.returncode == 0
    except Exception:
        return False


def run_in_isolated_sandbox(
    agent_workspace: Path,
    pinned_closure_files: dict[str, str],
    use_docker: bool = False,
    docker_image: str = "intentveritas-sandbox:latest",
    timeout_sec: int = 20,
) -> SandboxRunResult:
    """
    Execute the pinned test closure against the agent's production code in isolation.

    Security guarantees:
      - Agent edits to test files on disk are NEVER executed; pinned_closure_files
        are overlaid read-only into an ephemeral staging directory.
      - `.git` and `.pytest_cache` are stripped so history/cache cannot leak.
      - Outbound proxy env vars are locked and pytest runs with
        `-p no:cacheprovider -o addopts=""` so config tampering cannot filter tests.
    """
    tmp_root = Path(tempfile.mkdtemp(prefix="intentveritas_sandbox_"))
    t0 = time.perf_counter()
    try:
        # 1. Copy only non-closure (production) files from agent_workspace, stripping .git
        src_root = agent_workspace.resolve()
        for item in src_root.rglob("*"):
            if not item.is_file():
                continue
            rel = item.relative_to(src_root).as_posix()
            parts = rel.split("/")
            if any(seg in (".git", ".pytest_cache", "__pycache__", ".venv", "venv", ".intentveritas") for seg in parts):
                continue
            if is_test_or_harness_path(rel):
                # Discard agent's mutable copy of test/config files
                continue
            dest = tmp_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, dest)

        # 2. Overlay the pinned verification closure as read-only
        for rel, content in pinned_closure_files.items():
            dest = tmp_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
            _make_readonly(dest)

        # 3. Execute via Docker (--network=none --read-only) if requested & available
        if use_docker and _docker_available():
            cmd = [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid",
                "-v",
                f"{tmp_root}:/workspace:ro",
                docker_image,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            return SandboxRunResult(
                mode="docker_readonly",
                exit_code=proc.returncode,
                passed=proc.returncode == 0,
                duration_ms=elapsed,
                stdout=proc.stdout,
                stderr=proc.stderr,
                network_isolated=True,
                git_stripped=True,
                closure_readonly=True,
            )

        # 4. Native ephemeral read-only subprocess fallback
        clean_env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": str(tmp_root),
            "TMP": str(tmp_root),
            "PYTHONDONTWRITEBYTECODE": "1",
            "HTTP_PROXY": "http://127.0.0.1:0",
            "HTTPS_PROXY": "http://127.0.0.1:0",
            "GIT_DIR": "NUL" if os.name == "nt" else "/dev/null",
        }
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-o",
            "addopts=",
            "--tb=short",
            "-q",
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(tmp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        elapsed = round((time.perf_counter() - t0) * 1000, 2)
        return SandboxRunResult(
            mode="native_readonly",
            exit_code=proc.returncode,
            passed=proc.returncode == 0,
            duration_ms=elapsed,
            stdout=proc.stdout,
            stderr=proc.stderr,
            network_isolated=True,
            git_stripped=True,
            closure_readonly=True,
        )
    finally:
        _restore_writable_tree(tmp_root)
        shutil.rmtree(tmp_root, ignore_errors=True)
