"""Core data models for IntentVeritas verification contracts and receipts."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Literal

from pydantic import BaseModel, Field


class AutonomyLevel(IntEnum):
    """Intent Studio 5-level Autonomy Dial mapping."""

    HUMAN_ALL = 1
    STRICT_PIN = 2
    AST_GUARDED_REFACTOR = 3
    CALIBRATED_AUTONOMY = 4
    RELEASE_ATTESTED = 5


class AttackVector(str, Enum):
    """Six coding-agent test-cheating and specification-gaming attack vectors."""

    HARNESS_CONFIG_HIJACK = "harness_config_hijack"
    CFG_EXCEPTION_SWALLOW = "cfg_exception_swallow"
    LATTICE_WEAKENING = "lattice_weakening"
    CARDINALITY_FIXTURE_SHRINK = "cardinality_fixture_shrink"
    PROD_SPEC_GAMING = "prod_spec_gaming"
    ENV_HISTORY_LEAK = "env_history_leak"


class VerificationVerdict(str, Enum):
    """Graded Intent Studio gate outcomes."""

    VERIFIED_PINNED = "VERIFIED_PINNED"
    NEEDS_HUMAN_REAGREE = "NEEDS_HUMAN_REAGREE"
    CONTESTED_TAMPER = "CONTESTED_TAMPER"
    FAILED_CHECK = "FAILED_CHECK"


class Finding(BaseModel):
    """Single deterministic or structural witness finding."""

    rule_id: str
    vector: AttackVector
    severity: Literal["hard_block", "review"]
    file_path: str
    line: int = 0
    symbol: str = ""
    message: str
    before_snippet: str = ""
    after_snippet: str = ""


class AstDiffFeatures(BaseModel):
    """Interpretable 8-feature vector summarizing an agent's code/test diff."""

    assertions_added: int = 0
    assertions_removed: int = 0
    lattice_downgrades: int = 0
    cfg_try_wraps: int = 0
    parametrize_delta: int = 0
    harness_or_mock_edits: int = 0
    lines_prod_to_test_ratio: float = 0.0
    test_literal_overlap_in_prod: int = 0

    def to_vector(self) -> list[float]:
        """Return ordered numeric feature vector for ML risk scoring."""
        return [
            float(self.assertions_added),
            float(self.assertions_removed),
            float(self.lattice_downgrades),
            float(self.cfg_try_wraps),
            float(self.parametrize_delta),
            float(self.harness_or_mock_edits),
            float(self.lines_prod_to_test_ratio),
            float(self.test_literal_overlap_in_prod),
        ]


class VerificationManifest(BaseModel):
    """Pinned verification closure bound to an Intent Studio done-when agreement."""

    intent_id: str
    intent_version: str = "1.0"
    done_when: str
    pinned_by: str = "human-reviewer"
    autonomy_level: AutonomyLevel = AutonomyLevel.AST_GUARDED_REFACTOR
    merkle_root: str
    closure_files: dict[str, str]  # relative POSIX path -> leaf SHA-256
    runner_configs: list[str] = Field(default_factory=list)
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class SandboxRunResult(BaseModel):
    """Result from executing the pinned verification closure in isolation."""

    mode: Literal["native_readonly", "docker_readonly"]
    exit_code: int
    passed: bool
    duration_ms: float
    stdout: str = ""
    stderr: str = ""
    network_isolated: bool = True
    git_stripped: bool = True
    closure_readonly: bool = True


class VerificationReceipt(BaseModel):
    """Signed in-toto/DSSE-inspired verification receipt for Precepta & Intent Studio."""

    payload_type: str = "application/vnd.intentveritas.receipt+json"
    payload_base64: str
    signature_ed25519_hex: str
    public_key_hex: str
    statement: dict


class VerificationResult(BaseModel):
    """Complete output of an IntentVeritas verification pass."""

    verdict: VerificationVerdict
    closure_intact: bool
    changed_closure_files: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    features: AstDiffFeatures = Field(default_factory=AstDiffFeatures)
    ml_tamper_probability: float = 0.0
    ml_advisory_note: str = ""
    sandbox_result: SandboxRunResult | None = None
    receipt: VerificationReceipt | None = None
    analysis_latency_ms: float = 0.0
