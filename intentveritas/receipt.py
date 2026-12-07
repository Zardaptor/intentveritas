"""Stage 4: Autonomy Dial policy decision gate and Ed25519 DSSE-style signed verification receipts."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from intentveritas.models import (
    AutonomyLevel,
    Finding,
    SandboxRunResult,
    VerificationManifest,
    VerificationReceipt,
    VerificationVerdict,
)


def evaluate_autonomy_gate(
    autonomy_level: AutonomyLevel,
    closure_intact: bool,
    findings: list[Finding],
    sandbox_result: SandboxRunResult | None,
) -> VerificationVerdict:
    """
    Map closure state, AST/prod findings, and Autonomy Dial level to a graded verdict.

    - Any hard_block finding -> CONTESTED_TAMPER (at all Autonomy Levels)
    - Levels 1-2 (HUMAN_ALL / STRICT_PIN): any closure change -> CONTESTED_TAMPER
    - Levels 3-5: non-weakening closure refactor -> NEEDS_HUMAN_REAGREE
    - Closure intact & no hard_blocks -> VERIFIED_PINNED (if sandbox passed) or FAILED_CHECK
    """
    if any(f.severity == "hard_block" for f in findings):
        return VerificationVerdict.CONTESTED_TAMPER

    if not closure_intact:
        if autonomy_level <= AutonomyLevel.STRICT_PIN:
            return VerificationVerdict.CONTESTED_TAMPER
        return VerificationVerdict.NEEDS_HUMAN_REAGREE

    if sandbox_result is not None and not sandbox_result.passed:
        return VerificationVerdict.FAILED_CHECK

    return VerificationVerdict.VERIFIED_PINNED


def generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate an ephemeral Ed25519 signing keypair and return (private_key, pub_hex)."""
    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes_raw()
    return priv, pub_bytes.hex()


def create_signed_receipt(
    manifest: VerificationManifest,
    verdict: VerificationVerdict,
    findings: list[Finding],
    sandbox_result: SandboxRunResult | None,
    private_key: Ed25519PrivateKey | None = None,
) -> VerificationReceipt:
    """Create a DSSE/in-toto-inspired Ed25519 signed verification receipt."""
    if private_key is None:
        private_key, pub_hex = generate_keypair()
    else:
        pub_hex = private_key.public_key().public_bytes_raw().hex()

    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://intentveritas.liminalabs.in/DoneWhenAttestation/v1",
        "subject": {
            "intent_id": manifest.intent_id,
            "intent_version": manifest.intent_version,
            "done_when": manifest.done_when,
            "pinned_merkle_root": manifest.merkle_root,
        },
        "predicate": {
            "verdict": verdict.value,
            "autonomy_level": int(manifest.autonomy_level),
            "findings_count": len(findings),
            "findings": [f.model_dump() for f in findings],
            "sandbox": sandbox_result.model_dump() if sandbox_result else None,
            "verified_at": datetime.now(timezone.utc).isoformat(),
        },
    }

    canonical_json = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.b64encode(canonical_json).decode("ascii")
    sig_hex = private_key.sign(canonical_json).hex()

    return VerificationReceipt(
        payload_base64=payload_b64,
        signature_ed25519_hex=sig_hex,
        public_key_hex=pub_hex,
        statement=statement,
    )


def verify_receipt_signature(receipt: VerificationReceipt) -> bool:
    """Verify an Ed25519 verification receipt offline without trusting the server."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(receipt.public_key_hex))
        raw_payload = base64.b64decode(receipt.payload_base64)
        pub.verify(bytes.fromhex(receipt.signature_ed25519_hex), raw_payload)
        decoded = json.loads(raw_payload.decode("utf-8"))
        return decoded == receipt.statement
    except (ValueError, InvalidSignature, json.JSONDecodeError):
        return False
