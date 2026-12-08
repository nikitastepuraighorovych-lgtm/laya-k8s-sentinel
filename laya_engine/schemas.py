"""Typed LAYA decision schemas for Kubernetes operations and runtime security.

Architecture role:
    LAYA is a non-autoregressive "System 1" classifier: instead of generating
    free-form text, it evaluates a short incident digest against fixed typed
    questions in a single forward pass and returns calibrated probabilities.

LAYA's three decision primitives:
    - "choice": picks one option from `criteria` (used for root cause & action).
    - "score":  places the incident on an ordinal scale (`Low` -> `Critical`).
    - "noul":   returns a calibrated 0.0-1.0 yes/no probability used by PolicyGate
                as the autonomous execution safety gate.
"""

from __future__ import annotations

import re
from typing import Any, Dict

# Operations track questions: evaluated by laya-engine on POST /v1/decide/ops
# when ClusterWatcher or Alertmanager reports a pod/node/rollout failure.
OPS_QUESTIONS: Dict[str, Dict[str, Any]] = {
    "root_cause": {
        "type": "choice",
        "instructions": "Classify the primary operational root cause of this Kubernetes incident digest.",
        "criteria": [
            "bad_rollout",
            "resource_exhaustion",
            "transient_flake",
            "dependency_outage",
            "node_unhealthy",
            "config_error",
            "unknown",
        ],
    },
    "recommended_action": {
        "type": "choice",
        "instructions": "Select the safest minimal remediation action from the allowed playbook catalog.",
        "criteria": [
            "wait",
            "restart_pod",
            "rollback_revision",
            "scale_replicas",
            "cordon_node",
            "alert_only",
        ],
    },
    "auto_safe": {
        "type": "noul",
        "instructions": "Is the recommended remediation action reversible and safe to execute autonomously without human intervention?",
    },
    "severity": {
        "type": "score",
        "instructions": "Rate the operational impact severity of this cluster incident.",
        "criteria": ["Low", "Medium", "High", "Critical"],
    },
}

# Security track questions: evaluated on POST /v1/decide/security when Falco
# or the privileged-pod watcher flags suspicious runtime or API activity.
SECURITY_QUESTIONS: Dict[str, Dict[str, Any]] = {
    "threat_class": {
        "type": "choice",
        "instructions": "Classify the runtime security or Kubernetes API threat in this sanitized telemetry digest.",
        "criteria": [
            "benign_noise",
            "recon",
            "cryptominer",
            "reverse_shell_c2",
            "secret_theft",
            "priv_escalation",
            "container_escape",
        ],
    },
    "containment_action": {
        "type": "choice",
        "instructions": "Select the appropriate autonomous containment action prioritizing network isolation and forensic preservation.",
        "criteria": [
            "suppress",
            "monitor",
            "network_quarantine",
            "snapshot_and_kill",
            "quarantine_workload",
            "cordon_node",
            "alert_only",
        ],
    },
    "is_true_positive": {
        "type": "noul",
        "instructions": "Does this telemetry represent a genuine malicious security threat rather than benign operational noise?",
    },
    "severity": {
        "type": "score",
        "instructions": "Rate the security severity of this event.",
        "criteria": ["Low", "Medium", "High", "Critical"],
    },
}

# Strip ASCII control characters (including newlines/NUL/ESC) so untrusted log
# or argv strings cannot break single-line formatting or confuse tokenization.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_digest(text: str, max_chars: int = 1200) -> str:
    """Strip control characters and enforce payload budget for LAYA's context window.

    Default English LAYA (ModernBERT-large) uses a ~512-token window where the
    question/options header takes ~150-190 tokens, leaving ~320 tokens (~1200 chars)
    for the incident state text.
    """
    if not isinstance(text, str):
        raise ValueError("digest must be a string")
    cleaned = _CONTROL_CHARS_RE.sub(" ", text).strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rstrip() + " [truncated]"
    return cleaned
