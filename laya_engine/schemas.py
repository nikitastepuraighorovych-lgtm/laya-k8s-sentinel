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
        "criteria": {
            "bad_rollout": "Crash right after a recent release rollout",
            "resource_exhaustion": "Out of memory OOMKilled, high CPU, or traffic saturation",
            "node_unhealthy": "Host node disk pressure, PID pressure, or kernel deadlock",
            "config_error": "ImagePullBackOff, missing secret, or invalid container config",
            "dependency_outage": "Database unavailable, DNS lookup failure, or connection refused",
            "transient_flake": "Single transient probe failure with zero restarts",
            "storage_failure": "PVC mount error, ReadOnlyFileSystem, or volume disk full ENOSPC",
            "scheduling_failure": "Pod Unschedulable due to insufficient CPU, memory, taints, or affinity",
            "deadlock_liveness": "Hung process failing repeated liveness probes or thread deadlock",
            "tls_cert_error": "Expired TLS certificate, x509 handshake failure, or cert-manager error",
            "unknown": "Unexplained segfault or unknown application error",
        },
    },
    "recommended_action": {
        "type": "choice",
        "instructions": "Select the safest minimal remediation action from the allowed playbook catalog.",
        "criteria": {
            "wait": "Do nothing yet for a transient single probe flake",
            "restart_pod": "Delete pod to recover from OOMKill or memory leak",
            "rollback_revision": "Roll back deployment after a bad recent rollout",
            "scale_replicas": "Add replicas to relieve CPU throttling or traffic spike",
            "cordon_node": "Cordon unhealthy node experiencing disk or kernel pressure",
            "alert_only": "Alert humans for config errors, upstream outages, or unknowns",
        },
    },
    "auto_safe": {
        "type": "noul",
        "instructions": "Is this an active pod crash, resource exhaustion, or unhealthy node incident?",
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
        "criteria": {
            "reverse_shell_c2": "Interactive bash, nc, or socat reverse shell to remote IP",
            "cryptominer": "Cryptocurrency miner xmrig, kdevtmpfsi, or mining pool",
            "secret_theft": "Reading /etc/shadow, service tokens, or AWS credentials",
            "priv_escalation": "Setuid chmod or Kubernetes cluster-admin role binding",
            "container_escape": "Privileged container breakout, nsenter, or insmod kernel module",
            "recon": "Port scanning with nmap or kubectl RBAC permission check",
            "malware_persistence": "Dropping binaries in /tmp, crontab, systemd, or SSH authorized_keys persistence",
            "data_exfiltration": "Uploading database dumps, tar archives, or curl POST data exfiltration",
            "lateral_movement": "Probing kubelet 10250, etcd 2379, cloud IMDS 169.254.169.254, or SSH pivot",
            "destructive_tampering": "Ransomware file encryption, rm -rf data wipe, or clearing /var/log logs",
            "benign_noise": "Normal apt-get package install or scheduled pg_dump backup job",
        },
    },
    "containment_action": {
        "type": "choice",
        "instructions": "Select the appropriate autonomous containment action prioritizing network isolation and forensic preservation.",
        "criteria": {
            "suppress": "Ignore benign expected container or controller noise",
            "monitor": "Observe and log low-impact reconnaissance activity",
            "network_quarantine": "Isolate pod network via NetworkPolicy preserving live forensics",
            "snapshot_and_kill": "Capture pod logs and terminate confirmed cryptominer pod",
            "quarantine_workload": "Scale compromised workload to zero after privilege escalation",
            "cordon_node": "Cordon host node after container escape or kernel tampering",
            "alert_only": "Notify security team without automated workload mutation",
        },
    },
    "is_true_positive": {
        "type": "noul",
        "instructions": "Is this a malicious security attack or unauthorized intrusion?",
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


OPS_ACTION_PLAYBOOK: Dict[str, str] = {
    "bad_rollout": "rollback_revision",
    "node_unhealthy": "cordon_node",
    "deadlock_liveness": "restart_pod",
    "storage_failure": "alert_only",
    "scheduling_failure": "alert_only",
    "tls_cert_error": "alert_only",
    "config_error": "alert_only",
    "dependency_outage": "alert_only",
    "transient_flake": "wait",
    "unknown": "alert_only",
}

SECURITY_ACTION_PLAYBOOK: Dict[str, str] = {
    "benign_noise": "suppress",
    "recon": "monitor",
    "reverse_shell_c2": "network_quarantine",
    "secret_theft": "network_quarantine",
    "data_exfiltration": "network_quarantine",
    "lateral_movement": "network_quarantine",
    "malware_persistence": "snapshot_and_kill",
    "cryptominer": "snapshot_and_kill",
    "priv_escalation": "quarantine_workload",
    "destructive_tampering": "quarantine_workload",
    "container_escape": "cordon_node",
}

_CPU_SATURATION_HINTS = ("cpu_throttled", "highlatency", "high_latency", "traffic_spike", "saturation")
_MEMORY_OOM_HINTS = ("oomkilled", "oom_killed=true", "exit_code=137", "out of memory", "memory_pct=")


def resolve_ops_action(root_cause: str, digest: str) -> str:
    """Deterministically map a classified operational root cause to its playbook action."""
    if root_cause == "resource_exhaustion":
        lower = digest.lower()
        if any(k in lower for k in _CPU_SATURATION_HINTS) and not any(k in lower for k in _MEMORY_OOM_HINTS):
            return "scale_replicas"
        return "restart_pod"
    return OPS_ACTION_PLAYBOOK.get(root_cause, "alert_only")


def resolve_security_action(threat_class: str) -> str:
    """Deterministically map a classified security threat to its forensic-first playbook action."""
    return SECURITY_ACTION_PLAYBOOK.get(threat_class, "alert_only")
