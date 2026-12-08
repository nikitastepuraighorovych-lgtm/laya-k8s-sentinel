"""Configuration loader for laya-k8s-sentinel (policy.json + environment overrides)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

VALID_MODES = ("autonomous", "guarded", "alert-only")
DEFAULT_PROTECTED_NAMESPACES = [
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "autopilot-system",
]


@dataclass
class SentinelConfig:
    """Runtime policy and operational thresholds for the sentinel controller."""

    mode: str = "autonomous"
    listen_host: str = "0.0.0.0"
    listen_port: int = 8080
    laya_mode: str = "http"  # "http" | "inprocess"
    laya_url: str = "http://127.0.0.1:8090"
    laya_timeout_sec: float = 5.0
    defense_enabled: bool = True
    operations_enabled: bool = True
    network_policy_cni: bool = True
    protected_namespaces: List[str] = field(default_factory=lambda: list(DEFAULT_PROTECTED_NAMESPACES))
    protected_workload_labels: Dict[str, str] = field(
        default_factory=lambda: {"sentinel.laya.io/critical": "true"}
    )
    min_ops_confidence: float = 0.85
    min_security_confidence: float = 0.88
    min_high_blast_confidence: float = 0.93
    cooldown_seconds: int = 300
    reexploit_threshold: int = 3
    global_circuit_breaker_ratio: float = 0.15
    verify_delay_seconds: int = 60
    watch_interval_seconds: int = 15
    webhook_url: str = ""
    namespace: str = "autopilot-system"
    in_cluster: bool = True
    max_replicas_cap: int = 20

    def __post_init__(self) -> None:
        if self.mode not in VALID_MODES:
            raise ValueError(f"Invalid mode {self.mode!r}; expected one of {VALID_MODES}")
        if self.laya_mode not in ("http", "inprocess"):
            raise ValueError(f"Invalid laya_mode {self.laya_mode!r}; expected 'http' or 'inprocess'")


def _parse_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return default


def load_config(policy_path: str = "/etc/sentinel/policy.json") -> SentinelConfig:
    """Load policy from JSON file if present, then overlay environment variables."""
    data: Dict[str, Any] = {}
    path = Path(os.getenv("SENTINEL_POLICY_FILE", policy_path))
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))

    thresholds = data.get("thresholds", {}) if isinstance(data.get("thresholds"), dict) else {}
    defense = data.get("defense", {}) if isinstance(data.get("defense"), dict) else {}
    operations = data.get("operations", {}) if isinstance(data.get("operations"), dict) else {}
    notifications = data.get("notifications", {}) if isinstance(data.get("notifications"), dict) else {}

    protected_ns = data.get("protectedNamespaces", list(DEFAULT_PROTECTED_NAMESPACES))
    if os.getenv("SENTINEL_PROTECTED_NAMESPACES"):
        protected_ns = [
            ns.strip() for ns in os.environ["SENTINEL_PROTECTED_NAMESPACES"].split(",") if ns.strip()
        ]

    return SentinelConfig(
        mode=os.getenv("SENTINEL_MODE", data.get("mode", "autonomous")).strip().lower(),
        listen_host=os.getenv("SENTINEL_LISTEN_HOST", data.get("listenHost", "0.0.0.0")),
        listen_port=int(os.getenv("SENTINEL_LISTEN_PORT", str(data.get("listenPort", 8080)))),
        laya_mode=os.getenv("SENTINEL_LAYA_MODE", data.get("layaMode", "http")).strip().lower(),
        laya_url=os.getenv("SENTINEL_LAYA_URL", data.get("layaUrl", "http://127.0.0.1:8090")).rstrip("/"),
        laya_timeout_sec=float(os.getenv("SENTINEL_LAYA_TIMEOUT_SEC", str(data.get("layaTimeoutSec", 5.0)))),
        defense_enabled=_parse_bool(
            os.getenv("SENTINEL_DEFENSE_ENABLED"),
            _parse_bool(defense.get("enabled", True), True),
        ),
        operations_enabled=_parse_bool(
            os.getenv("SENTINEL_OPERATIONS_ENABLED"),
            _parse_bool(operations.get("enabled", True), True),
        ),
        network_policy_cni=_parse_bool(
            os.getenv("SENTINEL_NETWORK_POLICY_CNI"),
            _parse_bool(data.get("networkPolicyCNI", True), True),
        ),
        protected_namespaces=list(protected_ns),
        min_ops_confidence=float(
            os.getenv("SENTINEL_MIN_OPS_CONFIDENCE", str(thresholds.get("opsConfidence", 0.85)))
        ),
        min_security_confidence=float(
            os.getenv("SENTINEL_MIN_SECURITY_CONFIDENCE", str(thresholds.get("securityConfidence", 0.88)))
        ),
        min_high_blast_confidence=float(
            os.getenv("SENTINEL_MIN_HIGH_BLAST_CONFIDENCE", str(thresholds.get("highBlastConfidence", 0.93)))
        ),
        cooldown_seconds=int(
            os.getenv("SENTINEL_COOLDOWN_SECONDS", str(data.get("cooldownSeconds", 300)))
        ),
        reexploit_threshold=int(
            os.getenv("SENTINEL_REEXPLOIT_THRESHOLD", str(data.get("reexploitThreshold", 3)))
        ),
        global_circuit_breaker_ratio=float(
            os.getenv(
                "SENTINEL_GLOBAL_CIRCUIT_BREAKER_RATIO",
                str(data.get("globalCircuitBreakerRatio", 0.15)),
            )
        ),
        verify_delay_seconds=int(
            os.getenv("SENTINEL_VERIFY_DELAY_SECONDS", str(data.get("verifyDelaySeconds", 60)))
        ),
        watch_interval_seconds=int(
            os.getenv("SENTINEL_WATCH_INTERVAL_SECONDS", str(data.get("watchIntervalSeconds", 15)))
        ),
        webhook_url=os.getenv("SENTINEL_WEBHOOK_URL", notifications.get("webhookUrl", "")),
        namespace=os.getenv("SENTINEL_NAMESPACE", data.get("namespace", "autopilot-system")),
        in_cluster=_parse_bool(os.getenv("SENTINEL_IN_CLUSTER"), True),
        max_replicas_cap=int(os.getenv("SENTINEL_MAX_REPLICAS_CAP", str(data.get("maxReplicasCap", 20)))),
    )
