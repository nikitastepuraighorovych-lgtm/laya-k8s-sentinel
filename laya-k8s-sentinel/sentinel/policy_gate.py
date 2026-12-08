"""Safety & policy gate enforcing mode, Tier-0 asset shield, GitOps rules, circuit breaker, cooldowns, and confidence bars.

Core principle:
    LAYA proposes an action with calibrated probabilities, but deterministic code
    decides whether that mutation is safe to run right now. Whenever any guardrail
    rejects a mutation, `PolicyGate` downgrades it to `alert_only` instead of acting.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Set, Tuple

from sentinel.config import VALID_MODES, SentinelConfig
from sentinel.correlator import Signal

NON_MUTATING_OPS = {"wait", "alert_only"}
NON_MUTATING_SEC = {"suppress", "monitor", "alert_only"}
HIGH_BLAST_OPS = {"rollback_revision", "cordon_node"}
HIGH_BLAST_SEC = {"quarantine_workload", "cordon_node"}
SPEC_MUTATING_ACTIONS = {"rollback_revision", "scale_replicas", "quarantine_workload"}
GUARDED_BLOCKED_ACTIONS = {"cordon_node", "quarantine_workload"}

GITOPS_KEYS = (
    "argocd.argoproj.io/tracking-id",
    "argocd.argoproj.io/instance",
    "kustomize.toolkit.fluxcd.io/name",
    "helm.toolkit.fluxcd.io/name",
)


@dataclass
class GateDecision:
    allowed: bool
    effective_action: str
    reason: str


class PolicyGate:
    """Deterministic safety boundary guarding every autonomous LAYA decision."""

    def __init__(self, config: SentinelConfig, failure_window_sec: int = 180) -> None:
        self.config = config
        self.failure_window_sec = failure_window_sec
        self._lock = threading.RLock()
        self._cooldowns: Dict[Tuple[str, str, str], float] = {}
        self._failures: Dict[Tuple[str, str], float] = {}
        self._total_workloads: int = 10

    def update_total_workloads(self, count: int) -> None:
        with self._lock:
            self._total_workloads = max(1, count)

    def record_failure(self, namespace: str, workload: str, now: Optional[float] = None) -> None:
        ts = now if now is not None else time.time()
        with self._lock:
            self._failures[(namespace, workload)] = ts
            self._prune_failures(ts)

    def _prune_failures(self, ts: float) -> None:
        expired = [k for k, t in self._failures.items() if (ts - t) > self.failure_window_sec]
        for k in expired:
            self._failures.pop(k, None)

    def is_circuit_open(self, now: Optional[float] = None) -> bool:
        """Trip if too many distinct workloads fail at once (indicates cluster-wide outage)."""
        ts = now if now is not None else time.time()
        with self._lock:
            self._prune_failures(ts)
            failing = len(self._failures)
            # Require at least 3 distinct failing workloads so small dev namespaces don't trip it.
            if failing < 3:
                return False
            ratio = failing / max(1, self._total_workloads)
            return ratio > self.config.global_circuit_breaker_ratio

    def allow_action(self, track: str, namespace: str, workload: str, now: Optional[float] = None) -> bool:
        ts = now if now is not None else time.time()
        with self._lock:
            last = self._cooldowns.get((track, namespace, workload))
            if last is not None and (ts - last) < self.config.cooldown_seconds:
                return False
            return True

    def record_action(self, track: str, namespace: str, workload: str, now: Optional[float] = None) -> None:
        ts = now if now is not None else time.time()
        with self._lock:
            self._cooldowns[(track, namespace, workload)] = ts

    def effective_mode(self, signal: Signal) -> str:
        """Allow per-workload overrides via `sentinel.laya.io/mode` annotation."""
        override = signal.annotations.get("sentinel.laya.io/mode", "").strip().lower()
        if override in VALID_MODES:
            return override
        return self.config.mode

    def is_protected_asset(self, signal: Signal) -> bool:
        """Prevent attackers from triggering Self-DoS against core cluster infrastructure."""
        if signal.namespace in self.config.protected_namespaces:
            return True
        for k, v in self.config.protected_workload_labels.items():
            if signal.labels.get(k) == v or signal.annotations.get(k) == v:
                return True
        return False

    @staticmethod
    def is_gitops_managed(signal: Signal) -> bool:
        """Detect ArgoCD/Flux ownership so we don't fight GitOps controllers over Deployment specs."""
        for key in GITOPS_KEYS:
            if key in signal.annotations or key in signal.labels:
                return True
        return False

    def evaluate_ops(
        self,
        signal: Signal,
        recommended_action: str,
        action_prob: float,
        auto_safe_prob: float,
        now: Optional[float] = None,
    ) -> GateDecision:
        if not self.config.operations_enabled:
            return GateDecision(False, "alert_only", "operations track disabled")

        if recommended_action in NON_MUTATING_OPS:
            return GateDecision(True, recommended_action, "non-mutating ops action")

        return self._evaluate_mutation(
            track="ops",
            signal=signal,
            action=recommended_action,
            action_prob=action_prob,
            safety_prob=auto_safe_prob,
            base_threshold=self.config.min_ops_confidence,
            high_blast_set=HIGH_BLAST_OPS,
            now=now,
        )

    def evaluate_security(
        self,
        signal: Signal,
        containment_action: str,
        action_prob: float,
        is_true_positive_prob: float,
        now: Optional[float] = None,
    ) -> GateDecision:
        if not self.config.defense_enabled:
            return GateDecision(False, "alert_only", "defense track disabled")

        if containment_action in NON_MUTATING_SEC:
            return GateDecision(True, containment_action, "non-mutating security action")

        return self._evaluate_mutation(
            track="security",
            signal=signal,
            action=containment_action,
            action_prob=action_prob,
            safety_prob=is_true_positive_prob,
            base_threshold=self.config.min_security_confidence,
            high_blast_set=HIGH_BLAST_SEC,
            now=now,
        )

    def _evaluate_mutation(
        self,
        track: str,
        signal: Signal,
        action: str,
        action_prob: float,
        safety_prob: float,
        base_threshold: float,
        high_blast_set: Set[str],
        now: Optional[float],
    ) -> GateDecision:
        # 1. Mode check
        mode = self.effective_mode(signal)
        if mode == "alert-only":
            return GateDecision(False, "alert_only", "mode is alert-only")
        if mode == "guarded" and action in GUARDED_BLOCKED_ACTIONS:
            return GateDecision(False, "alert_only", f"guarded mode blocks high-impact action {action}")

        # 2. Protected namespace & Tier-0 asset shield (prevents Self-DoS)
        if self.is_protected_asset(signal):
            return GateDecision(
                False,
                "alert_only",
                f"protected Tier-0 asset shield blocks {action} in {signal.namespace}/{signal.workload}",
            )

        # 3. GitOps tug-of-war guard
        if self.is_gitops_managed(signal) and action in SPEC_MUTATING_ACTIONS:
            return GateDecision(
                False,
                "alert_only",
                f"GitOps-managed workload blocks spec mutation {action}",
            )

        # 4. Global blast-radius circuit breaker
        if self.is_circuit_open(now=now):
            return GateDecision(
                False,
                "alert_only",
                "global circuit breaker open (>15% cluster workloads degraded)",
            )

        # 5. Per-workload cooldown
        workload_key = signal.workload or signal.pod
        if not self.allow_action(track, signal.namespace, workload_key, now=now):
            return GateDecision(
                False,
                "alert_only",
                f"per-workload cooldown active for {signal.namespace}/{workload_key}",
            )

        # 6. Calibrated LAYA confidence bars (requires BOTH action confidence and
        # safety/true-positive probability to clear the tier threshold).
        required_conf = (
            max(base_threshold, self.config.min_high_blast_confidence)
            if action in high_blast_set
            else base_threshold
        )
        if safety_prob < required_conf or action_prob < required_conf:
            return GateDecision(
                False,
                "alert_only",
                (
                    f"confidence below threshold ({action}: action_prob={action_prob:.2f}, "
                    f"safety_prob={safety_prob:.2f}, required={required_conf:.2f})"
                ),
            )

        return GateDecision(True, action, "approved by policy gate")
