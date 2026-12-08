"""Dual closed-loop executors for Operations self-healing and Security containment.

Pipeline for every incident:
    Signal -> Correlator digest -> LAYA decision -> PolicyGate -> Execute -> Audit (IncidentRecord + Event + Metrics)

OpsExecutor follows a reversible remediation ladder (Tier 0 wait/restart -> Tier 1
rollback/scale -> Tier 2 cordon -> Tier 3 alert) and supports rollback snapshots.
SecurityExecutor follows a forensic-first containment ladder (Sec-0 suppress ->
Sec-1 NetworkPolicy quarantine -> Sec-2 snapshot_and_kill -> Sec-3 workload
containment -> Sec-4 node cordon).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from sentinel.config import SentinelConfig
from sentinel.correlator import Correlator, Signal
from sentinel.kube_client import KubeClient
from sentinel.laya_client import LayaClient, OpsDecision, SecurityDecision
from sentinel.notifier import Notifier
from sentinel.policy_gate import GateDecision, PolicyGate


@dataclass
class RollbackSnapshot:
    namespace: str
    workload: str
    node: str = ""
    previous_replicas: Optional[int] = None
    previous_unschedulable: Optional[bool] = None


@dataclass
class ExecutionResult:
    track: str
    namespace: str
    workload: str
    pod: str
    proposed_action: str
    executed_action: str
    blocked_reason: str = ""
    verified: bool = False
    reverted: bool = False
    incident_name: str = ""
    digest: str = ""
    decision: Dict[str, Any] = field(default_factory=dict)


class OpsExecutor:
    """Closed-loop Kubernetes operations executor (Observe -> Decide -> Act -> Verify/Revert)."""

    def __init__(
        self,
        config: SentinelConfig,
        kube: KubeClient,
        laya: LayaClient,
        correlator: Correlator,
        gate: PolicyGate,
        notifier: Notifier,
    ) -> None:
        self.config = config
        self.kube = kube
        self.laya = laya
        self.correlator = correlator
        self.gate = gate
        self.notifier = notifier

    def handle(self, signal: Signal, now: Optional[float] = None) -> ExecutionResult:
        # Step 1: Register failure so the global circuit breaker sees cluster-wide spikes immediately.
        self.gate.record_failure(signal.namespace, signal.workload or signal.pod, now=now)
        self.notifier.metrics.set_circuit_breaker(self.gate.is_circuit_open(now=now))

        # Step 2: Build <=1000-char digest and ask LAYA for root cause, action, and auto_safe.
        digest = self.correlator.build_sanitized_digest(signal)
        decision: OpsDecision = self.laya.decide_ops(digest)
        self.notifier.metrics.inc_incident("ops", decision.root_cause)

        # Step 3: Validate the proposed mutation against all deterministic PolicyGate rules.
        gate_res: GateDecision = self.gate.evaluate_ops(
            signal=signal,
            recommended_action=decision.recommended_action,
            action_prob=decision.action_prob,
            auto_safe_prob=decision.auto_safe_prob,
            now=now,
        )

        # Step 4: Snapshot pre-action state (e.g., replica count) before mutating anything.
        snapshot = self._take_snapshot(signal)
        executed = gate_res.effective_action
        blocked_reason = "" if gate_res.allowed else gate_res.reason

        if not gate_res.allowed:
            self.notifier.metrics.inc_blocked("ops", gate_res.reason.split()[0])
            self._emit_alert(signal, decision, executed, blocked_reason)
        else:
            self._execute_action(signal, decision, executed, snapshot)
            if executed not in ("wait", "alert_only"):
                self.gate.record_action("ops", signal.namespace, signal.workload or signal.pod, now=now)

        # Step 5: Record Prometheus metrics and persist an IncidentRecord CRD for auditability.
        self.notifier.metrics.inc_action("ops", executed)
        incident_name = self._write_incident_record(signal, decision, executed, blocked_reason, digest)
        return ExecutionResult(
            track="ops",
            namespace=signal.namespace,
            workload=signal.workload,
            pod=signal.pod,
            proposed_action=decision.recommended_action,
            executed_action=executed,
            blocked_reason=blocked_reason,
            verified=executed in ("wait", "alert_only") or gate_res.allowed,
            reverted=False,
            incident_name=incident_name,
            digest=digest,
            decision=decision.raw,
        )

    def verify_and_revert_if_regressed(
        self, executed_action: str, snapshot: RollbackSnapshot, healthy_after: bool
    ) -> bool:
        """Verify post-action health and revert reversible changes if health regressed."""
        if healthy_after:
            return False
        if executed_action == "scale_replicas" and snapshot.previous_replicas is not None:
            self.kube.patch_deployment_replicas(
                snapshot.namespace, snapshot.workload, snapshot.previous_replicas
            )
            return True
        if executed_action == "cordon_node" and snapshot.node:
            self.kube.uncordon_node(snapshot.node)
            return True
        return False

    def _take_snapshot(self, signal: Signal) -> RollbackSnapshot:
        prev_replicas: Optional[int] = None
        if signal.workload and signal.workload_kind == "Deployment":
            dep = self.kube.get_deployment(signal.namespace, signal.workload)
            if dep:
                prev_replicas = dep.replicas
        return RollbackSnapshot(
            namespace=signal.namespace,
            workload=signal.workload,
            node=signal.node,
            previous_replicas=prev_replicas,
        )

    def _execute_action(
        self,
        signal: Signal,
        decision: OpsDecision,
        action: str,
        snapshot: RollbackSnapshot,
    ) -> None:
        if action == "wait":
            return
        if action == "restart_pod" and signal.pod:
            self.kube.delete_pod(signal.namespace, signal.pod)
            self.kube.emit_event(
                signal.namespace,
                "Pod",
                signal.pod,
                "SentinelRestartPod",
                "Autonomous pod restart executed by laya-sentinel",
            )
            self._emit_alert(signal, decision, action, "autonomous pod restart executed")
        elif action == "rollback_revision" and signal.workload:
            prev_rev = self.kube.rollback_deployment(signal.namespace, signal.workload)
            self.kube.emit_event(
                signal.namespace,
                "Deployment",
                signal.workload,
                "SentinelRollback",
                f"Rolled back Deployment to revision {prev_rev}",
            )
            self._emit_alert(signal, decision, action, f"rolled back Deployment to revision {prev_rev}")
        elif action == "scale_replicas" and signal.workload:
            current = snapshot.previous_replicas or 1
            target = min(self.config.max_replicas_cap, current + 1)
            self.kube.patch_deployment_replicas(signal.namespace, signal.workload, target)
            self.kube.emit_event(
                signal.namespace,
                "Deployment",
                signal.workload,
                "SentinelScaleUp",
                f"Scaled Deployment from {current} to {target} replicas",
            )
            self._emit_alert(signal, decision, action, f"scaled Deployment from {current} to {target} replicas")
        elif action == "cordon_node" and signal.node:
            self.kube.cordon_node(signal.node)
            self.kube.emit_event(
                self.config.namespace,
                "Node",
                signal.node,
                "SentinelCordonNode",
                f"Cordoned unhealthy node {signal.node}",
                event_type="Warning",
            )
            self._emit_alert(signal, decision, action, f"cordoned unhealthy node {signal.node}")
        elif action == "alert_only":
            self._emit_alert(signal, decision, "alert_only", "recommended alert_only")

    def _emit_alert(
        self,
        signal: Signal,
        decision: Optional[OpsDecision],
        action: str,
        reason: str,
    ) -> None:
        self.kube.emit_event(
            signal.namespace,
            signal.workload_kind,
            signal.workload or signal.pod,
            "SentinelOpsAlert",
            f"action={action} reason={reason}",
            event_type="Warning",
        )
        self.notifier.send(
            {
                "track": "ops",
                "namespace": signal.namespace,
                "workload": signal.workload,
                "pod": signal.pod,
                "node": signal.node,
                "action": action,
                "proposed_action": decision.recommended_action if decision else action,
                "reason": reason,
                "root_cause": decision.root_cause if decision else signal.reason,
                "confidence": decision.root_cause_prob if decision else None,
                "severity": decision.severity if decision else "Medium",
            }
        )

    def _write_incident_record(
        self,
        signal: Signal,
        decision: OpsDecision,
        executed_action: str,
        blocked_reason: str,
        digest: str,
    ) -> str:
        name = f"ops-{signal.workload or signal.pod}-{int(time.time() * 1000)}"[:63].strip("-")
        record = {
            "apiVersion": "sentinel.laya.io/v1alpha1",
            "kind": "IncidentRecord",
            "metadata": {"name": name, "namespace": signal.namespace},
            "spec": {
                "track": "ops",
                "workload": signal.workload,
                "pod": signal.pod,
                "classification": decision.root_cause,
                "confidence": decision.root_cause_prob,
                "proposedAction": decision.recommended_action,
                "executedAction": executed_action,
                "blockedReason": blocked_reason,
                "severity": decision.severity,
                "digest": digest,
            },
        }
        return self.kube.create_incident_record(signal.namespace, record)


class SecurityExecutor:
    """Autonomous runtime security containment executor with forensic preservation."""

    def __init__(
        self,
        config: SentinelConfig,
        kube: KubeClient,
        laya: LayaClient,
        correlator: Correlator,
        gate: PolicyGate,
        notifier: Notifier,
    ) -> None:
        self.config = config
        self.kube = kube
        self.laya = laya
        self.correlator = correlator
        self.gate = gate
        self.notifier = notifier

    def handle(self, signal: Signal, now: Optional[float] = None) -> ExecutionResult:
        digest = self.correlator.build_sanitized_digest(signal)
        decision: SecurityDecision = self.laya.decide_security(digest)
        self.notifier.metrics.inc_incident("security", decision.threat_class)

        proposed = decision.containment_action
        action_prob = decision.action_prob

        # Re-exploitation correlation: escalate to Sec-3 workload containment on repeated true positives
        if decision.is_true_positive_prob >= self.config.min_security_confidence:
            hits = self.correlator.record_security_hit(
                signal.namespace, signal.workload or signal.pod, signal.image_digest, now=now
            )
            if hits >= self.config.reexploit_threshold and proposed not in ("cordon_node", "quarantine_workload"):
                proposed = "quarantine_workload"
                action_prob = max(action_prob, self.config.min_high_blast_confidence)

        # Sec-1 prefers NetworkPolicy quarantine because it preserves the live pod for
        # forensics; if the cluster CNI lacks NetworkPolicy enforcement, fall back to Sec-2.
        if proposed == "network_quarantine" and not self.config.network_policy_cni:
            proposed = "snapshot_and_kill"

        gate_res: GateDecision = self.gate.evaluate_security(
            signal=signal,
            containment_action=proposed,
            action_prob=action_prob,
            is_true_positive_prob=decision.is_true_positive_prob,
            now=now,
        )

        executed = gate_res.effective_action
        blocked_reason = "" if gate_res.allowed else gate_res.reason
        forensic_logs: List[str] = []

        if not gate_res.allowed:
            self.notifier.metrics.inc_blocked("security", gate_res.reason.split()[0])
            self._emit_security_alert(signal, decision, executed, blocked_reason)
        else:
            forensic_logs = self._execute_containment(signal, decision, executed)
            if executed not in ("suppress", "monitor", "alert_only"):
                self.gate.record_action("security", signal.namespace, signal.workload or signal.pod, now=now)

        self.notifier.metrics.inc_action("security", executed)
        incident_name = self._write_incident_record(
            signal, decision, proposed, executed, blocked_reason, digest, forensic_logs
        )
        return ExecutionResult(
            track="security",
            namespace=signal.namespace,
            workload=signal.workload,
            pod=signal.pod,
            proposed_action=proposed,
            executed_action=executed,
            blocked_reason=blocked_reason,
            verified=True,
            reverted=False,
            incident_name=incident_name,
            digest=digest,
            decision=decision.raw,
        )

    def _execute_containment(
        self, signal: Signal, decision: SecurityDecision, action: str
    ) -> List[str]:
        forensic_logs: List[str] = []
        if action == "suppress":
            return forensic_logs
        if action == "monitor":
            self._emit_security_alert(signal, decision, action, "suspicious reconnaissance activity observed")
            return forensic_logs

        if action == "network_quarantine" and signal.pod:
            # Label the compromised pod first, then bind a deny-all NetworkPolicy to that label.
            self.kube.label_pod(signal.namespace, signal.pod, {"sentinel.laya.io/quarantined": "true"})
            policy_name = f"sentinel-quarantine-{signal.pod}"[:63]
            self.kube.apply_quarantine_network_policy(
                signal.namespace, policy_name, {"sentinel.laya.io/quarantined": "true"}
            )
            self._emit_security_alert(signal, decision, action, "pod isolated via deny-all NetworkPolicy")
        elif action == "snapshot_and_kill" and signal.pod:
            # Capture tail logs BEFORE deleting the pod so evidence survives termination.
            forensic_logs = self.kube.get_pod_logs(signal.namespace, signal.pod, tail_lines=30)
            self.kube.delete_pod(signal.namespace, signal.pod)
            self._emit_security_alert(signal, decision, action, "forensic logs captured and pod terminated")
        elif action == "quarantine_workload" and signal.workload:
            if signal.workload_kind == "Deployment":
                self.kube.patch_deployment_replicas(signal.namespace, signal.workload, 0)
            policy_name = f"sentinel-quarantine-{signal.workload}"[:63]
            self.kube.apply_quarantine_network_policy(
                signal.namespace, policy_name, {"app.kubernetes.io/name": signal.workload}
            )
            self._emit_security_alert(signal, decision, action, "workload quarantined after compromise")
        elif action == "cordon_node" and signal.node:
            self.kube.cordon_node(signal.node)
            self._emit_security_alert(signal, decision, action, f"node {signal.node} cordoned due to escape threat")
        elif action == "alert_only":
            self._emit_security_alert(signal, decision, action, "security alert emitted")

        return forensic_logs

    def _emit_security_alert(
        self,
        signal: Signal,
        decision: SecurityDecision,
        action: str,
        reason: str,
    ) -> None:
        self.kube.emit_event(
            signal.namespace,
            signal.workload_kind,
            signal.workload or signal.pod,
            "SentinelSecurityAction",
            f"threat={decision.threat_class} action={action} reason={reason}",
            event_type="Warning",
        )
        self.notifier.send(
            {
                "track": "security",
                "namespace": signal.namespace,
                "workload": signal.workload,
                "pod": signal.pod,
                "node": signal.node,
                "threat_class": decision.threat_class,
                "confidence": decision.threat_prob,
                "true_positive_prob": decision.is_true_positive_prob,
                "severity": decision.severity,
                "action": action,
                "proposed_action": decision.containment_action,
                "reason": reason,
            }
        )

    def _write_incident_record(
        self,
        signal: Signal,
        decision: SecurityDecision,
        proposed_action: str,
        executed_action: str,
        blocked_reason: str,
        digest: str,
        forensic_logs: List[str],
    ) -> str:
        name = f"sec-{signal.workload or signal.pod}-{int(time.time() * 1000)}"[:63].strip("-")
        record = {
            "apiVersion": "sentinel.laya.io/v1alpha1",
            "kind": "IncidentRecord",
            "metadata": {"name": name, "namespace": signal.namespace},
            "spec": {
                "track": "security",
                "workload": signal.workload,
                "pod": signal.pod,
                "node": signal.node,
                "classification": decision.threat_class,
                "confidence": decision.is_true_positive_prob,
                "proposedAction": proposed_action,
                "executedAction": executed_action,
                "blockedReason": blocked_reason,
                "severity": decision.severity,
                "digest": digest,
                "forensicLogs": forensic_logs[-20:],
            },
        }
        return self.kube.create_incident_record(signal.namespace, record)
