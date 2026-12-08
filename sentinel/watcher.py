"""Background Kubernetes pod/metrics watcher feeding Ops & API-security signals.

Runs on a daemon thread alongside the HTTP webhook server so the sentinel detects:
    - Pod crash loops, OOMKills, and image/config errors without needing Prometheus.
    - Pre-OOM memory saturation (>=92% of limit) via `metrics.k8s.io`.
    - Control-plane security anomalies such as `privileged: true` pods outside system namespaces.
"""

from __future__ import annotations

import sys
import threading
from typing import Optional

from sentinel.config import SentinelConfig
from sentinel.correlator import Correlator, Signal
from sentinel.executors import OpsExecutor, SecurityExecutor
from sentinel.kube_client import KubeClient, NodeInfo, PodInfo

FAILING_REASONS = {
    "CrashLoopBackOff",
    "OOMKilled",
    "ImagePullBackOff",
    "ErrImagePull",
    "InvalidImageName",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
    "Unschedulable",
}


class ClusterWatcher:
    """Periodic watcher detecting pod failures, OOMs, pre-OOM drift, and privileged pods."""

    def __init__(
        self,
        config: SentinelConfig,
        kube: KubeClient,
        correlator: Correlator,
        policy_gate,
        ops_executor: OpsExecutor,
        security_executor: SecurityExecutor,
    ) -> None:
        self.config = config
        self.kube = kube
        self.correlator = correlator
        self.policy_gate = policy_gate
        self.ops_executor = ops_executor
        self.security_executor = security_executor
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run_loop, name="cluster-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.reconcile_once()
            except Exception as exc:
                print(f"[sentinel] watcher reconcile error: {exc}", file=sys.stderr, flush=True)
            self._stop_event.wait(self.config.watch_interval_seconds)

    def reconcile_once(self) -> None:
        pods = self.kube.list_pods()
        # Feed total unique workload count into PolicyGate so the global circuit
        # breaker computes an accurate cluster-wide failure ratio.
        workloads = {(p.namespace, p.owner_name or p.name) for p in pods if p.phase != "Succeeded"}
        self.policy_gate.update_total_workloads(len(workloads))

        for pod in pods:
            self._inspect_pod(pod)

        # Optional pre-failure check: requires metrics-server (`metrics.k8s.io`).
        for metric in self.kube.list_pod_metrics():
            if metric.memory_pct >= 92.0:
                sig = Signal(
                    track="ops",
                    namespace=metric.namespace,
                    workload=metric.name.rsplit("-", 2)[0] if "-" in metric.name else metric.name,
                    pod=metric.name,
                    reason="PreOOMMemoryPressure",
                    details=f"memory_pct={metric.memory_pct} cpu_m={metric.cpu_millicores}",
                )
                if self.correlator.should_process(sig):
                    self.ops_executor.handle(sig)

        for node in self.kube.list_nodes():
            self._inspect_node(node)

    def _inspect_node(self, node: NodeInfo) -> None:
        if node.unschedulable or (node.ready and not node.conditions):
            return
        conditions = list(node.conditions)
        if not node.ready and not any(c.startswith("NotReady") for c in conditions):
            conditions.insert(0, "NotReady")
        reason = conditions[0].split(":", 1)[0].strip() if conditions else "NodeUnhealthy"
        ops_sig = Signal(
            track="ops",
            namespace="default",
            workload=node.name,
            workload_kind="Node",
            pod="",
            node=node.name,
            reason=reason or "NodeUnhealthy",
            details=" ".join(conditions),
        )
        if self.correlator.should_process(ops_sig):
            self.ops_executor.handle(ops_sig)

    def _inspect_pod(self, pod: PodInfo) -> None:
        # 1. Control-plane security check: unexpected privileged pod outside protected namespaces
        if pod.privileged and pod.namespace not in self.config.protected_namespaces:
            sec_sig = Signal(
                track="security",
                namespace=pod.namespace,
                workload=pod.owner_name or pod.name,
                workload_kind=pod.owner_kind,
                pod=pod.name,
                node=pod.node_name,
                rule="PrivilegedPodDetected",
                priority="Critical",
                privileged=True,
                details="privileged=true container launched outside protected namespaces",
                image_digest=pod.image,
                labels=pod.labels,
                annotations=pod.annotations,
            )
            if self.correlator.should_process(sec_sig):
                self.security_executor.handle(sec_sig)

        # 2. Operational failure check (ignore completed Job pods and healthy restarted pods)
        if pod.phase == "Succeeded":
            return
        is_actively_failing = (
            pod.oom_killed
            or pod.reason in FAILING_REASONS
            or (pod.restart_count >= 3 and (not pod.ready or pod.phase != "Running"))
        )
        if is_actively_failing:
            logs = (
                []
                if pod.phase == "Pending"
                else self.kube.get_pod_logs(pod.namespace, pod.name, tail_lines=5)
            )
            rollout_age: Optional[int] = None
            if pod.owner_kind == "Deployment" and pod.owner_name:
                dep = self.kube.get_deployment(pod.namespace, pod.owner_name)
                if dep:
                    rollout_age = dep.rollout_age_sec

            ops_sig = Signal(
                track="ops",
                namespace=pod.namespace,
                workload=pod.owner_name or pod.name,
                workload_kind=pod.owner_kind,
                pod=pod.name,
                node=pod.node_name,
                reason=pod.reason or ("OOMKilled" if pod.oom_killed else "HighRestarts"),
                details=pod.message,
                restart_count=pod.restart_count,
                oom_killed=pod.oom_killed,
                recent_rollout_age_sec=rollout_age,
                log_lines=logs,
                labels=pod.labels,
                annotations=pod.annotations,
            )
            if self.correlator.should_process(ops_sig):
                self.ops_executor.handle(ops_sig)
