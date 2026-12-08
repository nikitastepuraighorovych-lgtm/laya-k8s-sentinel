"""Kubernetes API client abstraction with stdlib InClusterClient and FakeKubeClient.

Design choice:
    Using Python's built-in `urllib.request` + `ssl` against the Pod's mounted
    ServiceAccount token avoids heavy third-party client dependencies, keeps the
    controller image tiny, and makes local testing with `FakeKubeClient` instant.
"""

from __future__ import annotations

import abc
import copy
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class PodInfo:
    name: str
    namespace: str
    node_name: str = ""
    phase: str = "Running"
    ready: bool = True
    owner_kind: str = "Deployment"
    owner_name: str = ""
    restart_count: int = 0
    oom_killed: bool = False
    reason: str = ""
    message: str = ""
    privileged: bool = False
    image: str = ""
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)
    container_ids: List[str] = field(default_factory=list)


@dataclass
class DeploymentInfo:
    name: str
    namespace: str
    replicas: int = 1
    ready_replicas: int = 1
    revision: int = 1
    previous_revision: int = 0
    rollout_age_sec: int = 3600
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)


@dataclass
class NodeInfo:
    name: str
    ready: bool = True
    unschedulable: bool = False
    conditions: List[str] = field(default_factory=list)


@dataclass
class PodMetric:
    name: str
    namespace: str
    cpu_millicores: int = 0
    memory_bytes: int = 0
    memory_limit_bytes: int = 0

    @property
    def memory_pct(self) -> float:
        if self.memory_limit_bytes <= 0:
            return 0.0
        return round((self.memory_bytes / self.memory_limit_bytes) * 100.0, 2)


class KubeClient(abc.ABC):
    """Minimal Kubernetes control-plane interface needed by sentinel."""

    @abc.abstractmethod
    def get_pod(self, namespace: str, name: str) -> Optional[PodInfo]: ...

    @abc.abstractmethod
    def list_pods(self, namespace: str = "") -> List[PodInfo]: ...

    @abc.abstractmethod
    def delete_pod(self, namespace: str, name: str) -> None: ...

    @abc.abstractmethod
    def label_pod(self, namespace: str, name: str, labels: Dict[str, str]) -> None: ...

    @abc.abstractmethod
    def get_pod_logs(self, namespace: str, name: str, tail_lines: int = 20) -> List[str]: ...

    @abc.abstractmethod
    def get_deployment(self, namespace: str, name: str) -> Optional[DeploymentInfo]: ...

    @abc.abstractmethod
    def patch_deployment_replicas(self, namespace: str, name: str, replicas: int) -> None: ...

    @abc.abstractmethod
    def rollback_deployment(self, namespace: str, name: str) -> int: ...

    @abc.abstractmethod
    def cordon_node(self, name: str) -> None: ...

    @abc.abstractmethod
    def uncordon_node(self, name: str) -> None: ...

    @abc.abstractmethod
    def list_nodes(self) -> List[NodeInfo]: ...

    @abc.abstractmethod
    def apply_quarantine_network_policy(
        self, namespace: str, policy_name: str, pod_selector: Dict[str, str]
    ) -> None: ...

    @abc.abstractmethod
    def create_incident_record(self, namespace: str, record: Dict[str, Any]) -> str: ...

    @abc.abstractmethod
    def emit_event(
        self,
        namespace: str,
        involved_kind: str,
        involved_name: str,
        reason: str,
        message: str,
        event_type: str = "Normal",
    ) -> None: ...

    @abc.abstractmethod
    def list_pod_metrics(self, namespace: str = "") -> List[PodMetric]: ...

    def find_pod_by_container_id(self, container_id: str) -> Optional[PodInfo]:
        """Resolve a short or full container ID from Falco to its Kubernetes Pod."""
        needle = container_id.strip().split("://", 1)[-1].lower()
        if len(needle) < 6 or needle == "host":
            return None
        for pod in self.list_pods():
            for cid in pod.container_ids:
                if cid.startswith(needle) or needle.startswith(cid):
                    return pod
        return None


class InClusterKubeClient(KubeClient):
    """Zero-dependency Kubernetes REST client using ServiceAccount token + CA bundle."""

    TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
    CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")

    def __init__(self, timeout: float = 10.0) -> None:
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "")
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        if not host or not self.TOKEN_PATH.is_file():
            raise RuntimeError("Not running inside a Kubernetes cluster with mounted ServiceAccount credentials")
        self.base_url = f"https://{host}:{port}"
        self.token = self.TOKEN_PATH.read_text(encoding="utf-8").strip()
        self.ssl_ctx = ssl.create_default_context(cafile=str(self.CA_PATH))
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        content_type: str = "application/json",
    ) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                if not raw:
                    return {}
                if resp.headers.get("Content-Type", "").startswith("application/json"):
                    return json.loads(raw)
                return raw
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return None
            detail = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"K8s API {method} {path} failed ({err.code}): {detail}") from err

    def get_pod(self, namespace: str, name: str) -> Optional[PodInfo]:
        obj = self._request("GET", f"/api/v1/namespaces/{namespace}/pods/{name}")
        return _pod_from_k8s(obj) if obj else None

    def list_pods(self, namespace: str = "") -> List[PodInfo]:
        path = f"/api/v1/namespaces/{namespace}/pods" if namespace else "/api/v1/pods"
        obj = self._request("GET", path) or {}
        return [_pod_from_k8s(item) for item in obj.get("items", [])]

    def delete_pod(self, namespace: str, name: str) -> None:
        self._request("DELETE", f"/api/v1/namespaces/{namespace}/pods/{name}", body={})

    def label_pod(self, namespace: str, name: str, labels: Dict[str, str]) -> None:
        self._request(
            "PATCH",
            f"/api/v1/namespaces/{namespace}/pods/{name}",
            body={"metadata": {"labels": labels}},
            content_type="application/merge-patch+json",
        )

    def get_pod_logs(self, namespace: str, name: str, tail_lines: int = 20) -> List[str]:
        qs = urllib.parse.urlencode({"tailLines": str(tail_lines)})
        req = urllib.request.Request(
            f"{self.base_url}/api/v1/namespaces/{namespace}/pods/{name}/log?{qs}",
            headers={"Authorization": f"Bearer {self.token}"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8", errors="replace").splitlines()
        except urllib.error.HTTPError:
            return []

    def get_deployment(self, namespace: str, name: str) -> Optional[DeploymentInfo]:
        obj = self._request("GET", f"/apis/apps/v1/namespaces/{namespace}/deployments/{name}")
        if not obj:
            return None
        return _deployment_from_k8s(obj)

    def patch_deployment_replicas(self, namespace: str, name: str, replicas: int) -> None:
        self._request(
            "PATCH",
            f"/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale",
            body={"spec": {"replicas": replicas}},
            content_type="application/merge-patch+json",
        )

    def rollback_deployment(self, namespace: str, name: str) -> int:
        # Kubernetes Deployments store revision history on child ReplicaSets.
        # Sort owned ReplicaSets by revision descending and patch the Deployment's
        # pod template back to the second-newest ReplicaSet (the prior revision).
        rs_list = self._request("GET", f"/apis/apps/v1/namespaces/{namespace}/replicasets") or {}
        candidates = []
        for rs in rs_list.get("items", []):
            owners = rs.get("metadata", {}).get("ownerReferences", [])
            if any(o.get("kind") == "Deployment" and o.get("name") == name for o in owners):
                rev = int((rs.get("metadata", {}).get("annotations") or {}).get("deployment.kubernetes.io/revision", "0") or 0)
                candidates.append((rev, rs))
        candidates.sort(key=lambda item: item[0], reverse=True)
        if len(candidates) < 2:
            raise RuntimeError(f"No previous ReplicaSet revision available for {namespace}/{name}")
        prev_rev, prev_rs = candidates[1]
        prev_template = _clean_rollback_template(prev_rs.get("spec", {}).get("template", {}))
        self._request(
            "PATCH",
            f"/apis/apps/v1/namespaces/{namespace}/deployments/{name}",
            body={"spec": {"template": prev_template}},
            content_type="application/strategic-merge-patch+json",
        )
        return prev_rev

    def cordon_node(self, name: str) -> None:
        self._request(
            "PATCH",
            f"/api/v1/nodes/{name}",
            body={"spec": {"unschedulable": True}},
            content_type="application/merge-patch+json",
        )

    def uncordon_node(self, name: str) -> None:
        self._request(
            "PATCH",
            f"/api/v1/nodes/{name}",
            body={"spec": {"unschedulable": False}},
            content_type="application/merge-patch+json",
        )

    def list_nodes(self) -> List[NodeInfo]:
        try:
            obj = self._request("GET", "/api/v1/nodes") or {}
        except RuntimeError:
            return []
        return [_node_from_k8s(item) for item in obj.get("items", [])]

    def apply_quarantine_network_policy(
        self, namespace: str, policy_name: str, pod_selector: Dict[str, str]
    ) -> None:
        existing = self._request("GET", f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{policy_name}")
        manifest = _build_quarantine_network_policy_manifest(
            namespace=namespace,
            policy_name=policy_name,
            pod_selector=pod_selector,
            existing=existing,
        )
        if existing:
            self._request(
                "PUT",
                f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{policy_name}",
                body=manifest,
            )
        else:
            self._request(
                "POST",
                f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies",
                body=manifest,
            )

    def create_incident_record(self, namespace: str, record: Dict[str, Any]) -> str:
        name = record.get("metadata", {}).get("name", f"incident-{int(time.time())}")
        try:
            self._request(
                "POST",
                f"/apis/sentinel.laya.io/v1alpha1/namespaces/{namespace}/incidentrecords",
                body=record,
            )
        except RuntimeError:
            # CRD might not be installed yet during partial deploys; fail soft for audit writes
            pass
        return name

    def emit_event(
        self,
        namespace: str,
        involved_kind: str,
        involved_name: str,
        reason: str,
        message: str,
        event_type: str = "Normal",
    ) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        body = {
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"generateName": "laya-sentinel-", "namespace": namespace},
            "involvedObject": {"kind": involved_kind, "name": involved_name, "namespace": namespace},
            "reason": reason,
            "message": message[:1000],
            "type": event_type,
            "firstTimestamp": now,
            "lastTimestamp": now,
            "source": {"component": "laya-sentinel"},
        }
        try:
            self._request("POST", f"/api/v1/namespaces/{namespace}/events", body=body)
        except RuntimeError:
            pass

    def list_pod_metrics(self, namespace: str = "") -> List[PodMetric]:
        path = (
            f"/apis/metrics.k8s.io/v1beta1/namespaces/{namespace}/pods"
            if namespace
            else "/apis/metrics.k8s.io/v1beta1/pods"
        )
        try:
            obj = self._request("GET", path) or {}
        except RuntimeError:
            return []
        metrics: List[PodMetric] = []
        for item in obj.get("items", []):
            meta = item.get("metadata", {})
            mem_total = 0
            cpu_total = 0
            for c in item.get("containers", []):
                usage = c.get("usage", {})
                mem_total += _parse_k8s_memory(usage.get("memory", "0"))
                cpu_total += _parse_k8s_cpu(usage.get("cpu", "0"))
            metrics.append(
                PodMetric(
                    name=meta.get("name", ""),
                    namespace=meta.get("namespace", ""),
                    cpu_millicores=cpu_total,
                    memory_bytes=mem_total,
                )
            )
        return metrics


class FakeKubeClient(KubeClient):
    """Thread-safe in-memory Kubernetes client for unit tests and local simulation."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.pods: Dict[str, PodInfo] = {}
        self.logs: Dict[str, List[str]] = {}
        self.deployments: Dict[str, DeploymentInfo] = {}
        self.nodes: Dict[str, NodeInfo] = {}
        self.network_policies: Dict[str, Dict[str, Any]] = {}
        self.incident_records: List[Dict[str, Any]] = []
        self.events: List[Dict[str, Any]] = []
        self.pod_metrics: List[PodMetric] = []
        self.deleted_pods: List[str] = []
        self.rollbacks: List[str] = []

    def add_pod(self, pod: PodInfo, logs: Optional[List[str]] = None) -> None:
        with self._lock:
            key = f"{pod.namespace}/{pod.name}"
            self.pods[key] = pod
            if logs is not None:
                self.logs[key] = list(logs)

    def add_deployment(self, dep: DeploymentInfo) -> None:
        with self._lock:
            self.deployments[f"{dep.namespace}/{dep.name}"] = dep

    def add_node(self, node: NodeInfo) -> None:
        with self._lock:
            self.nodes[node.name] = node

    def get_pod(self, namespace: str, name: str) -> Optional[PodInfo]:
        with self._lock:
            pod = self.pods.get(f"{namespace}/{name}")
            return copy.deepcopy(pod) if pod else None

    def list_pods(self, namespace: str = "") -> List[PodInfo]:
        with self._lock:
            return [
                copy.deepcopy(p)
                for p in self.pods.values()
                if not namespace or p.namespace == namespace
            ]

    def delete_pod(self, namespace: str, name: str) -> None:
        with self._lock:
            key = f"{namespace}/{name}"
            self.deleted_pods.append(key)
            self.pods.pop(key, None)

    def label_pod(self, namespace: str, name: str, labels: Dict[str, str]) -> None:
        with self._lock:
            pod = self.pods.get(f"{namespace}/{name}")
            if pod:
                pod.labels.update(labels)

    def get_pod_logs(self, namespace: str, name: str, tail_lines: int = 20) -> List[str]:
        with self._lock:
            lines = self.logs.get(f"{namespace}/{name}", [])
            return list(lines[-tail_lines:])

    def get_deployment(self, namespace: str, name: str) -> Optional[DeploymentInfo]:
        with self._lock:
            dep = self.deployments.get(f"{namespace}/{name}")
            return copy.deepcopy(dep) if dep else None

    def patch_deployment_replicas(self, namespace: str, name: str, replicas: int) -> None:
        with self._lock:
            dep = self.deployments.get(f"{namespace}/{name}")
            if dep:
                dep.replicas = replicas

    def rollback_deployment(self, namespace: str, name: str) -> int:
        with self._lock:
            key = f"{namespace}/{name}"
            dep = self.deployments.get(key)
            if not dep:
                raise RuntimeError(f"Deployment {key} not found")
            target = dep.previous_revision or max(1, dep.revision - 1)
            dep.revision = target
            self.rollbacks.append(key)
            return target

    def cordon_node(self, name: str) -> None:
        with self._lock:
            node = self.nodes.setdefault(name, NodeInfo(name=name))
            node.unschedulable = True

    def uncordon_node(self, name: str) -> None:
        with self._lock:
            node = self.nodes.setdefault(name, NodeInfo(name=name))
            node.unschedulable = False

    def list_nodes(self) -> List[NodeInfo]:
        with self._lock:
            return [copy.deepcopy(n) for n in self.nodes.values()]

    def apply_quarantine_network_policy(
        self, namespace: str, policy_name: str, pod_selector: Dict[str, str]
    ) -> None:
        with self._lock:
            self.network_policies[f"{namespace}/{policy_name}"] = {
                "namespace": namespace,
                "name": policy_name,
                "podSelector": dict(pod_selector),
                "ingress": [],
                "egress": [],
            }

    def create_incident_record(self, namespace: str, record: Dict[str, Any]) -> str:
        with self._lock:
            copied = copy.deepcopy(record)
            self.incident_records.append(copied)
            return copied.get("metadata", {}).get("name", f"incident-{len(self.incident_records)}")

    def emit_event(
        self,
        namespace: str,
        involved_kind: str,
        involved_name: str,
        reason: str,
        message: str,
        event_type: str = "Normal",
    ) -> None:
        with self._lock:
            self.events.append(
                {
                    "namespace": namespace,
                    "kind": involved_kind,
                    "name": involved_name,
                    "reason": reason,
                    "message": message,
                    "type": event_type,
                }
            )

    def list_pod_metrics(self, namespace: str = "") -> List[PodMetric]:
        with self._lock:
            return [
                copy.deepcopy(m)
                for m in self.pod_metrics
                if not namespace or m.namespace == namespace
            ]


def _pod_from_k8s(obj: Dict[str, Any]) -> PodInfo:
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {})
    status = obj.get("status", {})
    owners = meta.get("ownerReferences") or []
    owner_kind = owners[0].get("kind", "Pod") if owners else "Pod"
    owner_name = owners[0].get("name", meta.get("name", "")) if owners else meta.get("name", "")
    # Pods owned by a Deployment actually carry an ownerReference to a ReplicaSet
    # named `<deployment>-<pod-template-hash>`; strip the hash to group by Deployment.
    if owner_kind == "ReplicaSet" and "-" in owner_name:
        owner_kind = "Deployment"
        owner_name = owner_name.rsplit("-", 1)[0]

    restarts = 0
    oom = False
    phase = status.get("phase", "Unknown")
    reason = status.get("reason", "") or ""
    message = status.get("message", "") or ""
    privileged = False
    image = ""
    containers = spec.get("containers", [])
    if containers:
        image = containers[0].get("image", "")
        privileged = any((c.get("securityContext") or {}).get("privileged", False) for c in containers)

    container_statuses = status.get("containerStatuses") or []
    pod_ready = (
        phase == "Running"
        and bool(container_statuses)
        and all(bool(cs.get("ready", False)) for cs in container_statuses)
    )

    for cs in container_statuses:
        restarts += int(cs.get("restartCount", 0))
        waiting = (cs.get("state") or {}).get("waiting") or {}
        curr_term = (cs.get("state") or {}).get("terminated") or {}
        last_term = (cs.get("lastState") or {}).get("terminated") or {}
        # Only report OOMKilled when currently terminated with OOMKilled or still not ready after one;
        # ignore historical SIGKILL exitCode=137 from normal node/minikube restarts once healthy.
        if curr_term.get("reason") == "OOMKilled" or (
            not cs.get("ready", False) and last_term.get("reason") == "OOMKilled"
        ):
            oom = True
        if waiting.get("reason"):
            reason = waiting["reason"]
            if waiting.get("message") and not message:
                message = str(waiting["message"])
        elif curr_term.get("reason") and phase != "Succeeded":
            reason = reason or curr_term["reason"]
        elif oom:
            reason = reason or "OOMKilled"

    if phase == "Pending" and not reason:
        for cond in status.get("conditions") or []:
            if cond.get("type") == "PodScheduled" and cond.get("status") == "False" and cond.get("reason"):
                reason = str(cond["reason"])
                if cond.get("message") and not message:
                    message = str(cond["message"])
                break

    container_ids: List[str] = []
    for status_key in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses"):
        for cs in status.get(status_key) or []:
            raw_cid = str(cs.get("containerID") or "").strip()
            if raw_cid:
                container_ids.append(raw_cid.split("://", 1)[-1].lower())

    return PodInfo(
        name=meta.get("name", ""),
        namespace=meta.get("namespace", "default"),
        node_name=spec.get("nodeName", ""),
        phase=phase,
        ready=pod_ready,
        owner_kind=owner_kind,
        owner_name=owner_name,
        restart_count=restarts,
        oom_killed=oom,
        reason=reason,
        message=message,
        privileged=privileged,
        image=image,
        labels=dict(meta.get("labels") or {}),
        annotations=dict(meta.get("annotations") or {}),
        container_ids=container_ids,
    )


def _parse_k8s_timestamp(raw: str) -> Optional[float]:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _deployment_from_k8s(obj: Dict[str, Any], now: Optional[float] = None) -> DeploymentInfo:
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {})
    status = obj.get("status", {})
    ann = meta.get("annotations") or {}
    rev = int(ann.get("deployment.kubernetes.io/revision", "1") or 1)

    ts: Optional[float] = None
    for cond in status.get("conditions") or []:
        if cond.get("type") == "Progressing":
            ts = _parse_k8s_timestamp(cond.get("lastUpdateTime") or cond.get("lastTransitionTime") or "")
            if ts is not None:
                break
    if ts is None:
        ts = _parse_k8s_timestamp(meta.get("creationTimestamp") or "")

    ref_now = now if now is not None else time.time()
    rollout_age = max(0, int(ref_now - ts)) if ts is not None else 3600

    return DeploymentInfo(
        name=meta.get("name", ""),
        namespace=meta.get("namespace", "default"),
        replicas=int(spec.get("replicas", 1)),
        ready_replicas=int(status.get("readyReplicas", 0)),
        revision=rev,
        previous_revision=max(1, rev - 1),
        rollout_age_sec=rollout_age,
        labels=dict(meta.get("labels") or {}),
        annotations=dict(ann),
    )


def _clean_rollback_template(template: Dict[str, Any]) -> Dict[str, Any]:
    cleaned = copy.deepcopy(template)
    meta = cleaned.get("metadata")
    if isinstance(meta, dict):
        labels = meta.get("labels")
        if isinstance(labels, dict):
            labels.pop("pod-template-hash", None)
        if meta.get("creationTimestamp") is None:
            meta.pop("creationTimestamp", None)
    return cleaned


def _build_quarantine_network_policy_manifest(
    namespace: str,
    policy_name: str,
    pod_selector: Dict[str, str],
    existing: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    # Empty `ingress: []` and `egress: []` with both policyTypes creates a
    # strict deny-all network quarantine around matching pods while keeping
    # the container filesystem/process state alive for forensic inspection.
    metadata: Dict[str, Any] = {
        "name": policy_name,
        "namespace": namespace,
        "labels": {"app.kubernetes.io/managed-by": "laya-sentinel"},
    }
    if isinstance(existing, dict):
        rv = (existing.get("metadata") or {}).get("resourceVersion")
        if rv:
            metadata["resourceVersion"] = rv
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": metadata,
        "spec": {
            "podSelector": {"matchLabels": pod_selector},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [],
        },
    }


def _node_from_k8s(obj: Dict[str, Any]) -> NodeInfo:
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {})
    status = obj.get("status", {})
    ready = True
    conditions: List[str] = []

    for cond in status.get("conditions") or []:
        ctype = str(cond.get("type") or "").strip()
        cstatus = str(cond.get("status") or "").strip()
        msg = str(cond.get("message") or "").strip()
        if not ctype:
            continue
        if ctype == "Ready":
            if cstatus != "True":
                ready = False
                conditions.append(f"NotReady: {msg}" if msg else "NotReady")
        elif cstatus == "True":
            conditions.append(f"{ctype}: {msg}" if msg else ctype)

    return NodeInfo(
        name=meta.get("name", ""),
        ready=ready,
        unschedulable=bool(spec.get("unschedulable", False)),
        conditions=conditions,
    )


def _parse_k8s_memory(raw: str) -> int:
    suffixes = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "K": 1000, "M": 1000**2, "G": 1000**3}
    for suf, mult in suffixes.items():
        if raw.endswith(suf):
            return int(float(raw[: -len(suf)]) * mult)
    return int(raw) if raw.isdigit() else 0


def _parse_k8s_cpu(raw: str) -> int:
    if raw.endswith("n"):
        return int(int(raw[:-1]) / 1_000_000)
    if raw.endswith("m"):
        return int(raw[:-1])
    return int(float(raw) * 1000) if raw else 0
