"""HTTP webhook & observability server for Falco, Alertmanager, health probes, and Prometheus metrics.

Endpoints:
    POST /webhook/falco         -> runtime security alerts from the Falco DaemonSet
    POST /webhook/alertmanager  -> optional Prometheus Alertmanager v4 alerts[]
    GET  /healthz, /readyz      -> Kubernetes liveness and readiness probes
    GET  /metrics               -> Prometheus text metrics
"""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple

from sentinel.correlator import Correlator, Signal
from sentinel.executors import ExecutionResult, OpsExecutor, SecurityExecutor
from sentinel.kube_client import KubeClient
from sentinel.notifier import MetricsRegistry

MAX_WEBHOOK_BYTES = 256 * 1024


class SentinelHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer handling Falco, Alertmanager, health, and metrics."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        kube: KubeClient,
        correlator: Correlator,
        ops_executor: OpsExecutor,
        security_executor: SecurityExecutor,
        metrics: MetricsRegistry,
        quiet_logs: bool = False,
    ) -> None:
        self.kube = kube
        self.correlator = correlator
        self.ops_executor = ops_executor
        self.security_executor = security_executor
        self.metrics = metrics
        self.quiet_logs = quiet_logs
        super().__init__(server_address, SentinelRequestHandler)


class SentinelRequestHandler(BaseHTTPRequestHandler):
    server: SentinelHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        if not self.server.quiet_logs:
            super().log_message(format, *args)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, status: int, body_text: str) -> None:
        body = body_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if self.path == "/readyz":
            self._send_json(HTTPStatus.OK, {"status": "ready"})
            return
        if self.path == "/metrics":
            self._send_text(HTTPStatus.OK, self.server.metrics.render_prometheus())
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in ("/webhook/falco", "/webhook/alertmanager"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return

        data = self._read_json_body()
        if data is None:
            return

        if self.path == "/webhook/falco":
            res = self._handle_falco(data)
            self._send_json(HTTPStatus.OK, _result_to_dict(res))
            return

        results = self._handle_alertmanager(data)
        self._send_json(HTTPStatus.OK, {"processed": [_result_to_dict(r) for r in results]})

    def _read_json_body(self) -> Any:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid Content-Length"})
            return None
        if length <= 0 or length > MAX_WEBHOOK_BYTES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid body size"})
            return None
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "malformed JSON"})
            return None

    def _handle_falco(self, payload: Dict[str, Any]) -> ExecutionResult:
        fields = payload.get("output_fields") or {}
        ns = str(fields.get("k8s.ns.name") or payload.get("namespace") or "default")
        pod_name = str(fields.get("k8s.pod.name") or payload.get("pod") or "unknown-pod")
        node_name = str(fields.get("k8s.node.name") or payload.get("hostname") or "")
        image = str(fields.get("container.image.repository") or "")
        cmdline = str(fields.get("proc.cmdline") or "")

        # Enrich the Falco alert with K8s owner/labels/annotations so PolicyGate can
        # evaluate Tier-0 shields, GitOps annotations, and per-workload mode overrides.
        pod_obj = self.server.kube.get_pod(ns, pod_name) if pod_name != "unknown-pod" else None
        workload = pod_obj.owner_name if pod_obj and pod_obj.owner_name else pod_name
        workload_kind = pod_obj.owner_kind if pod_obj else "Deployment"
        labels = dict(pod_obj.labels) if pod_obj else {}
        annotations = dict(pod_obj.annotations) if pod_obj else {}
        if pod_obj and pod_obj.node_name and not node_name:
            node_name = pod_obj.node_name

        sig = Signal(
            track="security",
            namespace=ns,
            workload=workload,
            workload_kind=workload_kind,
            pod=pod_name,
            node=node_name,
            rule=str(payload.get("rule") or ""),
            priority=str(payload.get("priority") or ""),
            details=str(payload.get("output") or ""),
            raw_args=cmdline,
            image_digest=image,
            labels=labels,
            annotations=annotations,
        )
        return self.server.security_executor.handle(sig)

    def _handle_alertmanager(self, payload: Dict[str, Any]) -> List[ExecutionResult]:
        results: List[ExecutionResult] = []
        for alert in payload.get("alerts", []):
            if alert.get("status") == "resolved":
                continue
            labels = alert.get("labels") or {}
            annotations = alert.get("annotations") or {}
            ns = str(labels.get("namespace") or "default")
            pod_name = str(labels.get("pod") or "")
            workload = str(labels.get("deployment") or labels.get("workload") or pod_name or "unknown")
            node = str(labels.get("node") or "")
            pod_obj = self.server.kube.get_pod(ns, pod_name) if pod_name else None

            sig = Signal(
                track="ops",
                namespace=ns,
                workload=workload,
                pod=pod_name or workload,
                node=node or (pod_obj.node_name if pod_obj else ""),
                reason=str(labels.get("alertname") or "AlertmanagerAlert"),
                details=str(annotations.get("description") or annotations.get("summary") or ""),
                labels=dict(pod_obj.labels) if pod_obj else dict(labels),
                annotations=dict(pod_obj.annotations) if pod_obj else dict(annotations),
            )
            results.append(self.server.ops_executor.handle(sig))
        return results


def _result_to_dict(res: ExecutionResult) -> Dict[str, Any]:
    return {
        "track": res.track,
        "namespace": res.namespace,
        "workload": res.workload,
        "pod": res.pod,
        "proposed_action": res.proposed_action,
        "executed_action": res.executed_action,
        "blocked_reason": res.blocked_reason,
        "incident_name": res.incident_name,
    }
