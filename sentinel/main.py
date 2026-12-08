"""Entrypoint for the autonomous laya-k8s-sentinel controller.

Wires configuration, Kubernetes client (in-cluster or local FakeKubeClient),
LAYA client (sidecar HTTP or in-process), correlator, policy gate, dual executors,
background ClusterWatcher, and the HTTP webhook server with clean shutdown.
"""

from __future__ import annotations

import os
import signal
import sys

from sentinel.config import load_config
from sentinel.correlator import Correlator
from sentinel.executors import OpsExecutor, SecurityExecutor
from sentinel.kube_client import FakeKubeClient, InClusterKubeClient, KubeClient
from sentinel.laya_client import LayaClient
from sentinel.notifier import MetricsRegistry, Notifier
from sentinel.policy_gate import PolicyGate
from sentinel.server import SentinelHTTPServer
from sentinel.watcher import ClusterWatcher


def build_runtime() -> tuple[SentinelHTTPServer, ClusterWatcher]:
    cfg = load_config()
    kube: KubeClient
    if cfg.in_cluster:
        try:
            kube = InClusterKubeClient()
        except RuntimeError as exc:
            print(f"[sentinel] In-cluster K8s API unavailable ({exc}); using FakeKubeClient", file=sys.stderr)
            kube = FakeKubeClient()
    else:
        kube = FakeKubeClient()

    laya = LayaClient(mode=cfg.laya_mode, base_url=cfg.laya_url, timeout_sec=cfg.laya_timeout_sec)
    correlator = Correlator()
    gate = PolicyGate(cfg)
    metrics = MetricsRegistry()
    notifier = Notifier(
        webhook_url=cfg.webhook_url,
        metrics=metrics,
        webhook_format=cfg.webhook_format,
        min_severity=cfg.min_alert_severity,
        telegram_chat_id=cfg.telegram_chat_id,
        cluster_name=cfg.cluster_name,
    )
    ops_exec = OpsExecutor(cfg, kube, laya, correlator, gate, notifier)
    sec_exec = SecurityExecutor(cfg, kube, laya, correlator, gate, notifier)
    watcher = ClusterWatcher(cfg, kube, correlator, gate, ops_exec, sec_exec)
    http_server = SentinelHTTPServer(
        (cfg.listen_host, cfg.listen_port),
        kube=kube,
        correlator=correlator,
        ops_executor=ops_exec,
        security_executor=sec_exec,
        metrics=metrics,
        quiet_logs=os.getenv("SENTINEL_QUIET_LOGS", "false").lower() == "true",
    )
    return http_server, watcher


def main() -> None:
    server, watcher = build_runtime()
    host, port = server.server_address

    def _shutdown(_signum: int, _frame: object) -> None:
        # Stop the background watcher first, then exit serve_forever() on SIGINT/SIGTERM.
        watcher.stop()
        server.shutdown()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    watcher.start()
    print(f"[sentinel] controller listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    finally:
        watcher.stop()
        server.server_close()


if __name__ == "__main__":
    main()
