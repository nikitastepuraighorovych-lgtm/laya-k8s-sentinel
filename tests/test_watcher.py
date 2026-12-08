"""Unit tests for ClusterWatcher and Kubernetes Pod status parsing."""

from __future__ import annotations

import unittest

from laya_engine.backends import HeuristicBackend
from sentinel.config import SentinelConfig
from sentinel.correlator import Correlator
from sentinel.executors import OpsExecutor, SecurityExecutor
from sentinel.kube_client import FakeKubeClient, _pod_from_k8s
from sentinel.laya_client import LayaClient
from sentinel.notifier import Notifier
from sentinel.policy_gate import PolicyGate
from sentinel.watcher import ClusterWatcher


class TestWatcherAndPodParsing(unittest.TestCase):
    def _setup(self):
        cfg = SentinelConfig(in_cluster=False, laya_mode="inprocess")
        kube = FakeKubeClient()
        laya = LayaClient(mode="inprocess", backend=HeuristicBackend())
        corr = Correlator()
        gate = PolicyGate(cfg)
        notifier = Notifier()
        ops = OpsExecutor(cfg, kube, laya, corr, gate, notifier)
        sec = SecurityExecutor(cfg, kube, laya, corr, gate, notifier)
        watcher = ClusterWatcher(cfg, kube, corr, gate, ops, sec)
        return kube, gate, watcher

    def test_healthy_restarted_pods_do_not_trip_circuit_breaker(self) -> None:
        kube, gate, watcher = self._setup()
        for idx, name in enumerate(["etcd-minikube", "kube-apiserver-minikube", "coredns-1", "storage-provisioner", "ingress-nginx-1"]):
            pod = _pod_from_k8s(
                {
                    "metadata": {"name": name, "namespace": "kube-system"},
                    "spec": {"containers": [{"name": "main", "image": "k8s.gcr.io/core:v1"}]},
                    "status": {
                        "phase": "Running",
                        "containerStatuses": [
                            {
                                "name": "main",
                                "ready": True,
                                "restartCount": 5 + idx,
                                "state": {"running": {"startedAt": "2026-12-08T18:00:00Z"}},
                                "lastState": {"terminated": {"exitCode": 137, "reason": "Error"}},
                            }
                        ],
                    },
                }
            )
            self.assertTrue(pod.ready)
            self.assertFalse(pod.oom_killed)
            kube.add_pod(pod)

        watcher.reconcile_once()
        self.assertEqual(len(kube.incident_records), 0)
        self.assertFalse(gate.is_circuit_open())

    def test_succeeded_job_pods_are_ignored(self) -> None:
        kube, gate, watcher = self._setup()
        job_pod = _pod_from_k8s(
            {
                "metadata": {"name": "ingress-admission-create-abc", "namespace": "ingress-nginx"},
                "spec": {"containers": [{"name": "create", "image": "ingress-certgen:v1"}]},
                "status": {
                    "phase": "Succeeded",
                    "containerStatuses": [
                        {
                            "name": "create",
                            "ready": False,
                            "restartCount": 4,
                            "state": {"terminated": {"exitCode": 0, "reason": "Completed"}},
                            "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}},
                        }
                    ],
                },
            }
        )
        kube.add_pod(job_pod)

        watcher.reconcile_once()
        self.assertEqual(len(kube.incident_records), 0)
        self.assertFalse(gate.is_circuit_open())

    def test_actively_failing_oom_pod_triggers_ops_executor(self) -> None:
        kube, _, watcher = self._setup()
        failing_pod = _pod_from_k8s(
            {
                "metadata": {
                    "name": "indexer-0",
                    "namespace": "search",
                    "ownerReferences": [{"kind": "StatefulSet", "name": "indexer"}],
                },
                "spec": {"containers": [{"name": "indexer", "image": "search/indexer:1.2"}]},
                "status": {
                    "phase": "Running",
                    "containerStatuses": [
                        {
                            "name": "indexer",
                            "ready": False,
                            "restartCount": 4,
                            "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                            "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}},
                        }
                    ],
                },
            }
        )
        self.assertFalse(failing_pod.ready)
        self.assertTrue(failing_pod.oom_killed)
        self.assertEqual(failing_pod.reason, "CrashLoopBackOff")
        kube.add_pod(failing_pod)

        watcher.reconcile_once()
        self.assertEqual(len(kube.incident_records), 1)
        self.assertEqual(kube.incident_records[0]["spec"]["track"], "ops")
        self.assertEqual(kube.incident_records[0]["spec"]["executedAction"], "restart_pod")

    def test_pending_unschedulable_pod_triggers_scheduling_failure_alert(self) -> None:
        kube, _, watcher = self._setup()
        pending_pod = _pod_from_k8s(
            {
                "metadata": {
                    "name": "trainer-5f9c",
                    "namespace": "ml",
                    "ownerReferences": [{"kind": "ReplicaSet", "name": "trainer-abc"}],
                },
                "spec": {"containers": [{"name": "trainer", "image": "ml/trainer:1.0"}]},
                "status": {
                    "phase": "Pending",
                    "conditions": [
                        {
                            "type": "PodScheduled",
                            "status": "False",
                            "reason": "Unschedulable",
                            "message": "0/3 nodes are available: 3 Insufficient cpu.",
                        }
                    ],
                },
            }
        )
        self.assertEqual(pending_pod.reason, "Unschedulable")
        self.assertIn("Insufficient cpu", pending_pod.message)
        kube.add_pod(pending_pod)

        watcher.reconcile_once()
        self.assertEqual(len(kube.incident_records), 1)
        spec = kube.incident_records[0]["spec"]
        self.assertEqual(spec["track"], "ops")
        self.assertEqual(spec["classification"], "scheduling_failure")
        self.assertEqual(spec["executedAction"], "alert_only")


if __name__ == "__main__":
    unittest.main()
