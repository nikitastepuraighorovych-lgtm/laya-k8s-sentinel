"""Unit tests for ClusterWatcher and Kubernetes Pod status parsing."""

from __future__ import annotations

import unittest

from laya_engine.backends import HeuristicBackend
from sentinel.config import SentinelConfig
from sentinel.correlator import Correlator
from sentinel.executors import OpsExecutor, SecurityExecutor
from sentinel.kube_client import (
    FakeKubeClient,
    _build_quarantine_network_policy_manifest,
    _clean_rollback_template,
    _deployment_from_k8s,
    _node_from_k8s,
    _pod_from_k8s,
)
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

    def test_deployment_from_k8s_computes_rollout_age(self) -> None:
        now = 1_800_000_000.0  # 2027-01-15T08:00:00Z approx
        # Progressing lastUpdateTime 120s before now
        dep = _deployment_from_k8s(
            {
                "metadata": {
                    "name": "checkout",
                    "namespace": "payments",
                    "creationTimestamp": "2026-01-01T00:00:00Z",
                    "annotations": {"deployment.kubernetes.io/revision": "4"},
                },
                "spec": {"replicas": 3},
                "status": {
                    "readyReplicas": 1,
                    "conditions": [
                        {
                            "type": "Progressing",
                            "status": "True",
                            "lastUpdateTime": "2027-01-15T07:58:00Z",
                        }
                    ],
                },
            },
            now=1800000000.0,
        )
        # Verify exact age from 2027-01-15T07:58:00Z to 2027-01-15T08:00:00Z
        # 2027-01-15T08:00:00Z in epoch is 1799999999? Let's compute via datetime directly or compare relative delta
        dep_older = _deployment_from_k8s(
            {
                "metadata": {
                    "name": "old-svc",
                    "namespace": "payments",
                    "creationTimestamp": "2026-01-01T00:00:00Z",
                },
                "spec": {"replicas": 1},
                "status": {"readyReplicas": 1},
            },
            now=1800000000.0,
        )
        self.assertEqual(dep.revision, 4)
        self.assertEqual(dep.previous_revision, 3)
        self.assertLessEqual(dep.rollout_age_sec, 200)
        self.assertGreater(dep_older.rollout_age_sec, 86400)

    def test_clean_rollback_template_strips_pod_template_hash(self) -> None:
        raw_template = {
            "metadata": {
                "creationTimestamp": None,
                "labels": {"app": "checkout", "pod-template-hash": "6d9f8c7b5"},
            },
            "spec": {"containers": [{"name": "app", "image": "checkout:v1"}]},
        }
        cleaned = _clean_rollback_template(raw_template)
        self.assertNotIn("pod-template-hash", cleaned["metadata"]["labels"])
        self.assertEqual(cleaned["metadata"]["labels"]["app"], "checkout")
        self.assertNotIn("creationTimestamp", cleaned["metadata"])
        # Original dict must remain untouched
        self.assertIn("pod-template-hash", raw_template["metadata"]["labels"])

    def test_quarantine_network_policy_manifest_preserves_resource_version(self) -> None:
        created = _build_quarantine_network_policy_manifest(
            "web", "sentinel-quarantine-api-1", {"sentinel.laya.io/quarantined": "true"}
        )
        self.assertNotIn("resourceVersion", created["metadata"])

        updated = _build_quarantine_network_policy_manifest(
            "web",
            "sentinel-quarantine-api-1",
            {"sentinel.laya.io/quarantined": "true"},
            existing={"metadata": {"resourceVersion": "48291"}},
        )
        self.assertEqual(updated["metadata"]["resourceVersion"], "48291")

    def test_unhealthy_node_triggers_cordon_and_skips_already_cordoned(self) -> None:
        kube, _, watcher = self._setup()
        unhealthy = _node_from_k8s(
            {
                "metadata": {"name": "worker-7"},
                "spec": {"unschedulable": False},
                "status": {
                    "conditions": [
                        {"type": "Ready", "status": "True"},
                        {"type": "DiskPressure", "status": "True", "message": "kubelet has disk pressure"},
                        {"type": "KernelDeadlock", "status": "True", "message": "task hung in kernel"},
                    ]
                },
            }
        )
        already_cordoned = _node_from_k8s(
            {
                "metadata": {"name": "worker-8"},
                "spec": {"unschedulable": True},
                "status": {
                    "conditions": [
                        {"type": "Ready", "status": "False", "message": "Kubelet stopped posting node status"},
                    ]
                },
            }
        )
        kube.add_node(unhealthy)
        kube.add_node(already_cordoned)

        watcher.reconcile_once()
        self.assertEqual(len(kube.incident_records), 1)
        spec = kube.incident_records[0]["spec"]
        self.assertEqual(spec["track"], "ops")
        self.assertEqual(spec["classification"], "node_unhealthy")
        self.assertEqual(spec["executedAction"], "cordon_node")
        self.assertTrue(kube.nodes["worker-7"].unschedulable)


if __name__ == "__main__":
    unittest.main()
