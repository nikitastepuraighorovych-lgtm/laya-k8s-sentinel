"""Unit tests for the PolicyGate safety guardrails."""

from __future__ import annotations

import unittest

from sentinel.config import SentinelConfig
from sentinel.correlator import Signal
from sentinel.policy_gate import PolicyGate


class TestPolicyGate(unittest.TestCase):
    def _signal(self, **kwargs) -> Signal:
        defaults = dict(
            track="security",
            namespace="payments",
            workload="checkout",
            pod="checkout-abc",
        )
        defaults.update(kwargs)
        return Signal(**defaults)

    def test_alert_only_mode_blocks_all_mutations(self) -> None:
        gate = PolicyGate(SentinelConfig(mode="alert-only"))
        res = gate.evaluate_security(self._signal(), "network_quarantine", 0.96, 0.96)
        self.assertFalse(res.allowed)
        self.assertEqual(res.effective_action, "alert_only")

    def test_guarded_mode_allows_tier1_but_blocks_cordon_and_quarantine_workload(self) -> None:
        gate = PolicyGate(SentinelConfig(mode="guarded"))
        res_pod = gate.evaluate_security(self._signal(), "network_quarantine", 0.95, 0.95)
        self.assertTrue(res_pod.allowed)

        res_cordon = gate.evaluate_security(self._signal(), "cordon_node", 0.97, 0.97)
        self.assertFalse(res_cordon.allowed)
        self.assertEqual(res_cordon.effective_action, "alert_only")

    def test_protected_namespace_and_tier0_asset_shield(self) -> None:
        gate = PolicyGate(SentinelConfig(mode="autonomous"))
        kube_sys_sig = self._signal(namespace="kube-system", workload="coredns", pod="coredns-1")
        res = gate.evaluate_security(kube_sys_sig, "network_quarantine", 0.99, 0.99)
        self.assertFalse(res.allowed)
        self.assertIn("Tier-0", res.reason)

        crit_sig = self._signal(labels={"sentinel.laya.io/critical": "true"})
        res2 = gate.evaluate_security(crit_sig, "quarantine_workload", 0.99, 0.99)
        self.assertFalse(res2.allowed)

    def test_gitops_blocks_spec_mutations_allows_runtime_containment(self) -> None:
        gate = PolicyGate(SentinelConfig(mode="autonomous"))
        argo_sig = self._signal(
            track="ops",
            annotations={"argocd.argoproj.io/tracking-id": "app:apps/Deployment:payments/checkout"},
        )
        res_rollback = gate.evaluate_ops(argo_sig, "rollback_revision", 0.95, 0.95)
        self.assertFalse(res_rollback.allowed)
        self.assertIn("GitOps", res_rollback.reason)

        res_quarantine = gate.evaluate_security(argo_sig, "network_quarantine", 0.95, 0.95)
        self.assertTrue(res_quarantine.allowed)

    def test_global_circuit_breaker_trips_on_widespread_degradation(self) -> None:
        gate = PolicyGate(SentinelConfig(mode="autonomous", global_circuit_breaker_ratio=0.15))
        gate.update_total_workloads(10)
        gate.record_failure("ns1", "app1", now=100.0)
        gate.record_failure("ns2", "app2", now=101.0)
        self.assertFalse(gate.is_circuit_open(now=102.0))

        # 3/10 = 0.30 > 0.15 -> trips breaker
        gate.record_failure("ns3", "app3", now=103.0)
        self.assertTrue(gate.is_circuit_open(now=104.0))

        res = gate.evaluate_ops(self._signal(track="ops"), "restart_pod", 0.95, 0.95, now=104.0)
        self.assertFalse(res.allowed)
        self.assertIn("circuit breaker", res.reason)

    def test_per_workload_cooldown_enforced(self) -> None:
        gate = PolicyGate(SentinelConfig(mode="autonomous", cooldown_seconds=300))
        sig = self._signal(track="ops")
        res1 = gate.evaluate_ops(sig, "restart_pod", 0.95, 0.95, now=1000.0)
        self.assertTrue(res1.allowed)
        gate.record_action("ops", sig.namespace, sig.workload, now=1000.0)

        res2 = gate.evaluate_ops(sig, "restart_pod", 0.95, 0.95, now=1050.0)
        self.assertFalse(res2.allowed)
        self.assertIn("cooldown", res2.reason)

    def test_low_confidence_blocked(self) -> None:
        gate = PolicyGate(SentinelConfig(mode="autonomous", min_ops_confidence=0.85))
        res = gate.evaluate_ops(self._signal(track="ops"), "restart_pod", 0.70, 0.92)
        self.assertFalse(res.allowed)
        self.assertIn("confidence", res.reason)


if __name__ == "__main__":
    unittest.main()
