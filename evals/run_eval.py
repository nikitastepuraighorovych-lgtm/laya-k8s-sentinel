#!/usr/bin/env python3
"""Run synthetic Ops/Security classification evals and end-to-end policy/executor scenarios."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from laya_engine.backends import DecisionBackend, create_backend  # noqa: E402
from sentinel.config import SentinelConfig  # noqa: E402
from sentinel.correlator import Correlator, Signal  # noqa: E402
from sentinel.executors import OpsExecutor, SecurityExecutor  # noqa: E402
from sentinel.kube_client import DeploymentInfo, FakeKubeClient, NodeInfo, PodInfo  # noqa: E402
from sentinel.laya_client import LayaClient  # noqa: E402
from sentinel.notifier import Notifier  # noqa: E402
from sentinel.policy_gate import PolicyGate  # noqa: E402


def run_classification_evals(backend: DecisionBackend) -> tuple[int, int]:
    fixtures_path = Path(__file__).resolve().parent / "incidents.json"
    cases = json.loads(fixtures_path.read_text(encoding="utf-8"))
    client = LayaClient(mode="inprocess", backend=backend)

    print("=== 1. LAYA Classification Evals ===")
    passed = 0
    class_passed = 0
    for case in cases:
        sig = Signal(**case["signal"])
        digest = Correlator.build_sanitized_digest(sig)
        if case["track"] == "ops":
            dec = client.decide_ops(digest)
            got_class = dec.root_cause
            got_action = dec.recommended_action
            class_prob = dec.root_cause_prob
            safety_prob = dec.auto_safe_prob
            sev = dec.severity
        else:
            dec = client.decide_security(digest)
            got_class = dec.threat_class
            got_action = dec.containment_action
            class_prob = dec.threat_prob
            safety_prob = dec.is_true_positive_prob
            sev = dec.severity

        class_ok = got_class == case["expected_class"]
        if class_ok:
            class_passed += 1
        ok = class_ok and got_action == case["expected_action"]
        status = "PASS" if ok else "FAIL"
        print(
            f"[{status}] {case['id']}: class={got_class} (exp={case['expected_class']}, p={class_prob:.2f}), "
            f"action={got_action} (exp={case['expected_action']}), gate_p={safety_prob:.2f}, sev={sev}"
        )
        if ok:
            passed += 1

    print(f"Classification summary: {passed}/{len(cases)} full, {class_passed}/{len(cases)} class (backend={backend.name})\n")
    return passed, len(cases)


def _check_assertions(
    case: Dict[str, Any],
    kube: FakeKubeClient,
    gate: PolicyGate,
    notifier: Notifier,
    sig: Signal,
) -> List[str]:
    errors: List[str] = []
    checks = case.get("assertions", {})

    if "network_policies_count" in checks:
        got = len(kube.network_policies)
        exp = checks["network_policies_count"]
        if got != exp:
            errors.append(f"network_policies_count={got} (exp={exp})")

    if "incident_records_count" in checks:
        got = len(kube.incident_records)
        exp = checks["incident_records_count"]
        if got != exp:
            errors.append(f"incident_records_count={got} (exp={exp})")

    if "pod_quarantined_label" in checks:
        pod = kube.pods.get(f"{sig.namespace}/{sig.pod}")
        got = pod.labels.get("sentinel.laya.io/quarantined") if pod else None
        exp = checks["pod_quarantined_label"]
        if got != exp:
            errors.append(f"pod_quarantined_label={got} (exp={exp})")

    if "deleted_pods" in checks:
        exp = checks["deleted_pods"]
        if kube.deleted_pods != exp:
            errors.append(f"deleted_pods={kube.deleted_pods} (exp={exp})")

    if checks.get("forensic_logs_non_empty"):
        logs = kube.incident_records[-1]["spec"]["forensicLogs"] if kube.incident_records else []
        if not logs:
            errors.append("forensicLogs empty (expected captured logs)")

    if "deployment_revision" in checks:
        key = checks["deployment_revision"]["key"]
        exp = checks["deployment_revision"]["value"]
        got = kube.deployments[key].revision
        if got != exp:
            errors.append(f"deployment[{key}].revision={got} (exp={exp})")

    if "deployment_replicas" in checks:
        key = checks["deployment_replicas"]["key"]
        exp = checks["deployment_replicas"]["value"]
        got = kube.deployments[key].replicas
        if got != exp:
            errors.append(f"deployment[{key}].replicas={got} (exp={exp})")

    if "node_unschedulable" in checks:
        key = checks["node_unschedulable"]["key"]
        exp = checks["node_unschedulable"]["value"]
        got = kube.nodes[key].unschedulable
        if got != exp:
            errors.append(f"node[{key}].unschedulable={got} (exp={exp})")

    if "alerts_sent_min" in checks:
        exp = checks["alerts_sent_min"]
        if len(notifier.sent_alerts) < exp:
            errors.append(f"alerts_sent={len(notifier.sent_alerts)} (exp>={exp})")

    if "circuit_breaker_open" in checks:
        exp = checks["circuit_breaker_open"]
        got = gate.is_circuit_open(now=1000.0)
        if got != exp:
            errors.append(f"circuit_breaker_open={got} (exp={exp})")

    return errors


def run_policy_scenarios(backend: DecisionBackend) -> tuple[int, int]:
    scenarios_path = Path(__file__).resolve().parent / "policy_scenarios.json"
    scenarios = json.loads(scenarios_path.read_text(encoding="utf-8"))

    print("=== 2. End-to-End PolicyGate & Executor Scenarios ===")
    passed = 0
    for case in scenarios:
        cfg_kwargs = {"in_cluster": False, "laya_mode": "inprocess", **case.get("config", {})}
        cfg = SentinelConfig(**cfg_kwargs)
        kube = FakeKubeClient()

        for dep in case.get("deployments", []):
            kube.add_deployment(DeploymentInfo(**dep))
        for node in case.get("nodes", []):
            kube.add_node(NodeInfo(**node))
        for pod in case.get("pods", []):
            pod_data = dict(pod)
            logs = pod_data.pop("logs", None)
            kube.add_pod(PodInfo(**pod_data), logs=logs)

        laya = LayaClient(mode="inprocess", backend=backend)
        correlator = Correlator()
        gate = PolicyGate(cfg)
        if "total_workloads" in case:
            gate.update_total_workloads(case["total_workloads"])
        for idx, (ns, wl) in enumerate(case.get("pre_failures", [])):
            gate.record_failure(ns, wl, now=990.0 + idx)

        notifier = Notifier()
        ops_exec = OpsExecutor(cfg, kube, laya, correlator, gate, notifier)
        sec_exec = SecurityExecutor(cfg, kube, laya, correlator, gate, notifier)

        sig = Signal(**case["signal"])
        repeat = int(case.get("repeat", 1))
        result = None
        for step in range(repeat):
            ts = 1000.0 + (step * 10.0)
            result = ops_exec.handle(sig, now=ts) if case["track"] == "ops" else sec_exec.handle(sig, now=ts)

        assert result is not None
        errors = _check_assertions(case, kube, gate, notifier, sig)
        if result.executed_action != case["expected_executed_action"]:
            errors.insert(
                0,
                f"executed_action={result.executed_action} (exp={case['expected_executed_action']})",
            )

        ok = len(errors) == 0
        status = "PASS" if ok else "FAIL"
        detail = "; ".join(errors) if errors else f"executed_action={result.executed_action}"
        print(f"[{status}] {case['id']}: {detail}")
        if ok:
            passed += 1

    print(f"Policy scenario summary: {passed}/{len(scenarios)} passed\n")
    return passed, len(scenarios)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run local synthetic evaluation suites.")
    parser.add_argument(
        "--only",
        choices=("classification", "policy"),
        default=None,
        help="Run only one eval suite instead of both.",
    )
    parser.add_argument(
        "--backend",
        choices=("heuristic", "laya", "onnx"),
        default=None,
        help="Override LAYA_BACKEND (default: env LAYA_BACKEND or heuristic).",
    )
    args = parser.parse_args()

    backend = create_backend(args.backend)
    total_passed = 0
    total_cases = 0

    if args.only in (None, "classification"):
        p, t = run_classification_evals(backend)
        total_passed += p
        total_cases += t

    if args.only in (None, "policy"):
        p, t = run_policy_scenarios(backend)
        total_passed += p
        total_cases += t

    print(f"Overall: {total_passed}/{total_cases} checks passed")
    return 0 if total_passed == total_cases else 1


if __name__ == "__main__":
    raise SystemExit(main())
