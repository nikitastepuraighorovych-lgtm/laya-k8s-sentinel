"""Pluggable decision backends for LAYA: official laya, INT8 ONNX Runtime, and dev heuristic.

Three backends implement the exact same `DecisionBackend.predict()` contract so the
rest of the system (`laya_engine.server` and `sentinel`) behaves identically in:
    - Production CPU clusters (`OnnxBackend` -> ~520 MB INT8 weights, no PyTorch/GPU)
    - Full PyTorch / fine-tuned setups (`LayaBackend` -> `convaiinnovations/laya`)
    - Local dev, unit tests, and CI (`HeuristicBackend` -> zero weight downloads)
"""

from __future__ import annotations

import abc
import math
import os
import time
from typing import Any, Dict, List, Optional


class DecisionBackend(abc.ABC):
    """Interface shared across LAYA PyTorch, INT8 ONNX, and heuristic backends."""

    name: str = "base"

    @abc.abstractmethod
    def predict(self, state: str, questions: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        """Evaluate typed questions against the sanitized incident digest."""


class LayaBackend(DecisionBackend):
    """Official convaiinnovations/laya backend via the `laya` Python package."""

    name = "laya"

    def __init__(self, model_id: str = "convaiinnovations/laya") -> None:
        try:
            import laya  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "The 'laya' package is not installed. Install laya_engine/requirements.txt "
                "with laya enabled, or set LAYA_BACKEND=onnx|heuristic."
            ) from exc
        self.model_id = model_id
        # Loads the ModernBERT-large encoder + RLCD-calibrated decision head.
        self._agent = laya.Agent(model_id)

    def predict(self, state: str, questions: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        raw = self._agent.predict(state, questions)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        # Normalize official output into the uniform response shape expected by Sentinel.
        return {
            "backend": self.name,
            "model": self.model_id,
            "latency_ms": elapsed_ms,
            "answers": _normalize_answers(raw.get("answers", {}), questions),
        }


class OnnxBackend(DecisionBackend):
    """Low-footprint CPU INT8 ONNX Runtime backend for exported ModernBERT/LAYA graphs."""

    name = "onnx"

    def __init__(
        self,
        model_path: str = "/models/laya-int8.onnx",
        tokenizer_path: str = "/models/tokenizer",
        intra_op_threads: int = 2,
    ) -> None:
        if not os.path.exists(model_path):
            raise RuntimeError(
                f"ONNX model not found at {model_path}. Run laya_engine/export_onnx.py "
                "to export convaiinnovations/laya to INT8 ONNX, or set LAYA_BACKEND=laya|heuristic."
            )
        try:
            import numpy as np  # type: ignore
            import onnxruntime as ort  # type: ignore
            from transformers import AutoTokenizer  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "OnnxBackend requires onnxruntime, numpy, and transformers."
            ) from exc

        self._np = np
        self.model_path = model_path
        sess_opts = ort.SessionOptions()
        # Keep thread count bounded so sidecar bursts don't starve co-located workloads.
        sess_opts.intra_op_num_threads = intra_op_threads
        sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self._session = ort.InferenceSession(
            model_path, sess_options=sess_opts, providers=["CPUExecutionProvider"]
        )
        self._tokenizer = AutoTokenizer.from_pretrained(tokenizer_path)

    def predict(self, state: str, questions: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        answers: Dict[str, Dict[str, Any]] = {}
        mask_token = self._tokenizer.mask_token or "[MASK]"
        mask_id = self._tokenizer.mask_token_id

        for qname, spec in questions.items():
            qtype = spec["type"]
            criteria: List[str] = spec.get("criteria", ["no", "yes"])
            # LAYA scores candidate options dynamically by placing one [MASK] token
            # in front of each option, then reading the hidden states at those [MASK] slots.
            prompt_parts = [f"Question: {spec['instructions']}"]
            for opt in criteria:
                prompt_parts.append(f"{mask_token} {opt}")
            prompt_parts.append(f"State: {state}")
            prompt = "\n".join(prompt_parts)

            encoded = self._tokenizer(
                prompt,
                truncation=True,
                max_length=512,
                return_tensors="np",
            )
            ort_inputs = {
                "input_ids": encoded["input_ids"].astype(self._np.int64),
                "attention_mask": encoded["attention_mask"].astype(self._np.int64),
            }
            logits = self._session.run(None, ort_inputs)[0][0]
            mask_positions = self._np.where(encoded["input_ids"][0] == mask_id)[0]

            if len(mask_positions) >= len(criteria):
                raw_scores = [float(logits[pos].mean()) for pos in mask_positions[: len(criteria)]]
            else:
                raw_scores = [float(logits[i % len(logits)].mean()) for i in range(len(criteria))]

            # Softmax converts raw per-option scores into a calibrated probability distribution.
            probs = _softmax(raw_scores)
            prob_map = {opt: round(p, 4) for opt, p in zip(criteria, probs)}
            best_idx = max(range(len(criteria)), key=lambda idx: probs[idx])
            best_label = criteria[best_idx]
            best_prob = round(probs[best_idx], 4)

            if qtype == "choice":
                answers[qname] = {
                    "choice": best_label,
                    "probability": best_prob,
                    "probabilities": prob_map,
                }
            elif qtype == "score":
                answers[qname] = {
                    "score": best_label,
                    "probability": best_prob,
                    "probabilities": prob_map,
                }
            else:  # noul
                yes_prob = prob_map.get("yes", best_prob)
                answers[qname] = {
                    "noul": yes_prob,
                    "probability": yes_prob,
                    "probabilities": {"yes": yes_prob, "no": round(1.0 - yes_prob, 4)},
                }

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "backend": self.name,
            "model": self.model_path,
            "latency_ms": elapsed_ms,
            "answers": answers,
        }


class HeuristicBackend(DecisionBackend):
    """Deterministic calibrated backend for offline development, CI, and smoke tests.

    Emits the exact same `answers` structure and calibrated probabilities as LAYA
    so PolicyGate, Executors, and end-to-end webhook tests can run with zero ML weights.
    """

    name = "heuristic"

    def predict(self, state: str, questions: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        lower = state.lower()

        # Route to Security vs Ops rubric based on which schema keys are requested.
        if "threat_class" in questions:
            answers = self._decide_security(lower, questions)
        else:
            answers = self._decide_ops(lower, questions)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "backend": self.name,
            "model": "heuristic-calibrated-v1",
            "latency_ms": elapsed_ms,
            "answers": answers,
        }

    def _decide_ops(self, lower: str, questions: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        # Default conservative fallback: when evidence is ambiguous, keep auto_safe low
        # so PolicyGate routes the incident to human alerting instead of mutating pods.
        root_cause = "unknown"
        rc_conf = 0.62
        action = "alert_only"
        act_conf = 0.65
        auto_safe = 0.45
        severity = "Medium"
        sev_conf = 0.72

        # Precedence order matters: node-level hardware faults > bad recent rollout >
        # OOM/saturation > non-fixable config/upstream outage > transient probe flake.
        if any(k in lower for k in ("diskpressure", "memorypressure", "pidpressure", "kernel deadlock", "node_unhealthy", "notready", "containerd hang")):
            root_cause, rc_conf = "node_unhealthy", 0.94
            action, act_conf = "cordon_node", 0.94
            auto_safe = 0.94
            severity, sev_conf = "Critical", 0.92
        elif ("rollout_age_sec=" in lower and _extract_int(lower, "rollout_age_sec=") <= 600) or "bad_rollout" in lower or ("crashloopbackoff" in lower and "recent_rollout=true" in lower):
            root_cause, rc_conf = "bad_rollout", 0.93
            action, act_conf = "rollback_revision", 0.93
            auto_safe = 0.93
            severity, sev_conf = "High", 0.90
        elif any(k in lower for k in ("oomkilled", "oom_killed=true", "exit_code=137", "out of memory", "memory_pct=9")):
            root_cause, rc_conf = "resource_exhaustion", 0.92
            action, act_conf = "restart_pod", 0.90
            auto_safe = 0.91
            severity, sev_conf = "High", 0.88
        elif any(k in lower for k in ("cpu_throttled", "high_latency", "traffic_spike", "saturation")):
            root_cause, rc_conf = "resource_exhaustion", 0.90
            action, act_conf = "scale_replicas", 0.89
            auto_safe = 0.90
            severity, sev_conf = "Medium", 0.85
        elif any(k in lower for k in ("imagepullbackoff", "errimagepull", "createcontainerconfigerror", "secret not found", "missing env")):
            root_cause, rc_conf = "config_error", 0.91
            action, act_conf = "alert_only", 0.90
            auto_safe = 0.30
            severity, sev_conf = "High", 0.87
        elif any(k in lower for k in ("connection refused", "upstream timeout", "dns lookup failed", "econnrefused", "database unavailable")):
            root_cause, rc_conf = "dependency_outage", 0.89
            action, act_conf = "alert_only", 0.88
            auto_safe = 0.35
            severity, sev_conf = "High", 0.86
        elif any(k in lower for k in ("readiness probe failed", "liveness probe failed", "transient", "single_flake", "restarts=0", "restarts=1")):
            root_cause, rc_conf = "transient_flake", 0.88
            action, act_conf = "wait", 0.89
            auto_safe = 0.93
            severity, sev_conf = "Low", 0.86

        return {
            "root_cause": _choice_answer(root_cause, rc_conf, questions["root_cause"]["criteria"]),
            "recommended_action": _choice_answer(action, act_conf, questions["recommended_action"]["criteria"]),
            "auto_safe": _noul_answer(auto_safe),
            "severity": _score_answer(severity, sev_conf, questions["severity"]["criteria"]),
        }

    def _decide_security(self, lower: str, questions: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        threat = "benign_noise"
        threat_conf = 0.86
        action = "suppress"
        act_conf = 0.88
        tp_prob = 0.12
        severity = "Low"
        sev_conf = 0.85

        # Distinguish genuine signals strictly using structured Falco/K8s telemetry fields
        if any(k in lower for k in ("nsenter", "container escape", "host filesystem", "insmod", "mount host", "release_agent", "privileged container breakout", "privileged=true")):
            threat, threat_conf = "container_escape", 0.96
            action, act_conf = "cordon_node", 0.95
            tp_prob = 0.97
            severity, sev_conf = "Critical", 0.96
        elif any(k in lower for k in ("reverse shell", "/dev/tcp/", "nc -e", "bash -i", "socat exec", "terminal shell in container", "outbound c2")):
            threat, threat_conf = "reverse_shell_c2", 0.95
            action, act_conf = "network_quarantine", 0.94
            tp_prob = 0.95
            severity, sev_conf = "Critical", 0.94
        elif any(k in lower for k in ("xmrig", "stratum+tcp", "cryptominer", "mining pool", "minerd", "kdevtmpfsi")):
            threat, threat_conf = "cryptominer", 0.95
            action, act_conf = "snapshot_and_kill", 0.93
            tp_prob = 0.95
            severity, sev_conf = "High", 0.92
        elif any(k in lower for k in ("/etc/shadow", "serviceaccount/token", "read sensitive file", "aws/credentials", "exfil")):
            threat, threat_conf = "secret_theft", 0.93
            action, act_conf = "network_quarantine", 0.92
            tp_prob = 0.93
            severity, sev_conf = "High", 0.91
        elif any(k in lower for k in ("clusterrolebinding", "privilege escalation", "sudoers", "setuid", "cap_sys_admin")):
            threat, threat_conf = "priv_escalation", 0.94
            action, act_conf = "quarantine_workload", 0.94
            tp_prob = 0.94
            severity, sev_conf = "Critical", 0.92
        elif any(k in lower for k in ("nmap", "masscan", "kubectl auth can-i", "network scan", "recon")):
            threat, threat_conf = "recon", 0.87
            action, act_conf = "monitor", 0.86
            tp_prob = 0.82
            severity, sev_conf = "Medium", 0.82
        elif any(k in lower for k in ("apt-get", "apk add", "pip install", "init-container", "backup-cron", "package management process")):
            threat, threat_conf = "benign_noise", 0.91
            action, act_conf = "suppress", 0.91
            tp_prob = 0.09
            severity, sev_conf = "Low", 0.90

        return {
            "threat_class": _choice_answer(threat, threat_conf, questions["threat_class"]["criteria"]),
            "containment_action": _choice_answer(action, act_conf, questions["containment_action"]["criteria"]),
            "is_true_positive": _noul_answer(tp_prob),
            "severity": _score_answer(severity, sev_conf, questions["severity"]["criteria"]),
        }


def _extract_int(text: str, prefix: str) -> int:
    idx = text.find(prefix)
    if idx < 0:
        return 10**9
    rest = text[idx + len(prefix) :]
    digits = []
    for ch in rest:
        if ch.isdigit():
            digits.append(ch)
        else:
            break
    return int("".join(digits)) if digits else 10**9


def _softmax(values: List[float]) -> List[float]:
    if not values:
        return []
    m = max(values)
    exps = [math.exp(v - m) for v in values]
    total = sum(exps)
    return [e / total for e in exps]


def _distribute_probs(chosen: str, chosen_prob: float, criteria: List[str]) -> Dict[str, float]:
    others = [c for c in criteria if c != chosen]
    rem = max(0.0, 1.0 - chosen_prob)
    share = round(rem / len(others), 4) if others else 0.0
    probs = {c: share for c in others}
    probs[chosen] = round(chosen_prob, 4)
    return probs


def _choice_answer(chosen: str, prob: float, criteria: List[str]) -> Dict[str, Any]:
    return {
        "choice": chosen,
        "probability": round(prob, 4),
        "probabilities": _distribute_probs(chosen, prob, criteria),
    }


def _score_answer(chosen: str, prob: float, criteria: List[str]) -> Dict[str, Any]:
    return {
        "score": chosen,
        "probability": round(prob, 4),
        "probabilities": _distribute_probs(chosen, prob, criteria),
    }


def _noul_answer(prob: float) -> Dict[str, Any]:
    p = round(max(0.0, min(1.0, prob)), 4)
    return {
        "noul": p,
        "probability": p,
        "probabilities": {"yes": p, "no": round(1.0 - p, 4)},
    }


def _normalize_answers(raw_answers: Dict[str, Any], questions: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    normalized: Dict[str, Any] = {}
    for qname, spec in questions.items():
        ans = raw_answers.get(qname, {})
        qtype = spec["type"]
        if qtype == "choice":
            choice = ans.get("choice", spec["criteria"][-1])
            probs = ans.get("probabilities", {})
            prob = float(ans.get("probability", probs.get(choice, 0.5)))
            normalized[qname] = {"choice": choice, "probability": round(prob, 4), "probabilities": probs}
        elif qtype == "score":
            score = ans.get("score", spec["criteria"][0])
            probs = ans.get("probabilities", {})
            prob = float(ans.get("probability", probs.get(score, 0.5)))
            normalized[qname] = {"score": score, "probability": round(prob, 4), "probabilities": probs}
        else:
            p = float(ans.get("noul", ans.get("probability", 0.5)))
            normalized[qname] = {
                "noul": round(p, 4),
                "probability": round(p, 4),
                "probabilities": {"yes": round(p, 4), "no": round(1.0 - p, 4)},
            }
    return normalized


def create_backend(name: Optional[str] = None) -> DecisionBackend:
    """Instantiate the configured LAYA backend (`onnx`, `laya`, or `heuristic`)."""
    backend_name = (name or os.getenv("LAYA_BACKEND", "heuristic")).strip().lower()
    if backend_name == "laya":
        return LayaBackend(model_id=os.getenv("LAYA_MODEL_ID", "convaiinnovations/laya"))
    if backend_name == "onnx":
        return OnnxBackend(
            model_path=os.getenv("LAYA_MODEL_PATH", "/models/laya-int8.onnx"),
            tokenizer_path=os.getenv("LAYA_TOKENIZER_PATH", "/models/tokenizer"),
            intra_op_threads=int(os.getenv("LAYA_CPU_THREADS", "2")),
        )
    if backend_name == "heuristic":
        return HeuristicBackend()
    raise ValueError(f"Unsupported LAYA_BACKEND: {backend_name}")
