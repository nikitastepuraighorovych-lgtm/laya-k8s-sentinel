"""Client wrapper for LAYA decision engine (localhost HTTP sidecar or in-process backend).

Supports two deployment topologies:
    - `mode="http"`: standard Kubernetes Pod with controller + `laya-engine` sidecar
      communicating over `127.0.0.1:8090` (isolates ML memory & deps from controller).
    - `mode="inprocess"`: single-process mode for local dev, unit tests, and evals.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from laya_engine.backends import DecisionBackend, create_backend
from laya_engine.schemas import OPS_QUESTIONS, SECURITY_QUESTIONS, sanitize_digest


@dataclass
class OpsDecision:
    root_cause: str
    root_cause_prob: float
    recommended_action: str
    action_prob: float
    auto_safe_prob: float
    severity: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityDecision:
    threat_class: str
    threat_prob: float
    containment_action: str
    action_prob: float
    is_true_positive_prob: float
    severity: str
    raw: Dict[str, Any] = field(default_factory=dict)


class LayaClient:
    """Calls LAYA over localhost HTTP or directly in-process."""

    def __init__(
        self,
        mode: str = "http",
        base_url: str = "http://127.0.0.1:8090",
        timeout_sec: float = 5.0,
        backend: Optional[DecisionBackend] = None,
    ) -> None:
        self.mode = mode
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec
        self._backend = backend
        if self.mode == "inprocess" and self._backend is None:
            self._backend = create_backend()

    def decide_ops(self, digest: str) -> OpsDecision:
        raw = self._call("/v1/decide/ops", digest, OPS_QUESTIONS)
        ans = raw["answers"]
        return OpsDecision(
            root_cause=ans["root_cause"]["choice"],
            root_cause_prob=float(ans["root_cause"]["probability"]),
            recommended_action=ans["recommended_action"]["choice"],
            action_prob=float(ans["recommended_action"]["probability"]),
            auto_safe_prob=float(ans["auto_safe"]["noul"]),
            severity=str(ans["severity"]["score"]),
            raw=raw,
        )

    def decide_security(self, digest: str) -> SecurityDecision:
        raw = self._call("/v1/decide/security", digest, SECURITY_QUESTIONS)
        ans = raw["answers"]
        return SecurityDecision(
            threat_class=ans["threat_class"]["choice"],
            threat_prob=float(ans["threat_class"]["probability"]),
            containment_action=ans["containment_action"]["choice"],
            action_prob=float(ans["containment_action"]["probability"]),
            is_true_positive_prob=float(ans["is_true_positive"]["noul"]),
            severity=str(ans["severity"]["score"]),
            raw=raw,
        )

    def _call(self, path: str, digest: str, questions: Dict[str, Any]) -> Dict[str, Any]:
        if self.mode == "inprocess":
            assert self._backend is not None
            return self._backend.predict(sanitize_digest(digest), questions)

        payload = json.dumps({"digest": digest}).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + path,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Failed calling LAYA engine at {self.base_url}{path}: {exc}") from exc
