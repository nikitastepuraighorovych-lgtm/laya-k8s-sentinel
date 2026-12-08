"""Event correlation, debouncing, re-exploitation tracking, and sanitized LAYA digest builder.

Why this layer sits before LAYA:
    1. Medium clusters produce alert storms when a rollout or node breaks; debouncing
       collapses bursts into one classification per workload.
    2. LAYA's context window is ~512 tokens (~320 tokens for state), so raw logs or
       attacker-controlled `proc.cmdline` cannot be passed verbatim—each field is
       capped independently so long argv strings cannot push the Falco rule out.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class Signal:
    """Normalized telemetry event entering either the 'ops' or 'security' track."""

    track: str  # "ops" | "security"
    namespace: str
    workload: str
    pod: str
    workload_kind: str = "Deployment"
    node: str = ""
    reason: str = ""
    rule: str = ""
    priority: str = ""
    details: str = ""
    raw_args: str = ""
    log_lines: List[str] = field(default_factory=list)
    restart_count: int = 0
    oom_killed: bool = False
    recent_rollout_age_sec: Optional[int] = None
    image_digest: str = ""
    privileged: bool = False
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


class Correlator:
    """Debounces alert storms, tracks re-exploitation counts, and builds fixed-budget digests."""

    def __init__(self, debounce_seconds: int = 20, reexploit_window_seconds: int = 900) -> None:
        self.debounce_seconds = debounce_seconds
        self.reexploit_window_seconds = reexploit_window_seconds
        self._lock = threading.RLock()
        self._last_seen: Dict[Tuple[str, str, str], float] = {}
        self._security_hits: Dict[Tuple[str, str, str], List[float]] = {}

    def should_process(self, signal: Signal, now: Optional[float] = None) -> bool:
        """Debounce duplicate signals for the same (track, namespace, workload)."""
        ts = now if now is not None else time.time()
        key = (signal.track, signal.namespace, signal.workload or signal.pod)
        with self._lock:
            prev = self._last_seen.get(key)
            if prev is not None and (ts - prev) < self.debounce_seconds:
                return False
            self._last_seen[key] = ts
            return True

    def record_security_hit(
        self, namespace: str, workload: str, image_digest: str = "", now: Optional[float] = None
    ) -> int:
        """Track repeated security compromises against the same workload/image.

        Used by SecurityExecutor to detect re-exploitation loops: if an attacker
        keeps popping newly spawned pods of the same compromised image, we escalate
        from per-pod quarantine (Sec-1/Sec-2) to workload-level containment (Sec-3).
        """
        ts = now if now is not None else time.time()
        key = (namespace, workload, image_digest or "default")
        with self._lock:
            hits = [t for t in self._security_hits.get(key, []) if (ts - t) <= self.reexploit_window_seconds]
            hits.append(ts)
            self._security_hits[key] = hits
            return len(hits)

    @staticmethod
    def build_sanitized_digest(signal: Signal) -> str:
        """Build a compact <=1000-char digest resistant to untrusted argv/log context stuffing."""
        # Trusted metadata goes first (namespace, workload, Falco rule, exit signals)
        # so it is always preserved near the front of LAYA's context window.
        parts: List[str] = [
            f"track={_clean_field(signal.track, 16)}",
            f"ns={_clean_field(signal.namespace, 63)}",
            f"workload={_clean_field(signal.workload_kind, 24)}/{_clean_field(signal.workload, 63)}",
            f"pod={_clean_field(signal.pod, 63)}",
        ]
        if signal.node:
            parts.append(f"node={_clean_field(signal.node, 63)}")
        if signal.rule:
            parts.append(f"rule={_clean_field(signal.rule, 100)}")
        if signal.priority:
            parts.append(f"priority={_clean_field(signal.priority, 20)}")
        if signal.reason:
            parts.append(f"reason={_clean_field(signal.reason, 64)}")
        if signal.restart_count > 0 or signal.track == "ops":
            parts.append(f"restarts={signal.restart_count}")
        if signal.oom_killed:
            parts.append("oom_killed=true")
        if signal.privileged:
            parts.append("privileged=true")
        if signal.recent_rollout_age_sec is not None and signal.recent_rollout_age_sec <= 600:
            parts.append(f"recent_rollout=true rollout_age_sec={signal.recent_rollout_age_sec}")
        if signal.details:
            parts.append(f"details={_clean_field(signal.details, 180)}")
        # Untrusted command-line arguments and log snippets are strictly capped BEFORE assembly
        if signal.raw_args:
            parts.append(f"proc={_clean_field(signal.raw_args, 120)}")
        if signal.log_lines:
            capped_lines = [_clean_field(line, 120) for line in signal.log_lines[-5:] if line.strip()]
            if capped_lines:
                parts.append("logs=" + " | ".join(capped_lines))

        digest = " ".join(parts)
        if len(digest) > 1000:
            digest = digest[:988].rstrip() + " [truncated]"
        return digest


def _clean_field(value: str, max_len: int) -> str:
    cleaned = _CTRL_RE.sub(" ", value or "").strip()
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max(1, max_len - 3)].rstrip() + "..."
    return cleaned
