"""Notification webhook client and Prometheus text-format metrics registry.

Metrics are rendered directly in Prometheus exposition format (0.0.4) at `/metrics`
without requiring `prometheus_client`, and webhook delivery fails soft so an
unreachable Slack/Discord endpoint never blocks autonomous containment.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple


class MetricsRegistry:
    """Thread-safe Prometheus exposition metrics with zero external dependencies."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.incidents_total: Dict[Tuple[str, str], int] = {}
        self.actions_total: Dict[Tuple[str, str], int] = {}
        self.blocked_total: Dict[Tuple[str, str], int] = {}
        self.circuit_breaker_open: int = 0

    def inc_incident(self, track: str, classification: str) -> None:
        with self._lock:
            k = (track, classification)
            self.incidents_total[k] = self.incidents_total.get(k, 0) + 1

    def inc_action(self, track: str, action: str) -> None:
        with self._lock:
            k = (track, action)
            self.actions_total[k] = self.actions_total.get(k, 0) + 1

    def inc_blocked(self, track: str, reason_prefix: str) -> None:
        with self._lock:
            k = (track, reason_prefix)
            self.blocked_total[k] = self.blocked_total.get(k, 0) + 1

    def set_circuit_breaker(self, is_open: bool) -> None:
        with self._lock:
            self.circuit_breaker_open = 1 if is_open else 0

    def render_prometheus(self) -> str:
        with self._lock:
            lines = [
                "# HELP sentinel_incidents_total Total incidents classified by LAYA.",
                "# TYPE sentinel_incidents_total counter",
            ]
            for (track, cls), val in sorted(self.incidents_total.items()):
                lines.append(f'sentinel_incidents_total{{track="{track}",class="{cls}"}} {val}')

            lines.extend(
                [
                    "# HELP sentinel_actions_total Total actions executed or alerted.",
                    "# TYPE sentinel_actions_total counter",
                ]
            )
            for (track, action), val in sorted(self.actions_total.items()):
                lines.append(f'sentinel_actions_total{{track="{track}",action="{action}"}} {val}')

            lines.extend(
                [
                    "# HELP sentinel_blocked_total Total mutations blocked by policy gate.",
                    "# TYPE sentinel_blocked_total counter",
                ]
            )
            for (track, reason), val in sorted(self.blocked_total.items()):
                lines.append(f'sentinel_blocked_total{{track="{track}",reason="{reason}"}} {val}')

            lines.extend(
                [
                    "# HELP sentinel_circuit_breaker_open Whether the global blast-radius circuit breaker is open.",
                    "# TYPE sentinel_circuit_breaker_open gauge",
                    f"sentinel_circuit_breaker_open {self.circuit_breaker_open}",
                ]
            )
            return "\n".join(lines) + "\n"


class Notifier:
    """Delivers structured incident & action notifications to configured webhooks."""

    def __init__(self, webhook_url: str = "", metrics: MetricsRegistry | None = None) -> None:
        self.webhook_url = webhook_url.strip()
        self.metrics = metrics or MetricsRegistry()
        self.sent_alerts: list[Dict[str, Any]] = []

    def send(self, payload: Dict[str, Any]) -> None:
        enriched = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **payload}
        self.sent_alerts.append(enriched)
        if not self.webhook_url:
            return
        data = json.dumps(enriched).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=4.0):
                pass
        except urllib.error.URLError:
            pass
