"""Notification webhook client and Prometheus text-format metrics registry.

Metrics are rendered directly in Prometheus exposition format (0.0.4) at `/metrics`
without requiring `prometheus_client`. Webhook delivery auto-detects Slack, Discord,
Telegram, Microsoft Teams, or generic JSON endpoints and fails soft so an unreachable
messaging endpoint never blocks autonomous containment.
"""

from __future__ import annotations

import html
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Tuple

VALID_WEBHOOK_FORMATS = ("auto", "slack", "discord", "telegram", "teams", "generic")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

_SEVERITY_STYLE = {
    "critical": ("#DC2626", 0xDC2626, "\U0001f6a8"),
    "high": ("#EA580C", 0xEA580C, "\U0001f534"),
    "medium": ("#D97706", 0xD97706, "\U0001f7e1"),
    "low": ("#2563EB", 0x2563EB, "\U0001f535"),
}


def detect_webhook_provider(url: str) -> str:
    """Infer messaging provider from a webhook URL when format is 'auto'."""
    parsed = urllib.parse.urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    if host in ("hooks.slack.com", "hooks.slack-gov.com") or host.endswith(".slack.com"):
        return "slack"
    if host in ("discord.com", "discordapp.com") and "/api/webhooks/" in path:
        return "discord"
    if host == "api.telegram.org" and "/bot" in path:
        return "telegram"
    if (
        host.endswith(".webhook.office.com")
        or host.endswith(".logic.azure.com")
        or "powerplatform.com" in host
    ):
        return "teams"
    return "generic"


def _extract_telegram_chat_id(url: str) -> Tuple[str, str]:
    """Allow passing `?chat_id=<id>` in the Telegram webhook URL as a convenience."""
    parsed = urllib.parse.urlparse(url)
    if not parsed.query:
        return url, ""
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    chat_id = ""
    kept = []
    for key, val in query_pairs:
        if key == "chat_id" and not chat_id:
            chat_id = val.strip()
        else:
            kept.append((key, val))
    cleaned_url = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(kept)))
    return cleaned_url, chat_id


def format_webhook_payload(
    provider: str,
    enriched: Dict[str, Any],
    telegram_chat_id: str = "",
    cluster_name: str = "",
) -> Dict[str, Any]:
    """Format an alert dict into Slack, Discord, Telegram, Teams, or generic JSON."""
    if provider == "generic":
        payload = dict(enriched)
        if cluster_name and "cluster" not in payload:
            payload["cluster"] = cluster_name
        return payload

    track = str(enriched.get("track") or "sentinel").upper()
    severity = str(enriched.get("severity") or "Medium")
    hex_color, int_color, emoji = _SEVERITY_STYLE.get(
        severity.lower(), _SEVERITY_STYLE["medium"]
    )
    classification = str(
        enriched.get("threat_class")
        or enriched.get("root_cause")
        or enriched.get("classification")
        or "unknown"
    )
    action = str(enriched.get("action") or "alert_only")
    proposed = str(enriched.get("proposed_action") or action)
    namespace = str(enriched.get("namespace") or "default")
    workload = str(enriched.get("workload") or "-")
    pod = str(enriched.get("pod") or "-")
    node = str(enriched.get("node") or "")
    reason = str(enriched.get("reason") or "-")
    timestamp = str(enriched.get("timestamp") or "")
    confidence_val = enriched.get("true_positive_prob", enriched.get("confidence"))
    conf_str = f"{float(confidence_val):.2f}" if isinstance(confidence_val, (int, float)) else "-"
    cluster_label = cluster_name or str(enriched.get("cluster") or "")

    title = f"{emoji} [LAYA Sentinel | {track}] {classification} -> {action}"
    target = f"{namespace}/{workload}"
    action_display = action if proposed == action else f"{action} (proposed: {proposed})"

    if provider == "slack":
        fields = [
            {"type": "mrkdwn", "text": f"*Severity:*\n{severity}"},
            {"type": "mrkdwn", "text": f"*Classification:*\n`{classification}`"},
            {"type": "mrkdwn", "text": f"*Target:*\n`{target}` (pod `{pod}`)"},
            {"type": "mrkdwn", "text": f"*Action:*\n`{action_display}`"},
        ]
        if node:
            fields.append({"type": "mrkdwn", "text": f"*Node:*\n`{node}`"})
        if conf_str != "-":
            fields.append({"type": "mrkdwn", "text": f"*Confidence:*\n{conf_str}"})
        footer_parts = [p for p in (f"cluster={cluster_label}" if cluster_label else "", timestamp) if p]
        return {
            "text": f"{title} ({target})",
            "attachments": [
                {
                    "color": hex_color,
                    "blocks": [
                        {
                            "type": "header",
                            "text": {"type": "plain_text", "text": f"{emoji} LAYA Sentinel ({track}): {classification}"[:150]},
                        },
                        {"type": "section", "fields": fields[:10]},
                        {
                            "type": "section",
                            "text": {"type": "mrkdwn", "text": f"*Reason:* {reason}"},
                        },
                        {
                            "type": "context",
                            "elements": [{"type": "mrkdwn", "text": " | ".join(footer_parts) or "laya-k8s-sentinel"}],
                        },
                    ],
                }
            ],
        }

    if provider == "discord":
        fields = [
            {"name": "Severity", "value": severity, "inline": True},
            {"name": "Classification", "value": f"`{classification}`", "inline": True},
            {"name": "Confidence", "value": conf_str, "inline": True},
            {"name": "Target", "value": f"`{target}`\npod `{pod}`", "inline": True},
            {"name": "Action", "value": f"`{action_display}`", "inline": True},
        ]
        if node:
            fields.append({"name": "Node", "value": f"`{node}`", "inline": True})
        embed: Dict[str, Any] = {
            "title": title[:256],
            "description": f"**Reason:** {reason}",
            "color": int_color,
            "fields": fields,
            "footer": {"text": f"laya-k8s-sentinel{f' | {cluster_label}' if cluster_label else ''}"},
        }
        if timestamp:
            embed["timestamp"] = timestamp
        return {"username": "laya-k8s-sentinel", "embeds": [embed]}

    if provider == "telegram":
        lines = [
            f"<b>{html.escape(title)}</b>",
            f"<b>Severity:</b> {html.escape(severity)} | <b>Confidence:</b> {html.escape(conf_str)}",
            f"<b>Target:</b> <code>{html.escape(target)}</code> (pod <code>{html.escape(pod)}</code>)",
            f"<b>Action:</b> <code>{html.escape(action_display)}</code>",
        ]
        if node:
            lines.append(f"<b>Node:</b> <code>{html.escape(node)}</code>")
        if cluster_label:
            lines.append(f"<b>Cluster:</b> <code>{html.escape(cluster_label)}</code>")
        lines.append(f"<b>Reason:</b> {html.escape(reason)}")
        if timestamp:
            lines.append(f"<i>{html.escape(timestamp)}</i>")
        tg_payload: Dict[str, Any] = {
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
            "text": "\n".join(lines),
        }
        if telegram_chat_id:
            tg_payload["chat_id"] = telegram_chat_id
        return tg_payload

    if provider == "teams":
        facts = [
            {"title": "Track", "value": track},
            {"title": "Severity", "value": severity},
            {"title": "Classification", "value": classification},
            {"title": "Target", "value": f"{target} (pod {pod})"},
            {"title": "Action", "value": action_display},
        ]
        if node:
            facts.append({"title": "Node", "value": node})
        if conf_str != "-":
            facts.append({"title": "Confidence", "value": conf_str})
        if cluster_label:
            facts.append({"title": "Cluster", "value": cluster_label})
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "size": "Medium",
                                "weight": "Bolder",
                                "text": title,
                                "wrap": True,
                            },
                            {"type": "FactSet", "facts": facts},
                            {"type": "TextBlock", "text": f"Reason: {reason}", "wrap": True},
                        ],
                    },
                }
            ],
        }

    return dict(enriched)


class MetricsRegistry:
    """Thread-safe Prometheus exposition metrics with zero external dependencies."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.incidents_total: Dict[Tuple[str, str], int] = {}
        self.actions_total: Dict[Tuple[str, str], int] = {}
        self.blocked_total: Dict[Tuple[str, str], int] = {}
        self.notifications_total: Dict[Tuple[str, str], int] = {}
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

    def inc_notification(self, provider: str, status: str) -> None:
        with self._lock:
            k = (provider, status)
            self.notifications_total[k] = self.notifications_total.get(k, 0) + 1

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
                    "# HELP sentinel_notifications_total Total outbound webhook notifications attempted.",
                    "# TYPE sentinel_notifications_total counter",
                ]
            )
            for (provider, status), val in sorted(self.notifications_total.items()):
                lines.append(f'sentinel_notifications_total{{provider="{provider}",status="{status}"}} {val}')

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

    def __init__(
        self,
        webhook_url: str = "",
        metrics: MetricsRegistry | None = None,
        webhook_format: str = "auto",
        min_severity: str = "Low",
        telegram_chat_id: str = "",
        cluster_name: str = "",
        timeout_sec: float = 5.0,
    ) -> None:
        raw_url = webhook_url.strip()
        fmt = (webhook_format or "auto").strip().lower()
        if fmt not in VALID_WEBHOOK_FORMATS:
            fmt = "auto"

        self.provider = detect_webhook_provider(raw_url) if fmt == "auto" else fmt
        if self.provider == "telegram" and raw_url and not telegram_chat_id.strip():
            raw_url, extracted_chat_id = _extract_telegram_chat_id(raw_url)
            self.telegram_chat_id = extracted_chat_id
        else:
            self.telegram_chat_id = telegram_chat_id.strip()

        self.webhook_url = raw_url
        self.webhook_format = fmt
        self.min_severity = min_severity.strip() or "Low"
        self._min_severity_rank = SEVERITY_RANK.get(self.min_severity.lower(), 0)
        self.cluster_name = cluster_name.strip()
        self.timeout_sec = timeout_sec
        self.metrics = metrics or MetricsRegistry()
        self.sent_alerts: list[Dict[str, Any]] = []

    def should_notify(self, payload: Dict[str, Any]) -> bool:
        action = str(payload.get("action") or "").strip().lower()
        if action in ("suppress", "wait"):
            return False
        sev_rank = SEVERITY_RANK.get(str(payload.get("severity") or "Medium").lower(), 1)
        return sev_rank >= self._min_severity_rank

    def send(self, payload: Dict[str, Any]) -> bool:
        if not self.should_notify(payload):
            return False

        enriched: Dict[str, Any] = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            **payload,
        }
        if self.cluster_name and "cluster" not in enriched:
            enriched["cluster"] = self.cluster_name
        self.sent_alerts.append(enriched)

        if not self.webhook_url:
            return True

        body_obj = format_webhook_payload(
            self.provider,
            enriched,
            telegram_chat_id=self.telegram_chat_id,
            cluster_name=self.cluster_name,
        )
        data = json.dumps(body_obj).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "laya-k8s-sentinel/0.1",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec):
                pass
            self.metrics.inc_notification(self.provider, "ok")
            return True
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self.metrics.inc_notification(self.provider, "error")
            host = urllib.parse.urlparse(self.webhook_url).hostname or "webhook"
            print(
                f"[sentinel] webhook delivery failed provider={self.provider} host={host}: {exc}",
                file=sys.stderr,
                flush=True,
            )
            return False
