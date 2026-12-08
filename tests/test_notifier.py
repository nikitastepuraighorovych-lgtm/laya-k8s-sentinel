"""Unit and HTTP delivery tests for multi-provider messaging webhook notifications."""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from laya_engine.backends import HeuristicBackend
from sentinel.config import SentinelConfig, load_config
from sentinel.correlator import Correlator, Signal
from sentinel.executors import OpsExecutor, SecurityExecutor
from sentinel.kube_client import DeploymentInfo, FakeKubeClient, PodInfo
from sentinel.laya_client import LayaClient
from sentinel.notifier import (
    MetricsRegistry,
    Notifier,
    detect_webhook_provider,
    format_webhook_payload,
)
from sentinel.policy_gate import PolicyGate


class _CaptureHandler(BaseHTTPRequestHandler):
    received: list[tuple[dict, str]] = []

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        user_agent = self.headers.get("User-Agent", "")
        type(self).received.append((body, user_agent))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')


class TestNotifier(unittest.TestCase):
    def test_detect_webhook_provider(self) -> None:
        self.assertEqual(detect_webhook_provider("https://hooks.slack.com/services/T0/B0/XX"), "slack")
        self.assertEqual(detect_webhook_provider("https://discord.com/api/webhooks/123/abc"), "discord")
        self.assertEqual(detect_webhook_provider("https://discordapp.com/api/webhooks/123/abc"), "discord")
        self.assertEqual(detect_webhook_provider("https://api.telegram.org/bot123:ABC/sendMessage"), "telegram")
        self.assertEqual(
            detect_webhook_provider("https://org.webhook.office.com/webhookb2/abc/IncomingWebhook/xyz"),
            "teams",
        )
        self.assertEqual(detect_webhook_provider("https://example.com/hook"), "generic")

    def test_format_slack_discord_telegram_teams_generic_payloads(self) -> None:
        enriched = {
            "timestamp": "2026-12-08T18:00:00Z",
            "track": "security",
            "namespace": "demo",
            "workload": "victim",
            "pod": "victim-1",
            "node": "minikube",
            "threat_class": "secret_theft",
            "confidence": 0.97,
            "true_positive_prob": 0.94,
            "severity": "High",
            "action": "network_quarantine",
            "proposed_action": "network_quarantine",
            "reason": "cat /etc/shadow & <script>",
        }

        slack = format_webhook_payload("slack", enriched, cluster_name="minikube")
        self.assertIn("text", slack)
        self.assertEqual(slack["attachments"][0]["color"], "#EA580C")
        self.assertEqual(slack["attachments"][0]["blocks"][0]["type"], "header")

        discord = format_webhook_payload("discord", enriched, cluster_name="minikube")
        self.assertEqual(discord["username"], "laya-k8s-sentinel")
        self.assertEqual(discord["embeds"][0]["color"], 0xEA580C)
        self.assertTrue(len(discord["embeds"][0]["fields"]) >= 5)

        telegram = format_webhook_payload("telegram", enriched, telegram_chat_id="-1001234", cluster_name="minikube")
        self.assertEqual(telegram["chat_id"], "-1001234")
        self.assertEqual(telegram["parse_mode"], "HTML")
        self.assertIn("&lt;script&gt;", telegram["text"])
        self.assertIn("&amp;", telegram["text"])

        teams = format_webhook_payload("teams", enriched, cluster_name="minikube")
        self.assertEqual(teams["type"], "message")
        card = teams["attachments"][0]["content"]
        self.assertEqual(card["type"], "AdaptiveCard")
        self.assertEqual(card["body"][1]["type"], "FactSet")

        generic = format_webhook_payload("generic", enriched, cluster_name="minikube")
        self.assertEqual(generic["cluster"], "minikube")
        self.assertEqual(generic["threat_class"], "secret_theft")

    def test_min_severity_and_suppress_wait_filtering(self) -> None:
        notifier = Notifier(min_severity="High")
        self.assertFalse(notifier.send({"track": "security", "action": "suppress", "severity": "Critical"}))
        self.assertFalse(notifier.send({"track": "ops", "action": "wait", "severity": "Critical"}))
        self.assertFalse(notifier.send({"track": "ops", "action": "restart_pod", "severity": "Medium"}))
        self.assertTrue(notifier.send({"track": "ops", "action": "restart_pod", "severity": "High"}))
        self.assertTrue(notifier.send({"track": "security", "action": "cordon_node", "severity": "Critical"}))
        self.assertEqual(len(notifier.sent_alerts), 2)

    def test_telegram_chat_id_extracted_from_url_query(self) -> None:
        notifier = Notifier(webhook_url="https://api.telegram.org/bot123:XYZ/sendMessage?chat_id=-100999")
        self.assertEqual(notifier.provider, "telegram")
        self.assertEqual(notifier.telegram_chat_id, "-100999")
        self.assertEqual(notifier.webhook_url, "https://api.telegram.org/bot123:XYZ/sendMessage")

    def test_live_http_delivery_and_fail_soft_metrics(self) -> None:
        _CaptureHandler.received.clear()
        server = HTTPServer(("127.0.0.1", 0), _CaptureHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            metrics = MetricsRegistry()
            notifier = Notifier(
                webhook_url=f"http://127.0.0.1:{port}/hook",
                metrics=metrics,
                webhook_format="discord",
                cluster_name="prod-eu",
            )
            ok = notifier.send(
                {
                    "track": "security",
                    "namespace": "web",
                    "workload": "api",
                    "pod": "api-1",
                    "threat_class": "reverse_shell_c2",
                    "severity": "Critical",
                    "action": "network_quarantine",
                    "reason": "reverse shell quarantined",
                }
            )
            self.assertTrue(ok)
            self.assertEqual(len(_CaptureHandler.received), 1)
            payload, user_agent = _CaptureHandler.received[0]
            self.assertEqual(user_agent, "laya-k8s-sentinel/0.1")
            self.assertIn("embeds", payload)
            prom = metrics.render_prometheus()
            self.assertIn('sentinel_notifications_total{provider="discord",status="ok"} 1', prom)

            # Fail-soft on closed port
            dead = Notifier(webhook_url="http://127.0.0.1:1/dead", metrics=metrics, timeout_sec=0.5)
            failed_ok = dead.send(
                {
                    "track": "ops",
                    "namespace": "default",
                    "workload": "app",
                    "pod": "app-1",
                    "action": "alert_only",
                    "severity": "High",
                    "reason": "test failure",
                }
            )
            self.assertFalse(failed_ok)
            prom_after = metrics.render_prometheus()
            self.assertIn('sentinel_notifications_total{provider="generic",status="error"} 1', prom_after)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_ops_and_security_executors_notify_on_actions_and_recon(self) -> None:
        cfg = SentinelConfig(in_cluster=False, mode="autonomous", laya_mode="inprocess")
        kube = FakeKubeClient()
        kube.add_deployment(DeploymentInfo(name="checkout", namespace="payments", replicas=2, revision=3, previous_revision=2))
        kube.add_pod(PodInfo(name="checkout-1", namespace="payments", owner_name="checkout"))
        kube.add_pod(PodInfo(name="scanner-1", namespace="web", owner_name="scanner"))
        kube.add_pod(PodInfo(name="init-1", namespace="ci", owner_name="init"))

        laya = LayaClient(mode="inprocess", backend=HeuristicBackend())
        corr = Correlator()
        gate = PolicyGate(cfg)
        notifier = Notifier()
        ops_exec = OpsExecutor(cfg, kube, laya, corr, gate, notifier)
        sec_exec = SecurityExecutor(cfg, kube, laya, corr, gate, notifier)

        # Ops rollback emits notification
        ops_res = ops_exec.handle(
            Signal(
                track="ops",
                namespace="payments",
                workload="checkout",
                pod="checkout-1",
                reason="CrashLoopBackOff",
                restart_count=4,
                recent_rollout_age_sec=60,
            ),
            now=100.0,
        )
        self.assertEqual(ops_res.executed_action, "rollback_revision")
        self.assertEqual(len(notifier.sent_alerts), 1)
        self.assertEqual(notifier.sent_alerts[-1]["action"], "rollback_revision")

        # Security recon (monitor) emits notification
        recon_res = sec_exec.handle(
            Signal(
                track="security",
                namespace="web",
                workload="scanner",
                pod="scanner-1",
                rule="Network scan tool launched",
                priority="Warning",
                raw_args="nmap -sS 10.96.0.0/16",
            ),
            now=200.0,
        )
        self.assertEqual(recon_res.executed_action, "monitor")
        self.assertEqual(len(notifier.sent_alerts), 2)
        self.assertEqual(notifier.sent_alerts[-1]["action"], "monitor")

        # Security benign noise (suppress) does NOT notify
        benign_res = sec_exec.handle(
            Signal(
                track="security",
                namespace="ci",
                workload="init",
                pod="init-1",
                rule="Launch Package Management Process in Container",
                priority="Notice",
                raw_args="apt-get update",
            ),
            now=300.0,
        )
        self.assertEqual(benign_res.executed_action, "suppress")
        self.assertEqual(len(notifier.sent_alerts), 2)

    def test_load_config_reads_notification_env_overrides(self) -> None:
        import os

        old = dict(os.environ)
        try:
            os.environ["SENTINEL_WEBHOOK_URL"] = "https://hooks.slack.com/services/T1/B1/S1"
            os.environ["SENTINEL_WEBHOOK_FORMAT"] = "slack"
            os.environ["SENTINEL_MIN_ALERT_SEVERITY"] = "High"
            os.environ["SENTINEL_TELEGRAM_CHAT_ID"] = "-1001"
            os.environ["SENTINEL_CLUSTER_NAME"] = "prod-cluster"
            cfg = load_config("/nonexistent-policy.json")
            self.assertEqual(cfg.webhook_url, "https://hooks.slack.com/services/T1/B1/S1")
            self.assertEqual(cfg.webhook_format, "slack")
            self.assertEqual(cfg.min_alert_severity, "High")
            self.assertEqual(cfg.telegram_chat_id, "-1001")
            self.assertEqual(cfg.cluster_name, "prod-cluster")
        finally:
            os.environ.clear()
            os.environ.update(old)


if __name__ == "__main__":
    unittest.main()
