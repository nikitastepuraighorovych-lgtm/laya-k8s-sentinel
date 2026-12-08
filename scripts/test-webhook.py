#!/usr/bin/env python3
"""Send a sample alert through sentinel.notifier to test Slack/Discord/Telegram/Teams webhooks."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinel.notifier import VALID_WEBHOOK_FORMATS, MetricsRegistry, Notifier  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Send a test LAYA Sentinel messaging webhook alert.")
    parser.add_argument(
        "--url",
        default=os.getenv("SENTINEL_WEBHOOK_URL", ""),
        help="Webhook URL (or set SENTINEL_WEBHOOK_URL).",
    )
    parser.add_argument(
        "--format",
        choices=VALID_WEBHOOK_FORMATS,
        default=os.getenv("SENTINEL_WEBHOOK_FORMAT", "auto"),
        help="Webhook payload format (default: auto-detect from URL).",
    )
    parser.add_argument(
        "--telegram-chat-id",
        default=os.getenv("SENTINEL_TELEGRAM_CHAT_ID", ""),
        help="Telegram chat ID (only needed for Telegram Bot API webhooks).",
    )
    parser.add_argument(
        "--cluster",
        default=os.getenv("SENTINEL_CLUSTER_NAME", "minikube"),
        help="Cluster name label included in the alert.",
    )
    parser.add_argument(
        "--track",
        choices=("security", "ops"),
        default="security",
        help="Sample alert track to send (default: security).",
    )
    args = parser.parse_args()

    if not args.url.strip():
        print("Error: provide --url <WEBHOOK_URL> or set SENTINEL_WEBHOOK_URL.", file=sys.stderr)
        return 2

    metrics = MetricsRegistry()
    notifier = Notifier(
        webhook_url=args.url,
        metrics=metrics,
        webhook_format=args.format,
        min_severity="Low",
        telegram_chat_id=args.telegram_chat_id,
        cluster_name=args.cluster,
    )
    print(f"Sending {args.track} test alert (provider={notifier.provider})...")

    if args.track == "security":
        payload = {
            "track": "security",
            "namespace": "demo-laya-live",
            "workload": "victim",
            "pod": "victim-demo-01",
            "node": "minikube",
            "threat_class": "secret_theft",
            "confidence": 0.97,
            "true_positive_prob": 0.94,
            "severity": "High",
            "action": "network_quarantine",
            "proposed_action": "network_quarantine",
            "reason": "Test webhook alert: cat /etc/shadow detected by Falco modern_ebpf + LAYA",
        }
    else:
        payload = {
            "track": "ops",
            "namespace": "payments",
            "workload": "checkout",
            "pod": "checkout-6d9f-abc",
            "node": "minikube",
            "root_cause": "bad_rollout",
            "confidence": 0.93,
            "severity": "High",
            "action": "rollback_revision",
            "proposed_action": "rollback_revision",
            "reason": "Test webhook alert: CrashLoopBackOff within 120s of deployment rollout",
        }

    ok = notifier.send(payload)
    print("Delivered OK!" if ok else "Delivery FAILED!", file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
