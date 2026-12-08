#!/usr/bin/env python3
"""Run synthetic Ops and Security evaluation fixtures against the LAYA decision engine."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from laya_engine.backends import create_backend  # noqa: E402
from sentinel.correlator import Correlator, Signal  # noqa: E402
from sentinel.laya_client import LayaClient  # noqa: E402


def main() -> int:
    fixtures_path = Path(__file__).resolve().parent / "incidents.json"
    cases = json.loads(fixtures_path.read_text(encoding="utf-8"))

    backend = create_backend()
    client = LayaClient(mode="inprocess", backend=backend)

    passed = 0
    for case in cases:
        sig = Signal(**case["signal"])
        digest = Correlator.build_sanitized_digest(sig)
        if case["track"] == "ops":
            dec = client.decide_ops(digest)
            got_class = dec.root_cause
            got_action = dec.recommended_action
        else:
            dec = client.decide_security(digest)
            got_class = dec.threat_class
            got_action = dec.containment_action

        ok = got_class == case["expected_class"] and got_action == case["expected_action"]
        status = "PASS" if ok else "FAIL"
        print(
            f"[{status}] {case['id']}: class={got_class} (exp={case['expected_class']}), "
            f"action={got_action} (exp={case['expected_action']})"
        )
        if ok:
            passed += 1

    print(f"\nSummary: {passed}/{len(cases)} eval cases passed (backend={backend.name})")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
