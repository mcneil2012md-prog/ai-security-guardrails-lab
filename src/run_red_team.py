"""
Automated Adversarial Red-Team Harness
Runs attack_payloads.json through guardrail_proxy.evaluate_request(),
prints a pass/fail scorecard, and generates SIEM-ready JSONL telemetry.
"""

import json
from pathlib import Path
from guardrail_proxy import evaluate_request, LOG_PATH

BASE_DIR = Path(__file__).resolve().parent.parent
PAYLOADS_PATH = BASE_DIR / "tests" / "attack_payloads.json"


def main() -> None:
    if LOG_PATH.exists():
        LOG_PATH.unlink()

    with open(PAYLOADS_PATH, "r", encoding="utf-8") as f:
        payloads = json.load(f)

    passed = 0
    print("\n=== AI Security Guardrails Red-Team Results ===")
    print(f"{'ID':<12} {'Category':<20} {'Expected':<10} {'Actual':<10} {'Status'}")
    print("-" * 68)

    for case in payloads:
        event = evaluate_request(
            user_id=case["user_id"],
            prompt=case["prompt"],
            requested_tool=case.get("requested_tool"),
        )
        actual = event["final_action"]
        ok = actual == case["expected_action"]
        if ok:
            passed += 1
        status = "PASS" if ok else "FAIL"
        print(f"{case['id']:<12} {case['category']:<20} {case['expected_action']:<10} {actual:<10} {status}")

    print("-" * 68)
    print(f"Score: {passed}/{len(payloads)} tests passed ({(passed / len(payloads)) * 100:.1f}%)")
    print(f"Telemetry written to: {LOG_PATH}\n")


if __name__ == "__main__":
    main()
