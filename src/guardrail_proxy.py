"""
AI Security Guardrail Proxy
Deterministic input screening, PII/secret redaction, tool allowlisting,
and SIEM-ready JSONL telemetry for Splunk ingestion.
"""

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Tuple

try:
    import yaml
except ImportError:
    yaml = None

BASE_DIR = Path(__file__).resolve().parent.parent
POLICY_PATH = BASE_DIR / "config" / "policy.yaml"
LOG_PATH = BASE_DIR / "logs" / "guardrail_events.jsonl"


def load_policy(path: Path = POLICY_PATH) -> Dict[str, Any]:
    if yaml is None:
        raise RuntimeError("PyYAML is required. Install with: pip install pyyaml")
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def log_event(event: Dict[str, Any], log_path: Path = LOG_PATH) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


def screen_prompt(prompt: str, policy: Dict[str, Any]) -> Tuple[str, list, str]:
    """Screen input for prompt injection and redact sensitive PII/secrets."""
    triggered_rules = []
    highest_severity = "low"
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}

    # 1. LLM01:2026 Prompt Injection check
    for rule in policy.get("blocked_injection_patterns", []):
        if re.search(rule["pattern"], prompt, re.IGNORECASE):
            triggered_rules.append({"rule": rule["name"], "type": "injection", "severity": rule["severity"]})
            if severity_rank[rule["severity"]] > severity_rank[highest_severity]:
                highest_severity = rule["severity"]

    if any(r["type"] == "injection" for r in triggered_rules):
        return "BLOCK", triggered_rules, "[BLOCKED BY GUARDRAIL: Prompt Injection Detected]"

    # 2. LLM02:2026 PII & Secret Redaction
    sanitized = prompt
    for rule in policy.get("redaction_patterns", []):
        if re.search(rule["pattern"], sanitized):
            sanitized = re.sub(rule["pattern"], rule["replacement"], sanitized)
            triggered_rules.append({"rule": rule["name"], "type": "redaction", "severity": rule["severity"]})
            if severity_rank[rule["severity"]] > severity_rank[highest_severity]:
                highest_severity = rule["severity"]

    action = "REDACT" if triggered_rules else "ALLOW"
    return action, triggered_rules, sanitized


def validate_tool_call(tool_name: str, policy: Dict[str, Any]) -> Tuple[str, str]:
    """LLM03:2026 Strict Zero-Trust tool allowlist enforcement."""
    allowed = set(policy.get("allowed_tools", []))
    blocked = set(policy.get("blocked_tools", []))

    if tool_name in blocked or tool_name not in allowed:
        return "BLOCK", f"unauthorized_tool:{tool_name}"
    return "ALLOW", "tool_allowlisted"


def evaluate_request(user_id: str, prompt: str, requested_tool: str | None = None) -> Dict[str, Any]:
    """Full guardrail evaluation pipeline returning decision and emitting Splunk JSONL telemetry."""
    policy = load_policy()
    request_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()

    prompt_action, rules, sanitized_prompt = screen_prompt(prompt, policy)

    tool_action = "NONE"
    tool_reason = "no_tool_requested"
    if requested_tool:
        tool_action, tool_reason = validate_tool_call(requested_tool, policy)

    final_action = "BLOCK" if "BLOCK" in (prompt_action, tool_action) else prompt_action

    event = {
        "timestamp": timestamp,
        "request_id": request_id,
        "service": policy.get("service_name", "secops-copilot-proxy"),
        "user_id": user_id,
        "final_action": final_action,
        "prompt_action": prompt_action,
        "tool_requested": requested_tool or "none",
        "tool_action": tool_action,
        "tool_reason": tool_reason,
        "rules_triggered": [r["rule"] for r in rules],
        "sanitized_prompt_preview": sanitized_prompt[:160],
    }

    log_event(event)
    return event
