# AI Security Guardrails Lab (`ai-security-guardrails-lab`)

A layered, deterministic AI/LLM security guardrail proxy built in Python. Designed to sit **outside** the LLM trust boundary to enforce prompt-injection defense, PII/secret redaction, least-privilege tool allowlisting, automated adversarial red-teaming, and SIEM-ready structured telemetry for **Splunk**.

## Problem Statement
Organizations deploying internal AI assistants (e.g., RAG ticket triage, operational support bots) cannot rely on system prompts alone as a security boundary. This lab demonstrates how to implement **Zero Trust API security guardrails** around an untrusted model and stream every decision (`ALLOW`, `REDACT`, `BLOCK`) to a SIEM/SOAR pipeline.

## Architecture Overview
```text
User Prompt ──► [ Input Screening ] ──► [ PII / Secret Redaction ] ──► LLM / Agent
                                                                           │
Splunk SIEM ◄── [ JSONL Telemetry ] ◄── [ Output & Tool Allowlist Gate ] ◄─┘
```

## Security Controls Implemented
| Control | Description | Threat Mitigated |
| :--- | :--- | :--- |
| **Input Screening** | Detects instruction overrides, jailbreaks, and indirect prompt injection patterns before inference. | OWASP LLM01: Prompt Injection |
| **PII & Secret Redaction** | Redacts emails, SSNs, phone numbers, and API keys/tokens on both input and output paths. | OWASP LLM06: Sensitive Info Disclosure |
| **Tool Allowlist Gate** | Deterministic policy check (`config/policy.yaml`) validating requested tool names and parameters. | Least Privilege / Zero Trust |
| **Adversarial Red Teaming** | Automated test harness (`src/run_red_team.py`) evaluating benign vs. malicious payloads. | Continuous Security Auditing |
| **SIEM Telemetry** | Structured JSONL logs (`logs/guardrail_events.jsonl`) with ready-to-run Splunk SPL detections. | Monitoring & Incident Response |

## Repository Structure
- `config/policy.yaml` — Security policy (allowlisted tools, injection rules, PII regex patterns)
- `src/guardrail_proxy.py` — Core Python guardrail wrapper
- `src/run_red_team.py` — Automated adversarial testing script
- `tests/attack_payloads.json` — Benign, injection, PII, and unauthorized tool test cases
- `splunk/detections.spl` — Splunk SPL queries for detection & alerting

