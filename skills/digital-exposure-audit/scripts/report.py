#!/usr/bin/env python3
"""Offline report from strictly typed, non-identifying inputs."""
import json
import sys

FIELDS = {
    "self_audit", "password", "email_breaches", "email_credentials_exposed",
    "email_identity_or_financial_exposed", "public_contact_exposed",
    "public_sensitive_exposed", "mfa_enabled", "passwords_unique"
}
RULES = [
    ("password", "found", 40, "Password found in corpus", "Replace immediately wherever used; use unique generated passwords."),
    ("email_breaches", "positive", 10, "Email appears in breach history", "Review affected accounts privately and watch for suspicious messages."),
    ("email_credentials_exposed", True, 20, "Credential exposure reported", "Reset affected credentials and revoke unfamiliar sessions."),
    ("email_identity_or_financial_exposed", True, 25, "Identity or financial exposure reported", "Contact affected institutions promptly and follow their fraud advice."),
    ("public_contact_exposed", True, 10, "Unintended public contact exposure", "Request removal at the source and review Google removal options."),
    ("public_sensitive_exposed", True, 25, "Unintended sensitive public exposure", "Request prompt removal from the source; seek identity protection support if needed."),
    ("mfa_enabled", False, 20, "Important accounts lack MFA", "Enable passkeys or authenticator-based MFA where supported."),
    ("passwords_unique", False, 15, "Password reuse reported", "Use a password manager and replace repeated passwords with unique ones."),
]
SOURCES = {
    "password": "https://haveibeenpwned.com/Passwords",
    "email_breaches": "https://haveibeenpwned.com/",
    "email_credentials_exposed": "https://haveibeenpwned.com/",
    "email_identity_or_financial_exposed": "https://haveibeenpwned.com/",
    "public_contact_exposed": "https://support.google.com/websearch/answer/9673730",
    "public_sensitive_exposed": "https://support.google.com/websearch/answer/9673730"
}

def validate(data):
    if not isinstance(data, dict) or set(data) != FIELDS or data["self_audit"] is not True:
        raise ValueError("Expected a complete sanitised self-audit object")
    if data["password"] not in ("found", "not_found", "unchecked"):
        raise ValueError("Invalid password status")
    n = data["email_breaches"]
    if n is not None and (type(n) is not int or not 0 <= n <= 100000):
        raise ValueError("Invalid breach count")
    for k in FIELDS - {"self_audit", "password", "email_breaches"}:
        if data[k] is not None and type(data[k]) is not bool:
            raise ValueError("Expected boolean or null")
    if n == 0 and any(data[k] is True for k in ("email_credentials_exposed","email_identity_or_financial_exposed")):
        raise ValueError("Inconsistent email result")
    if n is None and any(data[k] is not None for k in ("email_credentials_exposed","email_identity_or_financial_exposed")):
        raise ValueError("Email categories require a completed email check")

def assess(data):
    validate(data)
    unknown = []
    findings = []
    for key, expected, points, label, action in RULES:
        value = data[key]
        if value is None or value == "unchecked":
            unknown.append(key)
            continue
        applies = value > 0 if expected == "positive" else value == expected
        if applies:
            findings.append((points, key, label, action))
    findings.sort(reverse=True)
    total = min(100, sum(f[0] for f in findings))
    band = "urgent" if total >= 70 else "high" if total >= 40 else "moderate" if total >= 20 else "low observed points"
    return (None if len(unknown) == len(RULES) else total,
            "not assessed" if len(unknown) == len(RULES) else band, findings, unknown)

def render(data):
    score, band, findings, unknown = assess(data)
    lines = ["# Digital Exposure Audit", "", "Evidence: user-reported, not independently verified.",
             "", f"Priority index: {score if score is not None else 'not assessed'}/100 ({band})" if score is not None else "Priority index: not assessed",
             f"Coverage: {len(RULES)-len(unknown)} of {len(RULES)} indicators known.", "",
             "This is a heuristic priority index, not a probability. Missing checks do not imply protection.", ""]
    if unknown:
        lines += ["**Partial assessment:** " + ", ".join(k.replace("_", " ") for k in unknown), ""]
    lines += ["## Findings and next steps", ""]
    if not findings:
        lines += ["No confirmed adverse indicators in the information supplied. This does not establish safety.", ""]
    for points, key, label, action in findings:
        lines += [f"- **{label} (+{points}):** {action}" + (f" [Provider]({SOURCES[key]})" if key in SOURCES else " (Review your account settings.)")]
    lines += ["", "## Check summaries", "", f"- Password status: {data['password']}",
              f"- Email breach count: {data['email_breaches'] if data['email_breaches'] is not None else 'unchecked'}",
              "- [Email check](https://haveibeenpwned.com/)",
              "- [Personal information review](https://support.google.com/websearch/answer/12719076)",
              "", "Keep personal evidence in private notes. Recheck after remediation; unresolved indicators remain unknown.", ""]
    return "\n".join(lines)

def main():
    if len(sys.argv) != 2:
        print("Usage: report.py sanitised.json", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as f:
            raw = f.read(16385)
        if len(raw) > 16384:
            raise ValueError("Input too large")
        print(render(json.loads(raw)))
        return 0
    except (OSError, ValueError, TypeError):
        print("Invalid or unreadable sanitised report input. No report generated.", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
