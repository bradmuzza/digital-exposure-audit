---
name: digital-exposure-audit
description: Run an authorised self-audit with full Sherlock username discovery, User Scanner email account checks, browser breach history and public searches. Produce private PDF/text reports with account lists, verified source observations, risk indicators and appropriate actions.
---

# Digital Exposure Audit

## One intake

Reuse identifiers and self-audit permission already supplied. Otherwise collect own email addresses, known usernames, optional owned domains and authorisation in one request. Explain that the full email scan sends the queried email to services; notification-sending checks stay disabled. Do not infer usernames from email addresses or ask for passwords, API keys or repeated permission. Omitted owner-side controls remain unknown. Read [privacy](references/privacy.md) when explaining traceability.

Save one private scope JSON. Use paths relative to this installed skill folder, not the current project or repository root. Resolve the script paths from this SKILL.md location. The skill is self-contained and follows the standard Codex/Claude Code skill format.

## Run the actual tools

Use the portable launcher, which prepares a private virtual environment with pinned dependencies when necessary:

```sh
python3 /path/to/this/skill/scripts/audit.py private/scope.json private/plan.json --plan
python3 /path/to/this/skill/scripts/audit.py private/scope.json private/audit --evidence private/receipts.json
```

On Windows use `py -3`. For setup diagnosis, `scripts/audit.py --doctor` checks the current interpreter; `--prepare private/tools` installs and verifies the pinned tools. If network or installation is unavailable, record that limitation and use `--offline` to produce a partial report from available observations.

- **User Scanner:** runs the full terminal workflow: 220 email-service modules in the pinned version. Do not reintroduce a five-site limit. `--allow-loud`, recursive cross-scanning, aliases and proxy rotation are not enabled. Upstream notification-capable checks are explicitly skipped. See [account discovery](references/account-discovery.md).
- **Sherlock:** runs all 462 bundled public-site definitions with upstream's ordinary NSFW exclusions. Do not add a four-site limit. Keep invalid username formats separate from access errors. A 403 or rate-limit response is unknown even when upstream says “not found.”
- **Email breach history:** use the official HIBP page through the host's supported browser. `scripts/browser_checks.js` collects visible count/cards. Opening a URL alone is not a completed check. Follow [provider access](references/providers.md). If the host has no browser, record unavailable; scanners and reports still run.
- **Public searches:** execute planned exact email, PDF, XLSX, username and owned-domain queries through the host's native search. Preserve exact private queries and returned links. Read public source pages before marking them verified; zero results do not establish absence. Follow [search review](references/search-review.md).
- **Browser supplementation:** for an unavailable Instagram result, inspect the official public profile using `scripts/site_browser_checks.js`; retain the failed CLI attempt. `--browser-evidence` imports scoped, timestamped observations. Do not submit login/Continue, recovery or signup forms to discover accounts: they can send emails. An already observed explicit account page may be recorded without repeating the action. See [execution](references/execution.md).

A successful tool process can still contain unavailable sites. Report both facts. Never mark all sites successful from exit code zero. Do not bypass CAPTCHAs, retrieve leaked credentials or open private account records.

## Explain and deliver

Default output is PDF, Markdown, plain text, account CSV and private JSON. Give a concise chat summary and the readable files. HTML is optional with `--html`; never make a loopback dashboard the only deliverable. `accounts.csv` and `account-checks.txt` contain every site and reason; the reading copies focus on actionable findings.

Explain what was found, where this audit observed it, the reported original source type, information categories, source link and limitations. A HIBP listing is not inspection of a leaked spreadsheet or proof that a current password is exposed. Unknown origins stay unknown. Tool account signals are possible matches, never confirmed ownership or risk points by themselves.

Show all planned checks, actual site counts, failures, intentional skips and invalid username formats. List all eight risk indicators with known/unknown status, evidence, points and the next step. Include appropriate actions, when they apply and how to confirm completion. Verify PDF text/layout and, when requested, dashboard controls. Do not claim platform/device testing that did not occur.

## Existing optional features

Preserve the legacy `password_check.py`, `report.py`, `dashboard.py` and `run_audit.py` interfaces. The owner runs password checks independently in a trusted terminal and shares only found/not_found/unchecked. Retain aggregate account inventory, MFA/password-reuse assessments and [owner-side backend review](references/backend-review.md). No active backend scan without explicit asset scope.

Keep scope, receipts and reports private. Publication requires the source allowlist and current live-test fingerprint. Retest changed integrations before publishing; mocked tests alone do not establish a working live integration.
