---
name: digital-exposure-audit
description: Run an authorised self-audit of email breach history, public username matches and search visibility, with readable PDF, text and chat reports, a possible-account list, transparent risk scores and appropriate actions. Retains local password checking and owner-side backend review.
---

# Digital Exposure Audit

## One intake, then complete the audit

Reuse identifiers and authorisation already supplied in this conversation or an explicitly referenced prior audit. Otherwise collect scope in one bundled request: own email address(es), known usernames, optional owned domains, and self-audit authorisation. Existing authorisation does not require reconfirmation. Omitted optional controls remain unknown. Never request plaintext passwords, password hashes, authentication codes for storage, or API keys. Do not infer usernames from an email local part.

Save one private scope JSON; see [execution](references/execution.md). Run the plan, then execute each planned check using the environment's supported tools. Do not ask the user to operate normal checks that the host can perform. Missing browser, search, dependencies, provider verification, blocked sites and timeouts become unavailable check records; continue the remaining checks and produce the readable report. Never bypass a challenge or collect leaked records.

## Local dependencies

The portable skill works without repository-root files. Create a private virtual environment and install the tested optional packages there:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install sherlock-project==0.16.2 user-scanner==1.5.2.7 reportlab==5.1.3
```

Use that Python for `scripts/live_audit.py`. On Windows use `.venv\Scripts\python.exe`. If installation is unavailable, continue with browser/search receipts and plain-text reporting; list scanner/PDF limitations. No API keys or Docker are needed.

## Live checks

- **Email:** use the official HIBP website through the host browser. Load `scripts/browser_checks.js` into the supported browser runtime and call `exposureBrowser.collectHibp(tab, plan, check)` on a fresh tab. The helper submits the authorised address, waits for visible results and extracts incident names, source links and data categories. Opening a page is not a completed check. Use the host's browser policy; do not replace its supported runtime with another automation framework. Read [providers](references/providers.md) before first use. If helpers cannot be loaded, perform the same visible interactions with the native browser tool and create the same receipt from observed data.
- **Public visibility:** automatically execute the planned quoted identifier, PDF/XLSX and owned-domain queries using the host's native web search. Batch queries within host limits. Read [search review](references/search-review.md). Preserve result URLs privately; validate relevant public source pages before calling a finding source-verified. Empty search results do not establish absence of exposure.
- **Usernames:** `scripts/live_audit.py` runs the installed Sherlock CLI automatically for explicitly supplied usernames. It limits the default set to GitHub, Reddit, Instagram and YouTube, uses local site definitions and a timeout, parses CSV, and records each site's outcome. Matches are unverified candidates, not account ownership proof or risk by themselves. Missing dependencies never stop the report.
- **Email account discovery:** use the pinned User Scanner adapter for the five reviewed services. Read [account discovery](references/account-discovery.md). Explain the service list during the single intake; reuse existing self-audit authorisation. Set `account_discovery: false` if excluded. A registration signal is a possible account, never confirmed ownership. Do not run the full upstream catalogue or notifying modules.
- **Passwords:** preserve `scripts/password_check.py`. The owner runs this independently in a trusted local terminal, outside the assistant, and shares only found/not_found/unchecked. Never enter real passwords in an agent terminal. Do not block the audit waiting for this optional check.
- **Inventory and backend:** retain aggregate account inventory and [owner-side review](references/backend-review.md). Run no active scan without explicit asset scope. Do not silently infer ownership or successful security tests.

## Finish and verify

Use `scripts/live_audit.py scope.json private/output --evidence private/receipts.json` to combine browser/search receipts and run Sherlock and User Scanner. Default outputs are PDF (when ReportLab is installed), Markdown, plain text, account CSV, remediation and private JSON. HTML is optional via `--html`; do not make a loopback HTML page the sole deliverable. Give the key results and actions directly in chat and attach the readable files so the user can read them on a phone. Never claim device testing that was not performed.

Explain each finding in plain language: what was found, where this audit observed it, the reported original source type, information categories, source link, time and limitations. Say “HIBP reports a list of stolen email/password pairs” when supported; never invent a spreadsheet, data dump inspection or current password exposure. Distinguish verification of a provider response from verification of the underlying incident. Unknown incident origins stay unknown.

Show the exact search queries and returned results, including zero hits, and which source pages were actually verified. Name every planned check and its result; show site-level partial failures and why. List all eight risk indicators, what is known or unknown, source and points. Keep unplanned modules separate from failed checks. Include appropriate actions with when they apply, practical steps and how to confirm completion. Account candidates add no risk points and do not populate the owner-confirmed inventory.

Invalid or stale observations are rejected and listed as gaps. Test PDF text completeness and visually inspect pages; if HTML was requested, verify filters and expand/collapse through the host browser. Do not publish identifiers, private reports or receipts. The source publication allowlist and current live-test fingerprint gate remain mandatory; no release claim based solely on mocked tests.

Legacy offline `scripts/report.py`, `scripts/dashboard.py` and `scripts/run_audit.py` interfaces remain available. Their owner-reported inputs remain distinct from live provider evidence. New live workflow requires host browser and web-search capabilities; it is an agent skill, not a standalone unattended breach API.

Start with `audit-summary.pdf` or `audit-summary.txt` for a shorter reading copy. `audit-report.pdf` and its text/Markdown equivalents contain the detailed findings and sources. The account checklist is `accounts.csv`.
