---
name: digital-exposure-audit
description: Run an authorised self-audit of email breach history, public username matches and search visibility, with a private interactive evidence dashboard, transparent risk scores and remediation. Retains local password checking and owner-side backend review.
---

# Digital Exposure Audit

## One intake, then complete the audit

Reuse identifiers and authorisation already supplied in this conversation or an explicitly referenced prior audit. Otherwise collect scope in one bundled request: own email address(es), known usernames, optional owned domains, and self-audit authorisation. Existing authorisation does not require reconfirmation. Omitted optional controls remain unknown. Never request plaintext passwords, password hashes, authentication codes for storage, or API keys. Do not infer usernames from an email local part.

Save one private scope JSON; see [execution](references/execution.md). Run the plan, then execute each planned check using the environment's supported tools. Do not ask the user to operate normal checks that the host can perform. Missing browser, search, dependencies, provider verification, blocked sites and timeouts become unavailable check records; continue the remaining checks and produce the dashboard. Never bypass a challenge or collect leaked records.

## Live checks

- **Email:** use the official HIBP website through the host browser. Load `scripts/browser_checks.js` into the supported browser runtime and call `exposureBrowser.collectHibp(tab, plan, check)` on a fresh tab. The helper submits the authorised address, waits for visible results and extracts incident names, source links and data categories. Opening a page is not a completed check. Use the host's browser policy; do not replace its supported runtime with another automation framework. Read [providers](references/providers.md) before first use. If helpers cannot be loaded, perform the same visible interactions with the native browser tool and create the same receipt from observed data.
- **Public visibility:** automatically execute the planned quoted identifier, PDF/XLSX and owned-domain queries using the host's native web search. Batch queries within host limits. Read [search review](references/search-review.md). Preserve result URLs privately; validate relevant public source pages before calling a finding source-verified. Empty search results do not establish absence of exposure.
- **Usernames:** `scripts/live_audit.py` runs the installed Sherlock CLI automatically for explicitly supplied usernames. It limits the default set to GitHub, Reddit, Instagram and YouTube, uses local site definitions and a timeout, parses CSV, and records each site's outcome. Matches are unverified candidates, not account ownership proof or risk by themselves. Missing dependencies never stop the report.
- **Passwords:** preserve `scripts/password_check.py`. The owner runs this independently in a trusted local terminal, outside the assistant, and shares only found/not_found/unchecked. Never enter real passwords in an agent terminal. Do not block the audit waiting for this optional check.
- **Inventory and backend:** retain aggregate account inventory and [owner-side review](references/backend-review.md). Run no active scan without explicit asset scope. Do not silently infer ownership or successful security tests.

## Finish and verify

Use `scripts/live_audit.py scope.json private/output --evidence private/receipts.json` to combine the browser/search receipts, run Sherlock, and write private HTML, JSON and Markdown. Invalid or stale evidence is rejected and listed as a gap. No scoring from username matches or search visibility alone. Provider data classes describe incidents; they do not prove a current password or every individual record was exposed.

Open the dashboard using the host's file preview or a loopback-only static server. Verify findings, filters, expand/collapse and source links. Give the user the private report and the priority actions. Do not publish their audit, identifiers or receipts. The source publication workflow uses an allowlist and requires a current live-test record; see the repository README. No release claim based solely on mocked tests.

Legacy offline `scripts/report.py`, `scripts/dashboard.py` and `scripts/run_audit.py` interfaces remain available. Their owner-reported inputs remain distinct from live provider evidence. New live workflow requires host browser and web-search capabilities; it is an agent skill, not a standalone unattended breach API.
