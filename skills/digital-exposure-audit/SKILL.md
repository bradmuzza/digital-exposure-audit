---
name: digital-exposure-audit
description: Run an authorised self-audit with full Sherlock username discovery, User Scanner email account checks, browser breach history and public searches. Produce a complete private HTML dashboard with every service outcome, source observations, risk indicators and appropriate actions.
---

# Digital Exposure Audit

## Complete first-time setup

When the user asks to download, install and run this skill, finish that workflow rather than returning manual download steps. Download the public repository and copy the whole `skills/digital-exposure-audit` directory into the current host's personal skills directory (`~/.agents/skills/` for Codex; `~/.claude/skills/` for Claude Code). Preserve any existing local customisations instead of overwriting them blindly. Read the installed SKILL.md and invoke its scripts directly in the same conversation; automatic host rediscovery may need a restart, but running the scripts does not.

Check for a compatible Python 3.10+ interpreter. If missing, use an available package manager to install one through normal host permissions, or give the exact missing prerequisite when the environment cannot install it. The portable launcher installs the pinned scanners and reporting libraries itself. Do not ask the user to install each tool manually. Verify setup with `--prepare` and the prepared interpreter's `--doctor`, then continue into the authorised audit. Keep setup failures distinct from completed scans and finish a partial report when only some checks are available.

## One intake

Reuse email identifiers and self-audit permission already supplied. Otherwise collect the requested identifiers and authorisation in one request. Ask for usernames only when the user requests username discovery; an email-only audit uses User Scanner and email/search checks without Sherlock. Do not infer usernames from emails or reuse a username from another task just because it is available. Explicitly supplied usernames for the current audit are in scope. Explain that the full email scan sends the queried email to services; notification-sending checks stay disabled. Do not ask for passwords, API keys or repeated permission. Omitted owner-side controls remain unknown. Read [privacy](references/privacy.md) when explaining traceability.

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
- Run Sherlock only for requested, explicitly supplied usernames. Leave `usernames` empty or absent for an email-only scan; it will not run.
- **Email breach history:** use the official HIBP page through the host's supported browser. `scripts/browser_checks.js` collects visible count/cards. Opening a URL alone is not a completed check. Follow [provider access](references/providers.md). If the host has no browser, record unavailable; scanners and reports still run.
- **Public searches:** execute planned exact email, PDF, XLSX, username and owned-domain queries through the host's native search. Preserve exact private queries and returned links. Read public source pages before marking them verified; zero results do not establish absence. Follow [search review](references/search-review.md).
- **Browser supplementation:** for an unavailable Instagram result, inspect the official public profile using `scripts/site_browser_checks.js`; retain the failed CLI attempt. `--browser-evidence` imports scoped, timestamped observations. Do not submit login/Continue, recovery or signup forms to discover accounts: they can send emails. An already observed explicit account page may be recorded without repeating the action. See [execution](references/execution.md).

A successful tool process can still contain unavailable sites. Report both facts. Never mark all sites successful from exit code zero. Do not bypass CAPTCHAs, retrieve leaked credentials or open private account records.

## Explain and deliver

Make `dashboard.html` the primary output. Use the bundled renderer’s coordinated liquid-glass banner, tabs, panels and cards, with near-opaque reading surfaces, reduced-transparency fallbacks and plain print output. Its default **Summary** tab shows, in order: an alphabetical list of accounts found via email (labelled possible matches), possible breaches with short everyday explanations and information types, public search results grouped by search, then what to fix and how. Link each incident to its report, each search to its saved query in Details and each listing to its source. Distinguish verified pages from unverified listings. Explain that information types describe the whole incident and may differ for an individual. Name the actual search provider; host search is not a direct Google check. Put scores, counts of checks, exact queries/search operators, source observations, password formats, every service outcome and testing limitations in a separate **Details** tab. Keep its service table searchable by service/reason and filterable by tool and outcome. The dashboard is a self-contained file for opening on a PC, with no server, login or external assets required. Give the actual HTML file, not only a temporary loopback URL.

Show a prominent **email account list**, with a named card for each possible email-linked account and its source. Count User Scanner signals separately from retained browser evidence. Never combine username matches into the email-account count or call possible matches the total number of accounts the owner has. Keep any separately requested username results identifiable by tool in the complete outcome table.

Include **Passwords and changes**: name the incidents reporting password categories, explain the reported format when a public source establishes it, and state which old/reused passwords to replace and when. Do not invent the password's value, length, characters or current exposure from an email listing. Separate current-password status from incident history. The owner can run the existing local password helper privately and share only its status; never add a password entry field to the dashboard or ask for one in chat.

PDF, Markdown, plain text, account CSV and private JSON remain supporting exports. `--no-html` explicitly requests these without a dashboard; the older `--html` flag remains supported. For a presentation-only change, reformat saved results without rescanning: `python3 /path/to/skill/scripts/live_dashboard.py private/audit/findings.json private/new-dashboard.html`. Preserve all original observation times and state that no new scan occurred.

Explain what was found, where this audit observed it, the reported original source type, information categories, source link and limitations. A HIBP listing is not inspection of a leaked spreadsheet or proof that a current password is exposed. Unknown origins stay unknown. Tool account signals are possible matches, never confirmed ownership or risk points by themselves.

Show all planned checks, actual site counts, failures, intentional skips and invalid username formats. List all eight risk indicators with known/unknown status, evidence, points and the next step. Include appropriate actions, when they apply and how to confirm completion. Verify dashboard filters, counts, detail panels and downloads. Verify PDF layout when delivering it. Do not claim platform/device testing that did not occur.

## Existing optional features

Preserve the legacy `password_check.py`, `report.py`, `dashboard.py` and `run_audit.py` interfaces. The owner runs password checks independently in a trusted terminal and shares only found/not_found/unchecked. Retain aggregate account inventory, MFA/password-reuse assessments and [owner-side backend review](references/backend-review.md). No active backend scan without explicit asset scope.

Keep scope, receipts and reports private. Publication requires the source allowlist and current live-test fingerprint. Retest changed integrations before publishing; mocked tests alone do not establish a working live integration.
