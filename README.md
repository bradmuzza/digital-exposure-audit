# Digital Exposure Audit

**Public beta.** A free, MIT-licensed skill for checking your own digital exposure. It checks reported email breaches, possible accounts, public usernames and search visibility, then explains what was found, where it came from and what to do next. No API keys or Docker are required.

The default output is a **PDF, plain-text report and Markdown report**, plus an account checklist CSV. The assistant also explains the key results directly in chat. You can read the files without a local web server. An interactive HTML dashboard remains available with `--html`.

## Install in Codex

Ask Codex:

> Use skill-installer to install skills/digital-exposure-audit from https://github.com/bradmuzza/digital-exposure-audit. Then help me audit my own email and usernames.

Alternatively, clone this repository and copy the `skills/digital-exposure-audit` folder into your supported local skills directory. Restart the host if it requires that to discover a new skill. The skill needs Python 3.10+ and an assistant with browser and native web-search tools. See [Codex skills documentation](https://developers.openai.com/codex/skills).

Install the optional live-tool and PDF dependencies in an isolated environment:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

On Windows use `.venv\Scripts\python.exe`. The pinned packages are Sherlock, User Scanner and ReportLab. Use that environment's Python to run the audit. Missing tools are listed as unavailable; plain-text and Markdown reporting still work with the Python standard library.

Ask:

> Audit my own digital exposure using the email and usernames I provide. Show what was planned, what ran, the exact searches and what they returned. Give me a readable report, an account list and appropriate actions to take.

The assistant reuses information and permission already supplied. Otherwise it collects scope once. Optional settings, such as whether your accounts have two-factor authentication, remain unknown when omitted. Never supply passwords to the assistant.

## What it checks

| Check | What a result means | Limits |
|---|---|---|
| Have I Been Pwned (HIBP) | The official website listed your email in a reported incident | This is not inspection of leaked records or proof your current password is exposed |
| Sherlock | A public profile may use your supplied username | GitHub, Reddit, Instagram and YouTube; a match does not prove ownership |
| [User Scanner](https://github.com/kaifcodec/user-scanner) | A service appeared to recognise your email | Five reviewed services: GitHub, Gravatar, Hugging Face, Pinterest and Atlassian; no complete account inventory is promised |
| Public search | Results for the exact email, PDF, XLSX, username and optional owned-domain queries | Uses the host search provider, not necessarily Google; no returned results is not proof of absence |
| Optional owner review | Local password check, password reuse, second sign-in step, account inventory and backend controls | These cannot be established by a public email scan |

User Scanner is limited to five reviewed modules. It does not run its entire advertised catalogue, send password-reset emails, create accounts, follow discovered identities, or enable proxies. In the live self-audit, three services returned no registration signal and two could not be checked. No email-linked account was confirmed. A positive registration signal still needs owner confirmation. See [account-discovery details](skills/digital-exposure-audit/references/account-discovery.md).

## Understand the report

- **What was found and where:** incident name, original type of exposure when established, the actual source checked, information categories and a source link. A reported dataset is not called a spreadsheet unless evidence supports that format.
- **Account list:** every attempted site, possible accounts, no-match responses and unavailable checks. Confirmed inventory stays separate.
- **Exact searches and pages read:** the query, provider, returned results and whether source pages were actually verified. A snippet is not a verified document.
- **Named check list:** what was planned, completed, partly completed, skipped or unavailable, and why.
- **All eight risk indicators:** the evidence, unknowns, points added and next step for each. Scores are priorities for follow-up, not a probability of being hacked. Unknowns do not count as safe.
- **Appropriate actions:** what to do, when it applies and how to confirm it is done. Fixing your account does not erase historical breach entries.

## Beta testing status

Live integrations have been exercised in Codex on macOS. HIBP positive and negative responses, actual Sherlock execution, native searches, User Scanner and local PDF generation have been tested. Blocked providers remain visible. Automated regression tests run in GitHub Actions; they use synthetic data and never submit personal identifiers.

The live User Scanner run did **not** produce a positive registration result, so a live positive case remains unverified. Claude Code, ChatGPT installation and actual iPhone viewing have not been device-tested. The PDF and text formats are portable; that is not a claim of iPhone device testing. See [exact live validation](docs/LIVE_VALIDATION.md).

Report bugs using fictional identifiers, tool versions and the failing step. Do not upload your email, account list, private report or browser receipts to a public issue.

## Execution and existing features

The host assistant runs the browser/search tools and saves observations. Python combines those with local scanners. Running Python alone cannot perform browser/search checks; it records missing observations clearly. See the [execution contract](skills/digital-exposure-audit/references/execution.md).

```sh
.venv/bin/python skills/digital-exposure-audit/scripts/live_audit.py private/scope.json private/plan.json --plan
# The assistant executes the browser/search plan and saves private/receipts.json.
.venv/bin/python skills/digital-exposure-audit/scripts/live_audit.py private/scope.json private/audit --evidence private/receipts.json
# Add --html only if you also want the interactive dashboard.
```

All legacy interfaces remain: `password_check.py`, `report.py`, `dashboard.py` and `run_audit.py`. Their original scoring, owner-side backend review, aggregate account inventory and offline reporting are retained. A personal audit does not run active backend scans. Legacy official-page launchers are not represented as completed live integrations.

## Tests and publication

```sh
python3 -m unittest discover -s tests -v
node --test tests/browser_checks.test.js
```

PDF tests additionally use the pinned ReportLab dependency and `pypdf==7.3.1`. The original 25 tests remain unchanged. See `docs/live-validation.json` for current totals and coverage.

Private reports, scope and receipts are ignored by Git. The source export script uses an explicit allowlist and a live-test gate:

```sh
python3 scripts/prepare_publication.py ../Digital-Exposure-Audit-tested-source.zip
```

A source change invalidates the recorded fingerprint. Retest affected integrations before updating the attestation or publishing. The gate checks the maintainer's record; it cannot independently prove live remote results. This update does not create a version tag or GitHub Release.

HIBP results are attributed to [Have I Been Pwned](https://haveibeenpwned.com/). Read [provider access](skills/digital-exposure-audit/references/providers.md) and [privacy guidance](SECURITY.md). This skill is for individual authorised self-audits, not bulk lookups or retrieval of leaked credentials.

Start with `audit-summary.pdf` or `audit-summary.txt` for a shorter reading copy. `audit-report.pdf` and its text/Markdown equivalents contain the detailed findings and sources. The account checklist is `accounts.csv`.
