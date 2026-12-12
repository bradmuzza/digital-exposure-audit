# Digital Exposure Audit

An MIT-licensed AI skill for authorised self-audits. Uses free browser email checks, Sherlock public username signals and the assistant's native web search. Generates a private interactive HTML dashboard, evidence JSON and remediation Markdown. No API-key configuration or container runtime.

This working source repairs v1.5; it does not increment the release version. The live browser integration, native search and Sherlock execution have been tested on Codex on macOS. See `docs/LIVE_VALIDATION.md` for exact coverage and limitations. A successful self-audit is not a promise that every provider will allow every future request.

## Install

The portable skill is `skills/digital-exposure-audit`. Copy it to your supported Codex or Claude Code skills directory. In ChatGPT, use a supported skill/project workflow with browser and search tools; attaching a ZIP alone does not create executable tools. Installation and live execution on Claude Code and ChatGPT have not been validated.

Core reports need Python 3.10+. Install the optional Sherlock integration in an isolated environment:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

On Windows use `.venv\Scripts\python.exe`. No administrator permissions or globally installed packages are required. The official package is `sherlock-project`, pinned to the live-tested version. Host browser and search tools provide the other integrations; Python does not silently launch a separate browser or scrape search engines.

Ask: **Audit my own digital exposure using the email and usernames I supply, run the available checks and produce a private dashboard.**

The assistant collects scope once or reuses supplied scope, runs the plan, executes browser/search checks, and completes the report even when providers are unavailable. No account signup, report-email subscription, or recurring monitoring is performed.

## How execution works

See [execution contract](skills/digital-exposure-audit/references/execution.md). The host agent runs browser and search tools, saves observed receipts, then runs the local consolidator. This is an agent-orchestrated workflow; running Python alone without browser/search receipts produces explicit unavailable results.

```sh
.venv/bin/python skills/digital-exposure-audit/scripts/live_audit.py private/scope.json private/plan.json --plan
# The assistant executes the planned browser and search checks and saves private/receipts.json.
.venv/bin/python skills/digital-exposure-audit/scripts/live_audit.py private/scope.json private/audit --evidence private/receipts.json
```

The report distinguishes provider-observed breach categories, public source verification, unverified username candidates and owner-reported controls. A username match carries zero risk points. Scores reuse the original transparent 0–100 priority rules and retain unknown coverage. Breach data categories describe the incident, not necessarily the current password or every individual's record.

HIBP data is attributed to [Have I Been Pwned](https://haveibeenpwned.com/). Read the [provider access guide](skills/digital-exposure-audit/references/providers.md). Only individual authorised self-audits are supported; no bulk lookup, leaked-credential retrieval or private account enumeration.

## Existing features retained

- `password_check.py`: privacy-preserving single-password check, operated by the owner in an independent trusted terminal; never give a password to the assistant.
- `report.py`: original sanitised personal report and scoring schema.
- `dashboard.py`: original combined personal and owner-side backend review dashboard.
- `run_audit.py`: original offline dashboard generation, aggregate inventory and optional official-page launchers. These launchers are explicitly not live lookup integrations.
- Account inventory, MFA/unique-password indicators and backend categories remain available through optional live-scope fields.

The original CLI commands and all 25 original tests are retained. No active backend scan is implied by a personal email audit. See [backend review](skills/digital-exposure-audit/references/backend-review.md).

## Tests

```sh
python3 -m unittest discover -s tests -v
node --test tests/browser_checks.test.js
```

Unit tests use synthetic data and mocked failures. Live results are stored under ignored `private/`, separately from tests. CI never submits personal identifiers. Dashboard interactions are also checked through the host browser during live validation.

## GitHub publication

Keep private scope, receipts, source links, browser data and audit reports out of Git. `scripts/prepare_publication.py` exports an explicit source allowlist only after checking the live-validation gate and source fingerprint. It does not create a GitHub repository, tag, release, or upload anything.

```sh
python3 scripts/prepare_publication.py ../Digital-Exposure-Audit-tested-source.zip
```

The export includes code, tests, synthetic examples, the MIT licence, privacy guidance and an identifier-free live-validation summary. Review the staged diff before publishing. Any functional change invalidates the live-test fingerprint and requires retesting the affected integration. Release remains gated if required live tests are untested or failed.

Official project references: [Sherlock installation](https://sherlockproject.xyz/installation), [Claude skills](https://code.claude.com/docs/en/skills), [OpenAI skills](https://developers.openai.com/plugins/concepts/skills).
