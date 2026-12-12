# Execution contract

## Scope once

Save a private JSON file:

```json
{"self_audit":true,"emails":["owner@example.com"],"usernames":["my_public_handle"],"domains":[]}
```

Use only identifiers the owner supplied. At most five distinct identifiers per category are supported. `account_discovery: false` explicitly excludes email account discovery. Optional `personal` uses the complete legacy sanitised schema in `report.py`; optional `backend` uses `dashboard.py`; optional `inventory` is `{confirmed_accounts: integer, unused_accounts: integer}`. Do not include real passwords, hashes or authentication credentials.

## Portable invocation

Resolve scripts relative to the installed skill, not the current working directory:

```sh
python3 /path/to/skill/scripts/audit.py private/scope.json private/plan.json --plan
# Host assistant runs the browser/search checks and records observations.
python3 /path/to/skill/scripts/audit.py private/scope.json private/audit --evidence private/receipts.json
```

The launcher checks Python and dependency versions and prepares a private virtual environment if needed. `--prepare private/tools` installs in an explicit location; `--doctor` diagnoses the current interpreter. Python 3.10+ and access to the package registry are needed for setup. Existing global scanners are not silently upgraded. `--offline` avoids scanner calls and dependency installation; `--html` adds the optional dashboard. Output directories must be new.

## Host observations

The plan contains a scope fingerprint, stable check IDs, names, purposes and private queries. Execute the HIBP form through the supported host browser, using `browser_checks.js`. Record only visible counts, incident links and data categories. Native search receipts use `method: host-web-search` and `results` entries with `title`, `url`, `verification: snippet_only | source_verified`. Mark source_verified only after reading the public source and confirming the relevant identifier. A query that returns no hits has `results: []` and does not clear exposure indicators.

All receipts include `run_id`, `check_id`, `kind`, `provider`, `status`, `observed_at`, `reason` and the method-specific fields. Use `live_audit.receipt()` and `validate_receipt()` rather than inventing alternate schemas. Observations older than 24 hours, mismatched scopes, duplicates and inconsistent counts are rejected. Receipts are trusted host observations, not cryptographic attestations.

If browser/search tools are unavailable in the host, do not pretend those lookups happened. Record the gaps; the local scanners and readable report still run.

## Full scanner receipts

Current account receipts use `method: user-scanner-cli`, `package_version: 1.5.2.7` and all 220 catalogue rows. Current username receipts use `method: sherlock-cli-full` and all 462 public-site rows. Each site has `site`, `status`, `url`, `reason`. Candidates, no-signal outcomes, unavailable responses, notification skips and invalid username formats are distinct. Missing CLI rows remain unavailable; rejected formats become `not_applicable`. An exit code of zero never means every site succeeded.

The normal email CLI has no `--allow-loud`, recursive pivots or proxy rotation. Sherlock has no four-site restriction and retains its usual NSFW exclusions. Both are bounded in duration. Old `user-scanner-library` and `sherlock-cli` receipts remain readable and are explicitly labelled as historical limited runs.

## Browser supplementation

For blocked Instagram username lookups, `site_browser_checks.js` can inspect the ordinary public profile. It requires the exact heading and canonical profile link, dismissing an optional signup prompt without signing in. Preserve the failed CLI result.

`--browser-evidence private/browser-sites.json` imports an array of scoped observations with `run_id`, `check_id`, `site`, `status: candidate`, `method: visible-browser-result`, `observed_at`, `source_url`, `signal`. Supported signals are `exact-profile-heading-and-link` for Instagram and `explicit-existing-trello-account` for an already observed Atlassian page. The source URL and identifier scope are validated and the earlier CLI reason remains attached.

Do not submit Atlassian login/Continue or other recovery/signup forms for account discovery: they can send mail. An existing visible result can be recorded without repeating the action. A generic email or password prompt does not prove an account exists.

## Deliverables

Deliver the short and full PDF/text/Markdown reports, `accounts.csv`, `account-checks.txt` and private `findings.json`. The CSV/text checklist contains every site and reason; the PDFs focus on possible accounts and aggregate coverage. HTML remains optional. All exports contain private associations and exact search queries; exclude them from publication. Missing optional PDF dependencies are recorded while text and Markdown remain available. Read [privacy](privacy.md) before discussing anonymity or traceability.
