# Execution contract

Use Python 3.10+ for reports and Sherlock. JavaScript helpers run in the assistant's supported browser runtime. Node 18+ is needed only for JavaScript unit tests. No browser package is mandatory in the Python environment.

## Input once

Create `private/scope.json` (directory 0700, file 0600). The example is synthetic:

```json
{"self_audit":true,"emails":["fictional@example.invalid"],"usernames":["fictional_user"],"domains":[]}
```

Up to five identifiers in each category. Domains must be owned/authorised. Optional `personal` and `backend` values use the unchanged legacy schemas; optional `inventory` accepts only `confirmed_accounts` and `unused_accounts` counts. Do not import password-manager exports containing secrets.

From the repository root (adjust script prefix if installing only the portable skill):

```sh
python3 skills/digital-exposure-audit/scripts/live_audit.py private/scope.json private/plan.json --plan
```

Read the plan without printing identifiers into shared logs. It contains one scope fingerprint and stable check IDs. Browser and search receipts must refer to that exact plan. The fingerprint binds receipts to scope; it is not anonymisation or a digital signature.

## Browser execution

Read `scripts/browser_checks.js`, define its `exposureBrowser` helper in the host's supported browser session, create a fresh tab, and invoke:

```js
const result = await exposureBrowser.collectHibp(tab, plan, plan.checks.find(c => c.kind === 'email'));
```

The expected tab surface has `goto()` and `playwright` locators, `waitFor()` and read-only `evaluate()`, as provided by Codex computer use. For other supported host browsers translate those documented operations. Never operate a browser through a prohibited fallback. Other hosts are not yet live-validated. Save the returned receipt in the private receipt array. Do not save full page HTML, cookies or browser profiles.

Completed email receipt fields: `run_id`, `check_id`, `kind: email`, `provider: hibp`, `observed_at` (UTC ISO), `source_url: https://haveibeenpwned.com/`, `method: visible-browser-result`, `status: completed`, `reason`, `count`, and `breaches` (title, official breach URL, data_classes). The helper checks visible status and card-count agreement. Unavailable receipts contain a reason and no count or breach records.

## Search execution

For every plan entry with `kind: search`, call the host web-search tool with that exact query, without a new user prompt. If the host supports batching, batch within its documented limits. Record each completed query even when there are no results. Do not treat inability to run a query as empty results.

Create each receipt with `run_id`, `check_id`, `kind: search`, `provider: host-search`, `method: host-web-search`, `observed_at`, `status`, `reason`, and `results`. Each result has `title`, an HTTPS `url`, and `verification` equal to `snippet_only` or `source_verified`. Use source_verified only after opening the public source and confirming the relevant identifier on that page. Prefer a short descriptive title without copying personal records. Search receipts are host observations, not cryptographic attestations.

## Generate final artefacts

```sh
python3 skills/digital-exposure-audit/scripts/live_audit.py private/scope.json private/audit --evidence private/receipts.json
```

Use the Python interpreter where Sherlock is installed. Sherlock runs automatically unless `--offline` is set or its check already has a receipt. Never rerun a completed check just to regenerate a report. The four default Sherlock sites each get a candidate/not_found/unavailable outcome; the overall result is partial when some sites fail. Missing Sherlock is unavailable, not a fatal error.

Each output path must be new. Receipts older than 24 hours, mismatched scopes, duplicate checks, inconsistent counts and unsafe evidence links are rejected. These are integrity checks, not proof that an imported receipt is authentic. Supply only observations made through trusted host tools. Failed optional checks do not stop generation. A corrupted scope or unwritable destination is a fatal input/storage error.

Reports contain private incident associations and may contain profile/source URLs. Keep the whole output directory private and out of publication. The HTML is fully local with no remote dependencies. Checkboxes are temporary; re-audit to verify fixes.

## Readable outputs and account checks

The plan now appends an `accounts:N` check per supplied email, preserving previous check IDs. User Scanner checks GitHub, Gravatar, Hugging Face, Pinterest and Atlassian; set `account_discovery: false` to exclude it. It runs automatically alongside Sherlock, unless `--offline` or an existing receipt supplies the outcome. `--offline` disables both local scanner calls.

Account receipts use `kind: account`, `provider: user-scanner`, `method: user-scanner-library`, `package_version: 1.5.2.7`, and exactly five `sites` entries. Each site has `site`, `status`, `url`, `reason`; statuses are candidate/not_found/unavailable/skipped. Overall completion must agree with the site outcomes. Use the adapter's fixed official service URLs. No profile metadata is retained.

Default output is `audit-report.pdf` (optional ReportLab dependency), `audit-report.md`, `audit-report.txt`, `accounts.csv`, `remediation.md` and `findings.json`. Use `--html` for the optional interactive dashboard. Show a direct chat summary and attach the PDF/text files. PDF dependency failure is recorded in JSON while text and Markdown remain available. These reports intentionally contain exact private search queries; keep all exports private.

Start with `audit-summary.pdf` or `audit-summary.txt` for a shorter reading copy. `audit-report.pdf` and its text/Markdown equivalents contain the detailed findings and sources. The account checklist is `accounts.csv`.
