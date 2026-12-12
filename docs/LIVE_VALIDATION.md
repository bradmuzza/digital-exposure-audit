# Live validation record

12 December 2026, Codex on macOS; Python 3.15.2, Sherlock 0.16.2, native Codex browser and web search.

This source repairs the recovered v1.5 archive. It retains the legacy personal report, combined dashboard, backend review, local password checker, aggregate inventory and offline runner. Container files were removed; no API-key configuration or paid client was found in recovered v1.5 or added here. No new version number, GitHub repository, public release or installation claim is made.

| Check | Actual test | Result |
|---|---|---|
| HIBP positive | Authorised owner email submitted through the visible official browser form by the final helper | Passed: visible count and incident-card extraction agreed; private receipt retained outside publication |
| HIBP negative | Fictional reserved example.com address submitted through the same helper | Passed: explicit visible no-breach result, zero cards |
| Invalid-domain response | Fictional reserved example.invalid lookup | Unavailable after bounded wait, no false zero, audit continued |
| Sherlock | Installed official PyPI package, actual CLI call on an owner-supplied public handle, four public sites | Passed with limitations: two candidates, two unavailable; ownership not verified; no risk points from candidates |
| Public search | Four native host queries: exact email, PDF, XLSX and explicit username | Completed with no indexed results returned; did not clear public-exposure indicators |
| Pwned Passwords | Real range request using an explicitly synthetic public test string | Passed protocol validation; no owner's password entered or checked |
| Dashboard | Generated from real receipts, opened in native browser | Filters, count updates, expand/collapse, checkbox interaction and source links verified; no remote assets |
| Regression | Original and new Python/JavaScript test suites | See test counts in live-validation.json; no personal identifiers in test inputs |

A live negative result exposed a different count-element layout; the helper was corrected and both positive and negative paths were rerun successfully. The final browser helper was executed in the supported native runtime. Browser/search actions are agent-orchestrated and depend on host capability; this is not an unattended hosted API service.

The live dashboard is private. Its contents, identifiers, receipts and profile links are deliberately excluded from this source record. Provider-observed breach categories are not proof of a currently exposed password. Public HIBP coverage excludes sensitive/undiscovered breaches. Search coverage is incomplete. Sherlock's site definitions and providers may change; partial execution remains visible rather than being treated as a clean audit.

The original Mozilla/F-Secure page launchers are preserved as optional owner-review helpers. They are not promoted as completed email-check integrations. Claude Code and ChatGPT installation/execution have not been live-tested. Backend security scans were not authorised or run during this personal audit. Browser print-dialog/PDF export and mobile viewport QA were not part of the live acceptance check.

Publication requires the source fingerprint in live-validation.json to match, and all required live-test statuses to pass. This gate checks the maintainer's attestation; it cannot independently prove a remote provider result. After functional changes, rerun affected live checks and the automated suite before refreshing the attestation.
