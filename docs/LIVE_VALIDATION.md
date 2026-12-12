# Live validation record

12 December 2026, Codex on macOS, native browser and web search. Original live integrations used Python 3.15.2; the added account/PDF integration and final regression run used Python 3.13.12. Sherlock 0.16.2, User Scanner 1.5.2.7 and ReportLab 5.1.3 are pinned.

This repairs the recovered v1.5 source without creating a version tag or GitHub Release. The repository is prepared for public-beta source installation. The original personal report, combined dashboard, backend review, local password checker, aggregate inventory and offline runner remain available. No API-key setup or Docker runtime is required.

| Check | Actual test | Result |
|---|---|---|
| HIBP positive | Authorised owner email submitted through the official visible browser form with the final helper | Passed: visible count and incident-card extraction agreed; private receipt retained |
| HIBP negative | Fictional reserved example.com address submitted through the same helper | Passed: explicit no-breach result and zero cards |
| Invalid-domain response | Fictional reserved example.invalid lookup | Recorded unavailable after bounded wait; no false zero |
| Sherlock | Actual pinned CLI on an owner-supplied handle, four sites | Partial: two candidates and two unavailable; ownership not confirmed |
| Public search | Four native queries: quoted email, PDF, XLSX and supplied username | Completed; no results returned and no result pages read. Not a direct Google search; did not clear public-exposure indicators |
| Pwned Passwords | Actual range request using an explicitly synthetic public test string | Protocol passed; no owner's password checked |
| User Scanner | Installed pinned PyPI package; all five selected modules executed on the authorised owner email | Partial: Gravatar, Hugging Face and Pinterest returned no registration signal; GitHub blocked; Atlassian response could not be interpreted |
| Readable reports | Real private observations rendered to PDF, text, Markdown and account CSV | Complete report and shorter summary generated; PDF text extracted; rendered pages visually inspected; files private |
| Optional dashboard | Updated existing local dashboard opened in native browser | Exact-query and account filters, expand/collapse, seven check cards, eight risk cards and source links verified; temporary action checkbox retained |
| Regression | Original and added Python/JavaScript tests | 64 Python and 8 JavaScript tests passed; the 25 original tests are unchanged |

## What “tested” does and does not mean

The earlier HIBP, search, Sherlock and synthetic password observations were retained with their original timestamps on the same day. They were not relabelled as new network calls merely because the report changed. The added User Scanner calls, report generation and dashboard interactions were tested live after implementation. Provider blocks are real outcomes, not successful account discovery.

No positive User Scanner registration response occurred in the live self-audit. The adapter's positive-to-candidate mapping is unit-tested, but a live positive response remains unverified. The selected engine/modules were reviewed and compared byte-for-byte between the installed PyPI version and upstream commit `bf68304ed178ec57734df3b12e84068f5c2365cd`. The remaining upstream catalogue is not enabled or tested by this skill.

The PDF was rendered and visually reviewed on the development Mac. Actual iPhone viewing, Claude Code installation and ChatGPT installation/execution have not been device-tested. Portable PDF/text output does not imply those tests occurred. No active backend scan was scoped or performed. The original Mozilla/F-Secure launchers remain optional manual helpers, not completed live checks.

## Finding interpretation

Incident origins in `readable_report.py` are short paraphrases of the linked public HIBP incident pages, reviewed on 12 December 2026. Unknown incidents get an explicit unknown-origin fallback. Collection #1 and Exploit.In retain HIBP's unverified-incident designation. A HIBP email association is evidence of what the provider reported, not inspection of a leaked row, spreadsheet or current password. Sources and actual search queries are shown in the private report.

## Publication gate

Private identifiers, findings, account lists, receipts and generated reports are excluded from the repository and export allowlist. Automated CI uses only synthetic inputs. The gate requires a matching source fingerprint and passing or explicitly limited live-test statuses, now including User Scanner and readable reports. It checks the maintainer's attestation, not cryptographic proof of remote results. Functional changes require the affected integration to be retested before updating this record.
