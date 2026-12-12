# Live validation record

## 13 December 2026 repair

The full workflow was installed and exercised from an isolated copy of only `skills/digital-exposure-audit` on macOS, using Python 3.12 and pinned Sherlock 0.16.2, User Scanner 1.5.2.7 and ReportLab 5.1.3. The source requires no developer-local paths, repository-root requirements file or global scanner installation. This is a public beta, not a new version tag or GitHub Release.

| Integration | Actual test | Result |
|---|---|---|
| Portable setup | Copied only the skill folder to a clean temporary directory; launcher created a new venv and installed pins | Passed; the isolated interpreter then ran the full live audit |
| User Scanner | Real full terminal workflow with notification sending disabled | 220 site entries; candidates, no-signal results, skipped notification modules and provider errors all retained |
| Sherlock | Real full CLI using bundled public definitions; no four-site restriction | 462 entries; matches, no match, invalid username formats and unavailable responses retained |
| Instagram supplement | Final helper ran against the official public profile | Exact heading and profile link verified after dismissing the signup prompt; failed CLI attempt retained |
| Atlassian diagnosis | Direct CLI compared with normal browser observation | CLI HTTP 400 included a CAPTCHA-required diagnostic. Earlier browser page explicitly recognised a legacy Trello account; that observation was retained rather than resubmitted |
| GitHub diagnosis | Direct CLI and official browser signup page | Device-check challenge remained blocked. Sherlock independently rejected the supplied username format; this is now labelled not applicable |
| Readable reports | Isolated full workflow generated PDF, Markdown, text, CSV and optional HTML | All service outcomes exported, private permissions checked, PDF text and layout reviewed |
| Automated checks | Python and JavaScript regression suites | 76 Python and 12 JavaScript tests passed; the original 25 tests are preserved |

The two full scanner runs returned different candidate/error counts, reflecting live provider behaviour. The final integrated run, including retained browser observations, recorded 9 email-service candidates and 45 username candidates. These are **not confirmed ownership**. All 682 site entries are included in the private checklist. No personal identifier or candidate-service association is included in this public validation record.

## Corrections to the earlier integration

The original wrapper limited User Scanner to five sites and Sherlock to four. Those artificial default limits were removed. The CLI export is now parsed in full. A zero process exit does not suppress site errors. HTTP 403/rate-limit responses remain unavailable even if upstream says not found. A site rejecting a username's format is not described as a network block. Browser supplementation retains the original CLI status, reason and separate provenance.

The user's initial comparison command included `--allow-loud`; that diagnostic run completed before the user clarified that this option was not needed. All subsequent normal and integrated runs omitted it. A one-off Atlassian browser Continue action unexpectedly triggered a verification email; it was disclosed, not repeated, and is explicitly prohibited in the skill's automated discovery workflow. The retained account observation is from that earlier same-session page, not a new sign-in. The final browser helper only reads an already observed Atlassian result; it never submits the form.

## Retained previous live observations

HIBP positive and reserved-address negative paths, native exact-email/PDF/XLSX/username searches, and the synthetic Pwned Passwords range protocol were live-tested on 12 December 2026. Their observations retain their original timestamps when reused; report regeneration does not relabel them as fresh requests. No owner's password was supplied or checked. Incident-origin descriptions were checked against their linked public HIBP pages.

## Platform and privacy limits

The portable scripts and clean installation were tested on macOS and exercised by Codex. Actual Claude Code assistant execution, Windows installation and a physical iPhone were not tested. Standard skill packaging and host documentation were verified, but that is not a claim of those live platform tests. Browser/search availability depends on the host; missing capabilities remain explicit gaps while scanners still run.

Reports and source receipts remain local/private and excluded from Git. The skill adds no analytics or upload service. It does not make requests anonymous: providers see queried identifiers and network metadata. No proxy rotation or CAPTCHA bypass was tested or implemented. Backend scans were not scoped or run.

## Gate

The source allowlist excludes all private audit material. Publication requires the exact source fingerprint, passing automated checks, and live-test attestations for affected integrations. The gate now includes isolated installation and browser supplementation. It validates the maintainer's record, not cryptographic proof of remote results. Provider blocks are documented limitations, not successful account lookups.
