# Live validation record

## 14 December 2026 public wording update

Removed the beta label from the README, skill instructions, HTML dashboard and readable reports. This changes presentation only; scanner behaviour, risk rules, evidence requirements, unknown results and platform limitations are retained. No new version tag or GitHub Release was created.

All 85 Python and 12 JavaScript tests pass without skips, including complete report exports and PDF text checks. The regenerated example dashboard was opened in a desktop browser and Summary/Details navigation was exercised. The example uses synthetic findings. Saved private findings were reformatted without new provider requests or changed observation times. Earlier live integration and clean-installation records below remain the applicable tests.

## 14 December 2026 one-prompt setup

The README now provides one prompt that asks the assistant to download, install and run the skill. First-use instructions explicitly cover the host skill location, compatible Python selection, automatic pinned-tool setup and direct execution in the same conversation. Host rediscovery is not a reason to stop before running the scripts. No scanner, provider or dashboard implementation changed.

The public GitHub archive was freshly downloaded into an isolated temporary home. Only the complete skill folder was installed under `.agents/skills/`; the launcher created a fresh private environment. Its prepared interpreter verified Sherlock 0.16.2, User Scanner 1.5.2.7 and ReportLab 5.1.3. Plan generation and offline HTML/PDF/text reporting passed using a reserved example identifier. All 85 Python and 12 JavaScript tests passed without skips. This validates download, tool setup and reporting; it is not a new live provider audit. The earlier live scanner and browser timestamps below are retained.

Python 3.12 was already available on this Mac. Installing Python on a machine with no interpreter, actual Claude Code execution and Windows remain untested. Normal host permissions and browser/search availability still apply.

## 13 December 2026 complete glass dashboard

The glass finish now extends to tabs, summary panels, account tiles, search rows, detailed cards and navigation. Longer text and tables retain calm, near-opaque reading surfaces. Reduced-transparency, unsupported-filter and print fallbacks are included.

Desktop and 390 by 844 browser previews were visually inspected. Summary/Details navigation, the breach-source link, the 10-of-220 possible-account filter and reset worked; the narrow Summary did not overflow horizontally. The previous content and embedded exports match exactly after removing style blocks. All 85 Python and 12 JavaScript tests pass, including the 25 preserved legacy tests. No new provider request was made for this presentation change.

## 13 December 2026 liquid-glass banner

Only the banner styling changed: translucent blue glass, backdrop blur, a curved reflection and polished rounded edges. Solid-background fallbacks are included for browsers without backdrop filtering and for reduced-transparency preferences; print styling removes the reflections.

The actual dashboard was reviewed at desktop and 390 by 844 browser sizes. Backdrop filtering was active, the heading and date remained readable, neither viewport had horizontal overflow, and Summary/Details switching worked. Report content and embedded exports match the previous HTML exactly after removing style blocks. All 85 Python and 12 JavaScript tests pass. No provider scan or password check was repeated.

## 13 December 2026 colour and visual update

The existing Summary/Details interface now uses a blue-glass header and coordinated blue, coral, lilac and amber section colours. The underlying report text, observations, downloads and interactions are unchanged. The narrow layout stacks account names to prevent crowding.

The actual saved audit was visually reviewed at the desktop viewport and a 390 by 844 browser viewport. Neither view had page-wide horizontal overflow. The narrow Details table scrolls inside its container; its account filter, reset and Summary/Details navigation worked. Source links from Summary opened the matching Details section. The original desktop viewport was restored afterward. A physical iPhone was not used.

The regenerated HTML was compared with the previous version after removing style blocks: all remaining content matched exactly. Embedded results still match the original findings, and all service rows remain in the CSV. The checked section-heading, selected-tab and header-note colour pairs exceed 4.5:1 contrast, including the darkest header gradient endpoint. All 85 Python and 12 JavaScript tests pass. No new provider scans or password checks were performed.

## 13 December 2026 simple Summary and separate Details tabs

The dashboard now opens on a plain-language Summary: an alphabetical list of possible email-linked accounts, short incident explanations, actions to take and public search outcomes. The existing complete report is retained in Details, including every service result, source, exact query, password guidance, score, unknown indicator and export. Host search is explicitly distinguished from a direct Google check.

This was a presentation update using saved authorised findings. No provider lookup, account-discovery request or password check was repeated, and the embedded findings retain their original observation times. The private HTML was regenerated without publishing personal findings.

The desktop browser preview was visually reviewed. Summary opens by default without the technical cards or service table. Summary-to-Details links, keyboard tab switching, exact-query expansion, section selection, account filters, empty results and reset were exercised. All service rows remained available, and the page had no horizontal overflow. Embedded CSV/JSON content is checked against the original data by the automated suite. Direct opening on a PC, physical iPhone viewing and browser printing remain untested.

85 Python and 12 JavaScript tests pass. The skill validator also passes. New regression coverage checks the default separation of views, preservation of unknown/unverified states, and separation of username matches from the summary's email-account list. Scanner and provider integrations are unchanged; their earlier live-test timestamps below are retained.

## 13 December 2026 dashboard output update

HTML is again the default deliverable. This presentation change reused the existing authorised findings; no provider scan or browser account lookup was repeated and observation times were preserved. The single HTML file includes all 682 recorded service entries, sources, earlier failed attempts, searches, risk indicators, actions and limitations.

The desktop local web preview was exercised in the Codex browser. Status and tool filters reconciled to 158 unavailable services, 38 unavailable email services, 54 possible account signals and 9 possible email accounts. Search, empty states, reset, section navigation, detail expansion and temporary action notes worked. Action notes did not alter risk scores. The desktop layout was reviewed and had no page-wide horizontal overflow.

The embedded CSV was decoded and verified to contain all 682 data rows; embedded JSON matched the original saved findings. A browser download-event wait did not complete, so an actual saved download is not claimed. The browser tool blocks local-file URLs: direct file opening on a PC and browser printing were not tested. The HTML contains its scripts, styles, data and exports without external asset dependencies.

The updated regression suite passes 82 Python and 12 JavaScript tests. The original 25 legacy tests remain unchanged. Dashboard tests cover complete outcome retention, separation of email and username account counts, embedded export contents, escaping, private permissions and regeneration of an older snapshot without changing observations. A dedicated email-account section was visually verified with eight User Scanner signals plus one retained browser observation; no username match appears in that list. Email-only scope already omits Sherlock, and the skill instructions now make that choice explicit. Scanner integration results below remain the earlier live tests, not newly refreshed checks.

The password guidance section was visually checked with six password-category incident reports plus the current-password status and optional local-check instructions. Public HIBP descriptions for LinkedIn, Zynga, Collection #1, Exploit.In, Onliner Spambot, Synthient and Pwned Passwords were read again for format and action guidance. Hash formats are named where the source establishes them; individual password values and current exposure remain unknown. No owner password was supplied, entered, retrieved or checked. A regression test verifies that incident guidance does not invent a current-password result or change the audit data.

## 13 December 2026 repair

The full workflow was installed and exercised from an isolated copy of only `skills/digital-exposure-audit` on macOS, using Python 3.12 and pinned Sherlock 0.16.2, User Scanner 1.5.2.7 and ReportLab 5.1.3. The source requires no developer-local paths, repository-root requirements file or global scanner installation. No version tag or GitHub Release was created.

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

## 14 December 2026 · Summary and Details review

The renderer reformatted an existing private email-only snapshot. No new provider requests were made. Earlier provider observation times and integration checks remain unchanged. The offline suites passed 88 Python tests and 12 JavaScript tests, including new cases for unavailable services, partial search coverage, source links and incident categories.

Playwright loaded the generated HTML into offline Chrome at widths of 1440, 390 and 320 CSS pixels. Checks covered page width, summary counts, tab navigation, opening a specific search in Details and filtering and resetting the service table. Desktop Chrome downloaded all three embedded files. The downloaded JSON matched the original findings, including observation times. The browser automation wrapper blocked direct local file navigation, so these checks used the file contents. This review did not test browser printing or a physical phone.

## Gate

The source allowlist excludes all private audit material. Publication requires the exact source fingerprint, passing automated checks, and live-test attestations for affected integrations. The gate now includes isolated installation and browser supplementation. It validates the maintainer's record, not cryptographic proof of remote results. Provider blocks are documented limitations, not successful account lookups.
