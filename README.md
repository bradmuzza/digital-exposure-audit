# Digital Exposure Audit

A skill for authorised self-audits in **Codex and Claude Code**. It runs the real Sherlock and User Scanner tools, adds available browser breach checks and public searches, and produces a complete private HTML dashboard with every service outcome and appropriate actions. No Docker or user-supplied API keys are required.

## Install

### One prompt: download, install and audit

Paste this into Codex or Claude Code on your computer:

> Install and run this skill on my own email: https://github.com/bradmuzza/digital-exposure-audit Set up its tools automatically. Ask for my email once. Skip notification-sending checks. Make an HTML dashboard with findings, sources and fixes.

The assistant handles downloading and copying the folder, then reads the installed instructions and runs them in the same conversation. The launcher installs its pinned scanner and reporting dependencies automatically. A restart is only needed for automatic skill rediscovery, not to execute the downloaded scripts.

The host needs terminal, filesystem and internet access. If Python 3.10+ is missing, the assistant should help install a compatible interpreter through an available package manager, using the host's normal permissions. Missing browser/search access stays an explicit gap; a prompt cannot grant tools the host does not have. The download-to-tool-setup path has been tested in Codex on macOS; Claude Code and Windows execution remain unverified.

### Manual installation (optional)

Download the repository ZIP or clone it, then copy the **whole** `skills/digital-exposure-audit` folder:

| Host | Personal skills folder |
|---|---|
| Codex | `~/.agents/skills/digital-exposure-audit/` |
| Claude Code | `~/.claude/skills/digital-exposure-audit/` |

Codex can also install directly when asked:

> Use skill-installer to install skills/digital-exposure-audit from https://github.com/bradmuzza/digital-exposure-audit.

Ask either assistant:

> Run Digital Exposure Audit on my own email and usernames. Use the full normal scans without notification-sending checks. Give me a complete HTML dashboard with all account outcomes, sources, skipped or failed checks, exact searches, risk indicators and appropriate actions.

The assistant collects identifiers and authorisation once, or reuses what you already supplied. The skill folder is self-contained: it does not depend on files elsewhere in this repository, this developer's computer or a globally installed scanner. Restart the host if the skill does not appear. See the official [Codex skill locations](https://developers.openai.com/codex/skills) and [Claude Code skill documentation](https://code.claude.com/docs/en/skills).

For an email-only audit, leave `usernames` absent or empty. **Sherlock runs only when username discovery is requested and usernames are explicitly supplied.** User Scanner handles email account discovery. The dashboard gives email-linked accounts their own named list and count; username matches are never added to that count. A complete total of accounts cannot be established from public responses alone.

## Automatic tool setup

Python 3.10+ and outbound internet access are required. From the installed skill's location:

```sh
python3 scripts/audit.py private/scope.json private/audit --evidence private/receipts.json
```

`audit.py` installs the pinned tools in a private virtual environment beside the scope file if needed, then runs the audit. It checks versions rather than silently using a different global installation. No administrator access is needed. On Windows use `py -3` instead of `python3`.

To prepare dependencies or diagnose an environment separately:

```sh
python3 scripts/audit.py --prepare private/audit-tools
python3 scripts/audit.py --doctor
```

A synthetic minimal scope is `{"self_audit":true,"emails":["owner@example.com"],"usernames":["my_public_handle"]}`. Replace it with your own identifiers privately. Never provide a password. `--plan` creates the browser/search task list without running scanners. `--offline` builds outputs only. HTML is the main output by default; `--no-html` requests supporting reports only. The older `--html` flag still works.

## Full coverage, with individual outcomes

| Tool | Actual default coverage | Interpretation |
|---|---|---|
| User Scanner 1.5.2.7 | Full terminal workflow, 220 email-service modules | Notification-capable modules are skipped by upstream because `--allow-loud` is never passed. A registration signal is a possible account, not ownership proof. |
| Sherlock 0.16.2 | 462 bundled public-site definitions, with its normal NSFW exclusions | No four-site restriction. Invalid usernames, denied requests and tool matches stay separate. |
| HIBP | Official visible browser lookup when the host has a browser tool | The provider's incident listings, not downloaded leaked records |
| Public search | Exact quoted identifiers, PDF, XLSX and optional owned-domain queries | Uses host search; not necessarily Google. Empty results do not establish absence. |
| Optional owner review | Password exposure, sign-in protection, password reuse, confirmed account inventory and backend review | These require owner-supplied assessments; no passwords go to the assistant |

The earlier five-service User Scanner and four-site Sherlock limits have been removed. The full command-line scans were exercised on an authorised self-audit. Both returned possible accounts beyond the former subsets. Some upstream modules still fail, change behaviour or produce false positives; the skill preserves their actual outcomes instead of claiming every website succeeded.

The host assistant supplies browser/search observations using its available tools. The CLI scanners run independently of browser availability. If a Claude/Codex environment has no interactive browser, HIBP is explicitly unavailable while the full scanner and reporting workflow still completes. A skill cannot supply an unavailable host capability merely by being installed.

## Outputs you can read

- **`dashboard.html`: the main output.** Open it on a PC in a browser. The **Summary** tab links to four sections. See possible accounts found via email, incidents and the kinds of data reported, public listings grouped by search, then practical fixes. Each search links to the exact query in Details. Search listings link to their sources and distinguish unverified snippets from pages checked directly. The host’s search filters are sometimes called “Google dorking”. They do not establish what Google indexes. The **Details** tab holds all sources, service outcomes, exact queries, scores, planned checks, password guidance and testing limitations. Filter the complete account table by service/reason, result and tool. It is one self-contained file with embedded CSV/text/JSON downloads; no server, login or external assets are required.
- `audit-summary.pdf` / `.txt` / `.md`: short reading copy, actions and coverage.
- `audit-report.pdf` / `.txt` / `.md`: incident explanations, exact searches, sources and all eight risk indicators.
- `accounts.csv` and `account-checks.txt`: every service, including possible accounts, no signal, skipped notification checks, invalid usernames and failures with reasons.
- `findings.json`: private machine-readable observations and scoring inputs.

The assistant also gives the main findings directly in chat. Scores prioritise follow-up; they are not a probability of compromise. A tool match adds no risk points until there is evidence for an actual risk indicator. Account ownership is never inferred from a username or registration signal alone.

To change the presentation of an existing audit without scanning again:

```sh
python3 scripts/live_dashboard.py private/audit/findings.json private/new-dashboard.html
```

The original snapshot and observation times are retained. Browser action checkboxes are temporary notes, not verified fixes, and never change the risk score. Deliver the HTML file itself; a temporary localhost preview is not required for viewing it later.

The **Passwords and changes** section explains password-related incident reports, known formats such as password hashes, and which old or reused passwords to replace. Email results do not reveal actual passwords or prove that a current password is exposed. The optional local helper checks one owner-entered password using a short hash prefix; only its status belongs in the audit, never the password itself.

## Privacy

Reports stay local and are excluded from Git. The skill adds no analytics or report-upload service, uses a private input file for the email CLI and drops unnecessary profile metadata. It does **not** make a scan anonymous or untraceable. Email services receive the queried email; public-profile services receive the username. Services may see the connection's IP, and the assistant host has its own data-handling policy. Read the [privacy and access guide](skills/digital-exposure-audit/references/privacy.md).

Notification-sending checks are disabled. The skill does not submit login, reset, signup or verification forms as account-discovery fallbacks. Public Instagram profile inspection is supported without signing in. Existing visible browser evidence can supplement a failed CLI result, with the earlier failure retained. No CAPTCHA bypass or proxy rotation is implemented.

## Testing and existing features

A fresh copy of only the downloadable skill folder was installed in an isolated environment on macOS and used to execute the full live audit. Automated tests cover parsing, false-negative protection, failed providers, browser provenance, private output and portable setup. HIBP positive/negative browser paths and native search were previously live-tested; their original timestamps are retained.

Actual Claude Code assistant execution, Windows installation and physical iPhone viewing have not been verified. Do not mistake a portable skill format or synthetic test for those platform tests. See [exact validation and limitations](docs/LIVE_VALIDATION.md).

Legacy `password_check.py`, `report.py`, `dashboard.py` and `run_audit.py` remain. The original personal scoring, backend review, inventory and offline reporting interfaces are preserved. No active backend scan is implied by an email audit.

## Development and publication

```sh
python3 -m unittest discover -s tests -v
node --test tests/*.test.js
```

PDF tests additionally use ReportLab 5.1.3 and pypdf 7.3.1. CI uses synthetic inputs only. Source export uses an explicit allowlist and a live-validation fingerprint:

```sh
python3 scripts/prepare_publication.py ../Digital-Exposure-Audit-tested-source.zip
```

Source changes invalidate the gate; retest affected integrations before publishing. No version tag or GitHub Release is created by this update. Please report bugs with fictional identifiers, command flags, versions and error categories; never post your private results.

MIT-licensed. Data is attributed to [Have I Been Pwned](https://haveibeenpwned.com/); tool sources are [Sherlock](https://github.com/sherlock-project/sherlock) and [User Scanner](https://github.com/kaifcodec/user-scanner).
