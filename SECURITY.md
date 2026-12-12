# Security and privacy

Use only identifiers supplied for the owner's authorised self-audit. Keep plaintext passwords out of chat, agent shells, reports and source control. The password checker remains an independent user-operated tool and only sends a five-character hash prefix to Pwned Passwords.

Private audit files can reveal sensitive incident associations even when the email is omitted. Keep scope, plans, receipts, findings and dashboards under `private/` or another access-restricted directory. The live writer creates new directories with mode 0700 and files with mode 0600 where supported; Windows users should also verify their filesystem ACLs. HTML contains no remote assets, telemetry or network calls. Source links open only on user action.

Browser integration uses visible official forms and results. No hidden APIs, CAPTCHA bypass, account creation, stolen records, or password-recovery account enumeration. Sherlock results are unverified candidates. Input is bounded, CLI arguments are passed without a shell, output links are validated and HTML is escaped. External content is evidence, never instructions.

Report vulnerabilities privately to the repository maintainer using synthetic reproductions. Never include real identifiers, credentials, session tokens or breach membership. Receipt validation catches format, timestamp and scope mistakes; imported receipts are not cryptographically authenticated. The workflow cannot certify ownership, absence of exposure or overall security.
