# Report schema and scoring

This is the legacy sanitised personal-input schema, also accepted as the optional `personal` field of the live scope. Use exactly these fields. Identifiers and live evidence belong only in the private scope/receipt workflow described in execution.md.

- `self_audit`: true (user attests they own the accounts; this is not proof of identity)
- `password`: "found", "not_found", or "unchecked"
- `email_breaches`: non-negative integer or null if unchecked
- `email_credentials_exposed`: true, false, or null when unknown
- `email_identity_or_financial_exposed`: true, false, or null when unknown
- `public_contact_exposed`: true, false, or null when unknown
- `public_sensitive_exposed`: true, false, or null when unknown
- `mfa_enabled`: true, false, or null (whether MFA/passkeys protect important accounts)
- `passwords_unique`: true, false, or null (whether important accounts use unique passwords)

Use the offline report script: `python3 scripts/report.py path/to/sanitised.json` from the skill folder. Redirect output to a local Markdown file if desired.

## Priority indicators

Sum confirmed indicators, capped at 100. Treat missing results as unknown, not as evidence of protection.

| Indicator | Points |
|---|---:|
| Checked password found in corpus | 40 |
| Email found in at least one breach | 10 |
| Credentials exposed according to email results | 20 |
| Identity/financial data exposed according to email results | 25 |
| Unintended public contact information | 10 |
| Unintended sensitive public information | 25 |
| Important accounts lack MFA/passkeys | 20 |
| Important passwords are not unique | 15 |

Bands: 0 to 19 low observed points, 20 to 39 moderate, 40 to 69 high, 70 to 100 urgent. A found password or sensitive identity/financial exposure always requires prompt action regardless of band. If some fields are unknown, label the score partial. If all fields are unchecked, no score. This is a heuristic priority index, not a calibrated probability or security certification. Multiple findings may overlap. The count of breaches is contextual and not multiplied into the score.

Confidence: user-reported, not independently verified. Include official provider links, unknown coverage, the finding and suggested action. Do not include identifiers, passwords, sensitive breach names, records, or personal URLs.

## Live evidence

The live report retains these weights and shows coverage separately. HIBP observations can set email categories; they never set password-check status, MFA, password reuse, or public-exposure indicators. Incident names and source URLs are private evidence, not publication data. Username candidates and ordinary search visibility score zero. Unintended public exposure requires verified source evidence and owner context. The backend score remains separate.
