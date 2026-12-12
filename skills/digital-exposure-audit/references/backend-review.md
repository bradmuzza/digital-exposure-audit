# Owner-side application exposure review

Review only systems you own or have explicit permission to assess. Use trusted administrator consoles, access policies, local repository secret scanning and existing authorised security reports. Do not search the internet for credentials or private records, probe unknown endpoints, bypass access controls or download exposed data. Use synthetic records for testing. Record only issue, clear, unchecked or not_applicable; never send secrets, identifiers, raw logs, or private URLs to the skill.

| Check | Owner-side verification |
|---|---|
| credentials | Review redacted local secret-scanner findings and credential rotation status. |
| private_api | Review access-control tests using synthetic accounts and records in a test environment. |
| database | Review database and backup network access and authentication policies. |
| admin | Review administrative access policies and MFA. |
| storage | Review cloud storage public-access settings and permissions. |
| logs | Review log access and redaction settings. |
| documents | Review sharing permissions for owned documents. |
| search_visibility | Review known public pages and verified Search Console indexing; follow search-review.md. |

Use unchecked when evidence is missing or uncertain. A public login page alone is not proof of a vulnerability. Scores are proposed prioritisation heuristics; the backend score is the maximum known finding, separate from the personal additive index. Report coverage separately. Keep evidence privately in your own environment. Do not commit audit outputs.

References: https://owasp.org/API-Security/ and https://support.google.com/webmasters/ .
