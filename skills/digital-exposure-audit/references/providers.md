# Provider access

Reviewed 13 December 2026. Recheck when versions, interfaces or provider terms change.

| Integration | Route | Boundaries |
|---|---|---|
| HIBP | Individual self-audit through the official visible browser form | No hidden endpoints, bulk breach service, verification bypass or credential retrieval |
| User Scanner | Full pinned terminal workflow | No `--allow-loud`, cross-scan, alias generation or proxy rotation; record every provider failure and skip |
| Sherlock | Full bundled public-site catalogue, normal NSFW exclusions | Tool matches are candidates; rejected usernames and blocked lookups are separate |
| Host search | Native assistant search | Identify the actual provider; no claim of Google coverage unless Google was used |
| Instagram browser supplement | Ordinary public profile | Exact heading/link match; no login or challenge bypass |
| Pwned Passwords | Existing five-character hash-prefix range protocol | Owner-operated trusted local terminal; no password given to the assistant |
| Mozilla/F-Secure | Legacy official-page launchers | Optional owner review only; opening the page is not a completed lookup |

The full scanner workflows require no user-configured credentials/API keys or Docker. Upstream modules may change or fail. A publicly available tool is not permission to ignore service access restrictions. Stop at challenges and rate limits; do not repeatedly retry or change networks to evade them.

HIBP public results exclude some sensitive/unknown incidents. Attribute them to Have I Been Pwned. Incident data types do not prove that every field was exposed for every person. Do not download breach dumps or passwords. Full tool catalogues also do not establish complete coverage of a person's accounts.

Do not use login/Continue, signup or reset forms as automated account-discovery fallbacks. A normal Continue action can send verification mail. The passive Atlassian observation schema only records an explicit existing-account page that was already observed; it never submits a form.

See [account discovery](account-discovery.md), [execution](execution.md) and [privacy](privacy.md).

Sources:
- https://haveibeenpwned.com/TermsOfUse
- https://haveibeenpwned.com/FAQs
- https://haveibeenpwned.com/API/v3#PwnedPasswords
- https://sherlockproject.xyz/usage
- https://github.com/kaifcodec/user-scanner
