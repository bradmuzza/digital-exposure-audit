# Provider access

Reviewed 12 December 2026; recheck if the provider changes its interface or terms.

| Integration | Permitted route used | Failure behaviour |
|---|---|---|
| HIBP | Single self-audit lookup through the official free website, visible form and result cards | Record unavailable on challenge, login requirement, timeout or changed layout. No hidden endpoint calls, session-token reuse or access bypass. |
| Sherlock | Official sherlock-project PyPI CLI, fixed public-site subset, no credentials | Record site-level errors separately from not-found. Candidates never establish ownership. |
| Host web search | Native search capability provided by the assistant environment | Record unavailable if absent. No required external search subscription or key. |
| Pwned Passwords | Existing free five-character hash-prefix range protocol | User-operated, hidden local password input only; failure remains unchecked. |
| Mozilla Monitor | Existing official-page launcher retained for optional owner review | No automated account creation or ownership-verification bypass; not an implemented unattended fallback. |
| F-Secure | Existing official-page launcher retained for optional owner review | Email-delivered reports require owner involvement; no automatic report request or subscription. |

HIBP's public site offers individual email checks. Its terms restrict misuse, account automation and redistribution; this implementation is a local self-audit assistant, not a public breach-search service. Attribute results visibly to HIBP. The website route is not a substitute for an API in a bulk or hosted service. No paid API client, API-key configuration or container runtime is included.

Only report visible result cards. The public page excludes sensitive breaches available only after owner verification. Do not open breach dumps, retrieve passwords, follow links to stolen datasets, or claim breach-level data types prove every field was exposed for this address. A browser result is evidence of what HIBP reported at the observed time, not independent validation of the underlying leak.

Sources:
- https://haveibeenpwned.com/TermsOfUse
- https://haveibeenpwned.com/FAQs
- https://haveibeenpwned.com/API/v3#PwnedPasswords
- https://sherlockproject.xyz/installation
- https://sherlockproject.xyz/usage
- https://monitor.mozilla.org/
- https://www.f-secure.com/en/identity-theft-checker

## User Scanner account signals

The optional User Scanner integration uses only the five reviewed modules in [account discovery](account-discovery.md). These are low-volume owner-authorised checks with no reset emails, signups or challenge bypass. A publicly available module is not a guarantee that a service permits every future request; record blocks as unavailable. This adapter requires no configured or embedded API key in its selected modules. Other upstream modules are not enabled.
