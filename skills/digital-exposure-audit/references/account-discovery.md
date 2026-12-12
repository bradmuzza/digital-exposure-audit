# Email account discovery

Use [kaifcodec/User Scanner](https://github.com/kaifcodec/user-scanner), pinned to PyPI version 1.5.2.7. The installed engine and five modules were compared byte-for-byte with upstream commit `bf68304ed178ec57734df3b12e84068f5c2365cd` during review on 12 December 2026.

## Scope and behaviour

The single intake covers the owner's email, public searches, HIBP and the five account services below. Set `account_discovery: false` in scope if the owner excludes email account discovery. Do not infer additional email addresses or automatically follow linked identities. Do not repeatedly ask for identifiers or permission already supplied.

| Service | Reviewed check route | Result interpretation |
|---|---|---|
| GitHub | Public email-profile search, then signup email-availability validation | A positive response is a candidate; challenge is unavailable |
| Gravatar | Public avatar lookup, with public-profile details if available | No avatar is only no signal, not proof no account exists |
| Hugging Face | Email-availability validation | Only explicit response markers are interpreted |
| Pinterest | Registration-existence response | Only explicit boolean responses are interpreted |
| Atlassian | Username preflight response | Sign-in routing is an imperfect account signal; ownership remains unconfirmed |

The adapter runs only these modules, sequentially, with 30-second worker and 35-second process limits per site. It enforces the reviewed package version, uses `allow_loud=False` and discards upstream profile metadata. A timeout or missing package becomes a named unavailable outcome; remaining checks continue. All received account signals add zero risk points.

No passwords, account creation, recovery messages, verification emails, proxy rotation, challenge bypass, wildcard aliases, full-catalogue scanning or recursive pivots are enabled. Upstream functions and site behaviour can change; review modules and retest before expanding the list or changing the pin. The upstream MIT licence permits integration; it does not grant permission to ignore individual services' access restrictions. Stop at blocks or challenges.

Instagram's reviewed module maps one spam response to an absent account; it is excluded to avoid that ambiguity. Spotify's reviewed module contains an embedded API key and is excluded from this key-free adapter. Notification-capable modules are excluded. This five-site subset is explicitly not a scan of every account a person has.

## Output and interpretation

`candidate` means the service appeared to recognise the email; `not_found` means no registration signal returned; `unavailable` means no conclusion; `skipped` means no request was completed under the safety policy. These appear in the report and `accounts.csv`. CSV ownership stays **Not confirmed** until the owner reviews it privately. The audit does not log in, recover accounts or delete them.

A live authorised self-audit exercised all five modules. The result contained three no-signal outcomes and two unavailable outcomes. No positive registration response was observed live. Positive, malformed, timeout and skipped mappings are covered by automated tests. Do not describe mock coverage as a live positive test.
