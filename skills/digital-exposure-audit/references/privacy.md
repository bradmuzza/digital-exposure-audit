# Privacy and traceability

This is a local self-audit, not an anonymity system. A site may log a request even if the scan reports no result or an error.

| Information | Who can receive it |
|---|---|
| Queried email | Email account-check providers, HIBP during a browser check, the search provider when searched, and the assistant host handling the task |
| Queried username | Public-profile providers and the search provider |
| Connection IP and request details | Services receiving the requests; network intermediaries may also observe connection metadata |
| Browser session/cookies | Browser-based providers may recognise the active browser session |
| Generated reports | Stored locally by this skill; sharing them is a separate user decision |

The skill adds no analytics, tracking pixel or report-upload service. Reports contain no remote assets. Inputs and outputs use private filesystem permissions where supported. Email input is passed to the CLI through a private temporary file, not a process-list argument. Only site outcomes, necessary source links and reasons are retained; bios, photos and linked identities are dropped. Source publication excludes all private output.

The assistant host, operating system, upstream tools and providers have their own policies. Do not say the scan “cannot be traced,” that no identity is used, or that local reports imply providers received nothing. A VPN can change the IP a destination sees, but does not hide the queried email or username from that destination and is not an anonymity guarantee. This skill does not install a VPN, rotate proxies, bypass challenges or change security settings.

Notification-sending modules are disabled through the normal CLI default. Provider behaviour can change. Do not submit login, signup or password-recovery forms as automated account discovery: even a Continue button can send verification mail. Use read-only public profile observation or an already displayed owner-authorised result instead.

Keep reports off public GitHub issues, shared screenshots and public URLs. Report bugs with fictional identifiers and redacted error categories. A copied incident/listing is not verified account ownership and should not be published as an allegation about anyone.
