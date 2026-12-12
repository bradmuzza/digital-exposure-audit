# Full email account discovery

The default adapter runs the actual pinned User Scanner 1.5.2.7 CLI across its full 220-module catalogue. The previous five-service restriction is retained only for interpreting old receipts; it is not the default scan.

Equivalent command shape:

```sh
python -m user_scanner -ef private-email-input.txt --all -f json -o private-results.json
```

The input contains only the explicitly authorised email. No `--allow-loud`, cross-scan, aliases, proxy file or automatic update flags are passed. The upstream full-scan orchestrator skips notification-capable modules. Private temporary files replace email command-line arguments, and are removed when the adapter finishes. The process is bounded to five minutes. The full result is read, checked against the target and bundled site catalogue, stripped of unnecessary metadata and converted to per-site outcomes.

- `candidate`: upstream reported a registration signal; it may be a false positive and needs owner confirmation.
- `not_found`: no registration signal returned, not proof no account exists.
- `unavailable`: tool/provider failure, unknown response, denied request or missing output.
- `skipped`: upstream skipped a module that may send an email or notification.

Every site appears in the account CSV/text checklist. Missing or duplicate rows, wrong-target data and malformed results cannot silently become clean checks. No scanner signal adds risk points or populates the confirmed inventory.

The normal terminal workflow was compared with both the installed 1.5.2.5 release and pinned 1.5.2.7. The full pinned scan without `--allow-loud` produced positive signals, no-signal outcomes, skips and errors. Provider outcomes fluctuate between runs; live signals are not a guarantee of ownership or future availability.

No credential/API-key configuration is required. The upstream package supplies its service-specific request implementations; a package update or site change can affect them. Review and retest before changing the pin. No anonymous/untraceable scan is promised: see [privacy](privacy.md).
