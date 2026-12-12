# Automated public search visibility

Use the native web-search capability of the assistant host. The plan generates exact quoted email and username queries, email queries with `filetype:pdf` and `filetype:xlsx`, and `site:` queries for explicitly supplied owned domains. Execute these automatically once per plan; no search API key or paid account is configured by this skill.

This uses the host's search provider. Do not label it Google-specific or claim Google ranking/index completeness unless Google was actually used. If native search is absent, record unavailable. Do not scrape a protected search interface or bypass rate limits.

Review returned snippets first. Open only relevant ordinary public pages to verify an identifier match; a matching name or username alone does not establish account ownership. Retain evidence links privately. Public profile visibility is not inherently a vulnerability. Do not download credential dumps or inspect private backend records. Document searches check indexed visibility, not application security.

Search result lists are incomplete, regional and time-dependent. An empty result records only that the query returned no hits. It must not set public exposure indicators to false. Positive unintended exposure requires source verification plus evidence that the publication is unintended; do not guess that from presence alone.

For an owned website, existing Search Console URL Inspection and known-public-page review remain available. For unwanted personal data, request source correction/removal first and use eligible search-removal options. Do not submit removals automatically without instruction. Removing an index entry does not remove the source.

- https://developers.google.com/search/docs/monitor-debug/search-operators
- https://support.google.com/websearch/answer/2466433
- https://support.google.com/webmasters/answer/12482179
- https://support.google.com/websearch/answer/12719076
- https://support.google.com/websearch/answer/9673730

## Required explanation in the report

Show every exact private query, the host search provider, time, returned count, URLs and whether each source page was actually read. Keep the list even when zero results return. Name the PDF and XLSX queries separately. Do not call this a Google search unless Google was used. A query containing `filetype:xlsx` is not evidence that any spreadsheet was found. A snippet mentioning a file is not proof its content or format was inspected. HIBP incident reports belong in the breach section, not in the search findings.
