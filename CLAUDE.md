# Project security best practices (Snyk Secure at Inception)

- Always run the `snyk_code_scan` tool for new first-party code generated in a Snyk-supported language.
- If security issues are found in newly introduced or modified code or dependencies, attempt to fix them using the results context from Snyk.
- Rescan the code after fixing the issues to confirm the issues were resolved and no new issues were introduced.
- Repeat this process until no new issues are found.
