## What changed and why

## CASA check

Rules: [docs/security/casa.md](../blob/main/docs/security/casa.md). Tick each line or write "n/a".

- [ ] New or changed endpoints authenticate with `get_user_id_from_request` and check permission and ownership server-side (3.1.1 to 3.1.4)
- [ ] No password, session token or API key in a URL or a log line (2.1.1, 6.5.1)
- [ ] All SQL uses bind parameters; no user input reaches a shell, a file path or a server-side fetch unchecked (5.1.5, 5.1.8 to 5.1.10)
- [ ] No unsanitized HTML rendering, no `eval` (5.1.3, 5.1.7)
- [ ] No weakened control: JWT lifetime, cookie flags, TLS verification, encryption, rate limits (2.2.3, 2.3.x, 4.1.x, 1.1.1)
- [ ] New browser storage keys are cleared at logout (6.6.1)
- [ ] Dependency changes pass `cargo audit` + `cargo deny check` / `npm audit --audit-level=high` (6.1.1)
- [ ] No secret committed (6.7.1)

CASA rows this change touches:
