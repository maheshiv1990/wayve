# CASA compliance rules

This app requests restricted Gmail scopes, so Google requires a yearly CASA
(Cloud Application Security Assessment) by an authorized lab. Every code change,
by a person or by an AI agent, must keep the app passing. This file is the
checklist to apply to a change before it is committed.

- **Source of truth:** the App Defense Alliance
  [CASA Specification](https://github.com/appdefensealliance/ASA-WG/blob/main/CASA/CASA%20Specification.md)
  and [Test Guide](https://github.com/appdefensealliance/ASA-WG/blob/main/CASA/CASA%20Test%20Guide.md),
  version 2.1.1 (2026-06-03): 48 requirements, each citing OWASP ASVS 4.0.3.
  The titles below are short paraphrases; read the spec for the exact wording.
- **"Tier 2" today:** the old Tier 2 self-scan process is deprecated. The lab
  now tests at an assurance level that Google chooses. Treat all 48
  requirements as in scope.
- **Revalidation:** every year. Re-read the spec when it changes and update
  this file.

## How to use this file

1. Find the rows your change touches (auth, sessions, a new endpoint, a new
   dependency, a new outbound request, file handling, logging, config).
2. Follow the rule in the "Rule in this repo" column.
3. If a change cannot meet a rule, do not merge it quietly. Say so in the PR
   and add the item to "Known gaps" below.

A change that adds an endpoint always touches 3.1.1 to 3.1.5, 5.1.x and 6.5.1.

## 1. Authentication

| ID | ASVS | Requirement | Rule in this repo |
|---|---|---|---|
| 1.1.1 | 2.2.1 | Resist brute force | Every endpoint that accepts a password, code or token must be rate limited or locked out per account and per IP. |
| 1.1.2 | 2.3.1 | Initial passwords and activation codes are random and short-lived | Generate with a CSPRNG (`rand::rngs::OsRng`), set an expiry, never email a reusable password. |
| 1.1.3 | 2.4.1 | Stored passwords resist offline attack | Hash only through `wayve_security::password`. Never store or compare plaintext, never add a faster hash. |
| 1.2.1 | 2.5.4 | No default credentials | No hardcoded or seeded accounts in production paths. Seed scripts stay in `scripts/` and never run in prod. |
| 1.3.1 | 2.7.2 | Out-of-band codes expire | Email codes and reset tokens carry an expiry of minutes, checked server-side. |
| 1.3.2 | 2.7.3 | Out-of-band codes are single use | Delete or mark the code used in the same transaction that accepts it. |
| 1.3.3 | 2.7.6 | Out-of-band codes are securely random | CSPRNG only. No `thread_rng` seeded values, timestamps or counters. |
| 1.3.4 | 2.7.6 | Out-of-band codes resist brute force | Cap attempts per code and invalidate it when the cap is hit. |

## 2. Session management

| ID | ASVS | Requirement | Rule in this repo |
|---|---|---|---|
| 2.1.1 | 3.1.1 | No passwords or session tokens in URLs | Send credentials in the `rwayve_auth` cookie, an `Authorization` header or the request body. Do not add new `?token=` style parameters. |
| 2.2.1 | 3.3.1 | Logout and expiry invalidate the session, including refresh tokens | Logout clears the cookie (`expired_auth_cookie`) and revokes the token itself (`session_revocation::revoke_session`); `POST /api/logout-all` ends every session. `SessionRevocationMiddleware` must stay wrapped in `main.rs`, and any new session-token read goes through `get_user_id_from_request` / `session_claims` / `user_id_from_query_token`, never a bare `decode_jwt`. Disconnecting a mailbox revokes its Google tokens (`email/revoke.rs`). |
| 2.2.2 | 3.3.3 | Password change ends other sessions | A password change or reset must invalidate tokens issued before it: call `session_revocation::revoke_all_sessions` in the same transaction as the credential write, then `close_sockets`. |
| 2.2.3 | 3.3.4 | Non-revocable stateless tokens live at most 24 hours | Never raise the JWT lifetime above 24 hours (`wayve_security::jwt`). |
| 2.3.1 | 3.4.1 | Session cookies are `Secure` | Build auth cookies only with `jwt::auth_cookie`. `auth_cookie_secure()` must be true in production. |
| 2.3.2 | 3.4.2 | Session cookies are `HttpOnly` | Same helper. Never expose the session token to JavaScript. |
| 2.3.3 | 3.5.2 | Session tokens, not static API secrets | User traffic uses JWT sessions. API keys are for services only, hashed at rest, scoped, and external keys must expire. |
| 2.3.4 | 3.5.3 | Stateless tokens resist tampering and replay | Verify signature and `exp` on every request through `get_user_id_from_request`. Never decode without verifying. |
| 2.4.1 | 3.7.1 | Re-authenticate before sensitive changes | Changing password, email, recovery key, API keys or deleting an account requires the current password or a fresh code. |

## 3. Access control

| ID | ASVS | Requirement | Rule in this repo |
|---|---|---|---|
| 3.1.1 | 4.1.1 | Least privilege, enforced server-side | Every handler calls `get_user_id_from_request`, then `require_permission` / `require_org_access` where a role applies. `frontend/src/auth/permissions.ts` is display only. |
| 3.1.2 | 4.1.2 | Access attributes cannot be set by the user | Take `user_id`, role and org from verified credentials and the database, never from the body, query or JWT role claims. |
| 3.1.3 | 4.1.5 | Fail closed | On any error in an auth or permission check, deny. A missing secret or config disables the feature (see `/gmail/push` returning 503). |
| 3.1.4 | 4.2.1 | No insecure direct object references | Every query by id also filters by the caller's `user_id` or organization. Keep row-level security working. |
| 3.1.5 | 4.2.2 | Anti-CSRF | Keep `SameSite` on the auth cookie and the single-origin CORS allowlist. State-changing routes must not be `GET`. |
| 3.1.6 | 4.3.2 | No directory browsing | No static file listing. Uploaded files are served only through authenticated `/api/files/{id}/download`. |
| 3.2.1 | — | Only recommended OAuth flows | Authorization-code flow only. No implicit flow, no password grant. |
| 3.2.2 | — | Validate `redirect_uri` and `state` | Every OAuth callback checks `state` against a server-side value and uses a fixed redirect URI. |
| 3.3.1 | 4.3.1 | MFA on admin interfaces | Platform-admin and organization-admin surfaces require a second factor. |

## 4. Communications

| ID | ASVS | Requirement | Rule in this repo |
|---|---|---|---|
| 4.1.1 | 9.1.2 | TLS 1.2 or newer everywhere | Do not add `http://` or `ws://` URLs for production. Do not enable TLS 1.0/1.1 or weak ciphers in `infra/nginx`. |
| 4.1.2 | 9.2.1 | Trusted certificates | Never disable certificate verification (`danger_accept_invalid_certs`, `rejectUnauthorized: false`). |
| 4.1.3 | — | No weak cryptography | AES-256-GCM, HKDF-SHA512, SHA-256 or stronger, RSA 2048 or larger. No MD5, SHA-1, DES, ECB, or hand-rolled crypto. |
| 4.1.4 | 6.2.1 | Crypto fails securely | Use `wayve_security::encryption`. A decrypt failure returns a generic error and never falls back to plaintext. |

## 5. Data validation

| ID | ASVS | Requirement | Rule in this repo |
|---|---|---|---|
| 5.1.1 | 5.1.1 | HTTP parameter pollution | Parse input into typed serde structs. Do not read raw query strings by hand. |
| 5.1.2 | 5.1.5 | Redirects go to an allowlist | Redirect only to fixed paths or `FRONTEND_URL`. Never redirect to a URL taken from the request. |
| 5.1.3 | 5.2.4 | No `eval` or dynamic code | No `eval`, `new Function`, or string `setTimeout` in the frontend. |
| 5.1.4 | 5.2.5 | Template injection | User input is data passed to a template, never part of the template source. |
| 5.1.5 | 5.2.6 | Server-side request forgery | Any URL the server fetches for a user must be checked against an allowlist of hosts and must not reach private or metadata addresses. |
| 5.1.6 | 5.3.10 | XPath and XML injection | Use a parser with external entities disabled. Do not build XML or XPath by string concatenation. |
| 5.1.7 | 5.3.3 | Cross-site scripting | Let React escape output. Any `dangerouslySetInnerHTML` must receive sanitized HTML (DOMPurify or an equivalent). Email bodies render sandboxed. |
| 5.1.8 | 5.3.4 | SQL injection | sqlx bind parameters only. Never `format!` user input into SQL, including `ORDER BY` and table names. |
| 5.1.9 | 5.3.8 | OS command injection | Do not pass user input to a shell. Use `Command` with an argument array and a fixed program. |
| 5.1.10 | 5.3.9 | File inclusion | Never build a filesystem path from user input. Look files up by database id. |
| 5.2.1 | 12.2.1 | Malicious uploads | Enforce a size limit, store outside the web root, and serve with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. |

## 6. Configuration

| ID | ASVS | Requirement | Rule in this repo |
|---|---|---|---|
| 6.1.1 | — | No components with known exploitable vulnerabilities | No dependency with a CVE of CVSS 7.0 or higher. `cargo audit`, `cargo deny check` and `npm audit --audit-level=high` must pass after any dependency change. Each ignore needs a written reason. |
| 6.2.1 | 14.3.2 | No debug mode in production | No debug endpoints, stack traces or verbose errors in responses. Dev-only routes are compiled or configured out of production. |
| 6.3.1 | 14.5.2 | `Origin` is not an auth signal | CORS is a browser control only. Never authorize a request because of its `Origin` or `Referer`. |
| 6.4.1 | 10.3.3 | No subdomain takeover | Remove a DNS record before deleting the resource it points to. |
| 6.5.1 | 7.1.1 | No credentials in logs | Never log passwords, JWTs, API keys, OAuth tokens, reset codes or message bodies. Log an id or a hash. |
| 6.6.1 | 8.2.3 | Browser storage cleared at logout | Any new `localStorage`, `sessionStorage` or IndexedDB key holding user data must be removed in the logout path in `frontend/src/auth/`. |
| 6.7.1 | 6.4.1 | Secrets stored securely | Secrets live in server-only env files. Never commit one, never add a default value for one in code. gitleaks must pass. |

## Checks to run before committing

| Change | Command |
|---|---|
| Any backend code | `cd backend && cargo clippy -- -D warnings` |
| Rust dependency added or bumped | `cd backend && cargo audit --deny warnings && cargo deny check` |
| npm dependency added or bumped | `cd frontend && npm audit --audit-level=high` |
| Anything, before pushing | `gitleaks detect --source . --no-banner --redact` |

`.github/workflows/security.yml` runs these plus Semgrep (OWASP Top Ten),
Trivy and a ZAP baseline on every pull request. Its results count only when
the workflow actually runs and is green.

## Known gaps

Full static audit of the code, 2026-11-23, against all 48 requirements
(working tree of `fix/casa-hardening` at `96710129`, with uncommitted OAuth work
in progress). Nothing was run against production. Items marked ✔ were
re-checked by hand; the rest come from the audit and should be confirmed while
fixing. Remove a row only when its fix is merged **and deployed**.

### Scorecard

| Chapter | Pass | Partial | Fail | Not verified |
|---|---|---|---|---|
| 1 Authentication (8) | 1.1.3, 1.2.1, 1.3.3 | 1.3.1, 1.3.2, 1.3.4 | 1.1.1, 1.1.2 | — |
| 2 Sessions (9) | 2.2.3, 2.3.3 | 2.3.1, 2.3.2, 2.3.4, 2.4.1 | 2.1.1, 2.2.1, 2.2.2 | — |
| 3 Access control (9) | 3.1.6, 3.2.1 | 3.1.5, 3.2.2 | 3.1.1, 3.1.2, 3.1.3, 3.1.4, 3.3.1 | — |
| 4 Communications (4) | 4.1.2 | 4.1.1, 4.1.3, 4.1.4 | — | — |
| 5 Data validation (11) | 5.1.2, 5.1.3, 5.1.4, 5.1.6, 5.1.8, 5.1.9, 5.1.10 | 5.1.1, 5.1.7, 5.2.1 | 5.1.5 | — |
| 6 Configuration (7) | 6.3.1 | 6.2.1, 6.7.1 | 6.1.1, 6.5.1, 6.6.1 | 6.4.1 |
| **Total (48)** | **16** | **17** | **14** | **1** |

### P0: account takeover or unlimited access (fix first)

| ID | Gap | Where | Fix |
|---|---|---|---|
| 2.4.1, 3.1.2 | ✔ A session (or a `profile:read` API key) can replace the recovery envelope without the password, then the unauthenticated recover endpoint sets a new password: permanent takeover. Fixed on `fix/casa-hardening` (uncommitted): replacing or deleting an envelope on file needs the current password / auth key (`verify_current_credential`); only the first envelope is session-only; accounts without a password can't replace one; API keys can't reach `/api/me/{wrapped-key,basic-key,login-wrap}` and `/api/me` writes need `admin`. Still open: a stolen session on an account with NO envelope yet can create the first one. | `routes/recovery.rs:74`, `routes/auth.rs:751`, `wayve-security/src/api_key.rs:180` | Require current password or fresh code on wrapped-key and login-wrap writes; map non-GET `/api/me*` to no API-key scope. |
| 1.1.1, 3.1.5 | ✔ Login rate limit bypassed by percent-encoding (`/api/%6Cogin`); nginx limits are `dry_run`; no per-account lockout. Fixed on `fix/casa-hardening` (uncommitted): limiter keys on the router's decoded path (`routed_path`), nginx `*_dry_run` removed. Still open: per-account lockout, limits on verify-email / reset / change-password / admin-create. | `middleware/rate_limit.rs:118`, `infra/nginx/nginx.prod.conf.template:121,232` | Key the limiter on the matched route pattern; remove `*_dry_run on`; add a per-account failure counter; cover verify-email, reset, change-password, admin-create. |
| 3.1.2 | ✔ Admin user creation takes `role` from the body with no `can_assign_role` check, so an org admin or security member can mint an owner. Fixed on `fix/casa-hardening` (uncommitted): `new_account_role` checks the requested or default role with `can_assign_role` before any write, only an owner can create an owner, unknown roles are a 400. Still open: user + membership inserts are not one transaction. | `routes/user/organizations.rs:1595` | Call `can_assign_role`, default to member, single transaction. |
| 3.1.3 | ✔ A missing membership row resolves to Owner for `platform_admin` / `organization_admin`. Fixed on `fix/casa-hardening` (uncommitted): resolves to Guest; the boot backfills (`init.sql`, `startup.rs`) grant `guest` instead of `owner`. | `wayve-security/src/rbac.rs:479` | Default to deny or Guest. |
| 3.1.2 | Any member, guests included, can create an `org_wide` webhook and receive colleagues' mail metadata, meeting links and tasks; no `WebhooksManage` check. | `webhooks/handler.rs:147`, `webhooks/events.rs:135` | Require `WebhooksManage` for webhook CRUD. |
| 5.1.5 | ✔ Webhook SSRF with response read-back: prefix check lets `http://localhost…`, `http://localhost.attacker.tld` and loopback through in production. Fixed 2026-11-29 (not deployed): create and update go through the shared outbound guard (`wayve-security/src/outbound.rs`: parsed URL, https only, no internal address, no credentials in the URL), and the dispatcher rechecks every delivery and sends with the guarded client (no redirects, DNS answers vetted and pinned). | `webhooks/handler.rs:88-99`, `webhooks/dispatcher.rs:207` | Parse the URL, https only in prod, reuse the MCP IP guard (`integrations/mcp/client.rs:67`) at save and send. |
| 3.1.3 | SCIM deprovision only sets `account_type = 'guest'`; the user keeps access by password, session and API key. | `scim/handler.rs:415` | Add `users.disabled_at`, enforce in login, `resolve_role_context` and API-key resolution. |
| 3.1.4 | SCIM PUT can rewrite any org member's email (owner included), then password reset takes the account; SCIM tokens mintable by `developer`. | `scim/handler.rs:364` | Limit SCIM writes to SCIM-provisioned users; gate token minting on `SsoManage`. |
| 3.2.2, 1.3.1 | `sso_configs.enforce_sso` is stored and editable but never read: members of an org with "enforce SSO" on still sign in by password, Google, Microsoft and password reset, so the IdP's MFA and offboarding are bypassed. (2026-11-25) | `routes/sso.rs:39`, `routes/auth.rs:259` (login), Google/Microsoft callbacks, password reset | Check the user's org `enforce_sso` (enabled config) on every non-SSO sign-in and reset; exempt a break-glass owner. |
| 3.1.4 | Platform staff with `InboxManage` can PATCH any private mailbox to shared, join it, read it and send as the owner. | `routes/shared_inbox.rs:207` | PATCH never flips false to true; add `AND is_shared = TRUE`. |
| 3.2.2 | Microsoft sign-in takes identity from tenant-controlled `mail` / `otherMails`; with the `common` authority a foreign tenant can sign in as a victim. Depends on prod `MICROSOFT_AUTHORITY`. | `email/outlook_oauth.rs:463`, `external.rs:129` | Key identity on ID-token `tid`+`oid`; pin the authority. |
| 6.5.1, 2.1.1 | ✔ Session JWTs and the Gmail push secret are written to `tracing.log` and the nginx access log via `?token=` (iOS uses it; SSO puts the JWT in the redirect fragment). | `main.rs:109`, `chat/websocket.rs:229`, `call/handler.rs:521`, `routes/sso.rs:617`, `ios/Fluxze/Chat/ChatSocket.swift:32` | Drop `?token=`; iOS sends `Authorization`; log path without query; nginx `log_format` with `$uri`; purge logs, rotate `GMAIL_PUSH_SECRET`. **Progress:** root span redacts secret query values (#431); prod nginx logs the path without query or Referer (`log_format no_query`); iOS `ChatSocket` sends `Authorization: Bearer`. **Log purge done 2026-11-26:** pre-redaction `tracing.log.3`–`.5` deleted (the only files with JWTs / secret query values); all containers' `docker logs` were discarded on the 13:50Z recreate; `error_logs`, `activity_events`, `audit_logs`, postgres/redis logs scanned clean. **Open:** server `?token=` fallback (keep until pre-fix iOS builds age out), secret rotation. |
| 6.1.1 | ✔ `cargo audit`: 33 vulnerabilities, incl. actix-http request smuggling and decompression bombs, actix-web memory exhaustion, lettre SMTP injection, rustls. | `backend/Cargo.lock` | `cargo update`; bump actix-web ≥ 4.18.2, actix-http ≥ 3.21.3, lettre ≥ 0.11.24, rustls ≥ 0.23.46, h2, url, cookie. |
| 3.3.1 | ✔ No second factor exists anywhere; entering admin mode needs only the session. Fixed on `feat/admin-totp-mfa`: every sign-in starts in normal mode; admin mode needs a TOTP or one-time recovery code (`routes/mfa.rs`, `switch_session_mode`), 5 wrong codes lock it for 15 min, enrolment needs a sign-in < 15 min old. Owners without a recovery path need a DB reset of `user_totp`. | `routes/auth.rs:503` | TOTP enrolment, required at login for admin accounts and in `switch_session_mode`. |

### P1: high or medium

| ID | Gap | Where |
|---|---|---|
| 2.3.1, 3.1.3 | ✔ `auth_cookie_secure()` defaults to **false** when `AUTH_COOKIE_SECURE` is unset, so a prod env file that omits it ships the session cookie without `Secure`. Only the `.env.production.example` sets it (now pinned by `casa_check.py required`); `preflight.sh` doesn't check it. Found 2026-11-23. | `wayve-security/src/config.rs:49`, `scripts/preflight.sh` (default to true unless explicitly dev, or fail preflight when unset in production) |
| 2.2.1, 2.2.2 | ✔ Logout, password change/reset and deletion don't invalidate the JWT (valid up to 24 h). Fixed on `feat/token-revocation`: tokens carry `iat` + `jti`; `SessionRevocationMiddleware` checks `revoked_sessions` (logout) and `users.tokens_valid_after` (sign out everywhere, own password change except the current session, emailed and recovery-phrase reset, admin member reset, SCIM deactivate/delete) and fails closed; a deleted user's token is refused; open chat/call sockets close on a revoke-all. Role changes need no revocation (permissions are read from the DB per request). Still open: a token minted before this deploy has no `jti`, so logging it out alone isn't possible (it still ends on revoke-all and expires ≤ 24 h). | `wayve-security/src/jwt.rs`, `session_revocation.rs`, `middleware/session_revocation.rs` |
| 2.3.2 | Same JWT returned in JSON to the browser and kept in JS memory, defeating HttpOnly. | `routes/auth.rs:441,571`, `frontend/src/auth/token.ts`, `frontend/src/api/client.ts:104` |
| 2.3.1, 6.2.1 | `AUTH_COOKIE_SECURE` and `RWAYVE_ENV` default to insecure values when unset. | `wayve-security/src/config.rs:49`, `wayve-server/src/config.rs:97` |
| 2.4.1 | No re-auth for account/org delete, API key creation, role changes, first password on Google accounts (admin mode now needs a TOTP code, 3.3.1). | `routes/user/organizations.rs`, `routes/api_keys.rs`, `routes/user/members.rs` |
| 1.1.2 | Admin-issued temporary passwords never expire or force a change. **Progress:** fixed in code (2026-11-29, not yet deployed): a password an admin sets (`POST /api/admin/users`, typed or generated, and the member reset in `organization/keys.rs`) sets `users.password_change_required` and `temp_password_expires_at` (72 h). Login and `POST /api/profile/password` refuse it after the expiry (403 `temporary_password_expired`). Until the user chooses their own password, `SessionRevocationMiddleware` answers 403 `password_change_required` to every request outside `temp_password::allowed_while_change_required` (change password, logout, `/api/me`, sign-in and emailed-reset endpoints). The flag clears on change, emailed reset and recovery-phrase reset. Generated passwords now come from `OsRng`. Still open: `POST /api/admin/organizations` (`routes/user/organizations.rs:273-288`) creates the organization owner with a password the platform admin typed and does NOT mark it temporary (found 2026-11-29 on re-check); the iOS and Android apps have no change-password step, so an account with a temporary password must first sign in on the web; a typed admin password can't be checked for reuse as the new password on the server (scheme-2 credentials are salted client-side), only in the browser. Row stays until deployed. | `temp_password.rs`, `middleware/session_revocation.rs`, `routes/user/organizations.rs`, `organization/keys.rs`, `routes/auth.rs` |
| 3.1.1 | Embed tokens act as a full session for any GET, including `/ws/chat`. | `embed/middleware.rs:91` |
| 3.1.1 | Personal accounts resolve to Owner, reaching `/api/admin/users` and SIEM settings. | `wayve-security/src/rbac.rs:494`, `routes/audit.rs:734` |
| 3.1.1 | Slack integration has no role check; repo-grant check bypassed for non-`repos/` GitHub proxy paths. | `integrations/slack/handler.rs:29`, `github_proxy.rs:539` |
| 3.1.2 | `github_login` unvalidated into a GitHub API path signed with the shared PAT (path traversal). | `repo_access/handler.rs:456`, `repo_access/github.rs:155` |
| 3.1.2 | Channel `member_ids` unchecked: any account can add arbitrary users and read their emails. | `chat/channel_create.rs:49` |
| 3.1.3 | GitHub webhook accepts unsigned requests when the secret is unset; `visible_projects` fails open; un-sharing a mailbox leaves members. | `integrations/github.rs:120`, `github_proxy.rs:1684`, `routes/shared_inbox.rs:204` |
| 3.1.4 | Figma links readable and deletable cross-tenant; repo grants keyed by repo name; no rank ceiling for admin-over-member ops. **Progress (2026-11-29, not deployed):** the Figma part is gone: the integration was removed (`figma.rs`, its routes, `figma_links` / `figma_accounts`); the other two items stay open. | `figma.rs:584,616`, `repo_access/handler.rs:229`, `wayve-security/src/rbac.rs:660` |
| 3.2.2 | Google, Microsoft and SSO sign-in callbacks are not bound to the starting browser (login CSRF); no PKCE outside SSO. | `email/oauth_flow.rs:234`, `email/outlook_oauth.rs:112`, `routes/sso.rs:446` |
| 5.1.5 | SSRF via Jira/GitLab base URL, SSO discovery (`jwks_uri`, `token_endpoint`), SIEM webhook, IMAP/SMTP host; shared HTTP client follows redirects. Fixed 2026-11-29 (not deployed): all of them use the shared outbound guard (`wayve-security/src/outbound.rs`) at save and at send. Still open: the operator's own `SIEM_WEBHOOK_URL` env target is trusted and not address-checked (redirects are off). | `integrations/jira/handler.rs:103`, `integrations/gitlab/handler.rs:103`, `wayve-security/src/sso.rs:118`, `routes/audit.rs:783`, `email/imap.rs:93` |
| 5.2.1 | No size limit or quota on task, ticket, story and support attachments; chat and email attachments echo client MIME type. | `tasks/attachments.rs`, `tickets/attachments.rs`, `user_stories/attachments.rs`, `routes/support.rs:439`, `chat/attachments.rs:201` |
| 6.5.1 | Gemini key in a logged URL; page URL with reset/invite tokens sent to error logs; reset tokens, codes and webhook secrets stored unhashed. **Progress (2026-12-09, `feat/emailed-password-reset`, not deployed):** reset tokens are stored as SHA-256 only (`hash_reset_token`); codes and webhook secrets still open. | `ai/agent.rs:403`, `frontend/src/api/errorLogs.ts:113`, `routes/auth.rs:622`, `webhooks/handler.rs:154` |
| 6.6.1 | Org master private key (IndexedDB `wayve_org_keys`) never cleared; user private key kept after session expiry; tab titles, calendar list, mailbox names survive logout. **Progress (2026-11-29, not deployed):** org key, tab titles and calendar list are cleared at logout by `clearUserStorage()`; session expiry clears them too, and also wipes the user private key (`clearKeys`). | `frontend/src/orgKeys/orgKeyStore.ts:85`, `frontend/src/auth/AuthContext.tsx:614-684` |
| 6.7.1 | gitleaks reports 5 findings (test fixtures, likely false positives); allowlist is broad; root-level live secrets protected only by `.gitignore`. | `.gitleaks.toml` |
| 4.1.1 | Jira, GitLab and SIEM accept `http://` and send credentials in clear. Fixed 2026-11-29 (not deployed): the outbound guard refuses anything but https for user-saved addresses. | same files as 5.1.5 |

### P2: low

| ID | Gap | Where |
|---|---|---|
| 1.3.1 | Reset link 30 min and admin code 15 min exceed the 10 min in ASVS 2.7.2. **Progress (2026-12-09, `feat/emailed-password-reset`, not deployed):** reset link is 10 min; the 15 min admin code is still open. The emailed reset is re-enabled in the UI by the same branch, and `/api/reset-password` now has a backend rate limit (10 per 15 min). | `routes/auth.rs:23,26` |
| 1.3.2 | Reset-token consume not atomic; older reset tokens stay valid after a reset. **Fixed (2026-12-09, `feat/emailed-password-reset`, not deployed):** one `UPDATE … WHERE used_at IS NULL AND expires_at > NOW() RETURNING` consumes the link, and a reset voids the user's other unused links. Remove the row once deployed. | `routes/auth.rs` (`reset_password`) |
| 1.3.4 | Attempt cap is read-then-write (racy); `/api/verify-email` has no rate limit. | `routes/auth.rs:1029-1063`, `routes/user/organizations.rs:1262` |
| 2.3.4 | No JWT secret length floor; no `iss`/`aud`; one secret for sessions, embed tokens and the fake salt. | `wayve-security/src/config.rs`, `embed/tokens.rs:67` |
| 3.1.5 | No Origin check on cookie-authenticated writes or WebSocket upgrades; `GET /api/chat/direct-messages` changes state. | `main.rs`, `chat/direct_messages.rs:110` |
| 4.1.3 | Gmail push secret compared with `!=`; `AES_KEY` accepts ASCII; client PBKDF2 floor 100k. | `email/gmail_push.rs:147`, `wayve-security/src/encryption.rs:205`, `email/secure.rs:82` |
| 4.1.4 | Several decrypt call sites fall back to the stored or plaintext value on failure. | `organization/impersonate.rs:28`, `email/repo.rs:33,1041`, `scheduler/handler.rs:29` |
| 5.1.1 | Raw query strings hand-parsed and forwarded to GitHub. | `github_proxy.rs:102,122,742`, `email/connect_return.rs:18` |
| 5.1.7 | Docs page uses a regex sanitizer (safe only while docs are compiled in); GitLab `web_url` href unchecked; non-prod nginx CSP allows `unsafe-inline`. | `frontend/src/marketing/Docs.tsx:11`, `frontend/src/tasks/GitlabBadge.tsx:14` |
| 1.1.1 | `POST /api/mobile/installs` is anonymous and writes a row per new install id, with no rate limit (unlike `/api/visits`); fields are length-capped but the table can be flooded. Found 2026-11-28. | `routes/mobile_installs.rs:53`, `middleware/rate_limit.rs` (`auth_limit_rule`) |
| 6.2.1 | Several handlers return raw internal error strings; `MCP_ALLOW_PRIVATE_HOSTS` honoured in production. | `email/provider.rs:877,985`, `email/imap.rs:326`, `ai/handler.rs:82`, `routes/sso.rs:386`, `external.rs:154` |

### Not verifiable from the code

| ID | What the owner must check |
|---|---|
| 6.4.1 | DNS: `rwayve.maheshg.me`, `status.rwayve.maheshg.me`, `maheshg.me`, `fluxze.com`, `www.hadalspace.com` point only at resources you own; the S3 bucket `fluxze-desktop-downloads` (desktop auto-update feed) must never be deleted. |
| 2.3.1, 3.2.2, 3.1.3 | ✔ Checked on the prod container 2026-11-25: `AUTH_COOKIE_SECURE=true`, `RWAYVE_ENV=production`, `MICROSOFT_AUTHORITY=…/consumers`, `GITHUB_WEBHOOK_SECRET` set (64 chars), `MCP_ALLOW_PRIVATE_HOSTS` unset. Re-check after any env change. |
| 6.7.1 | The historical Zoom, Google and Outlook credentials in git history were really rotated. |
| 4.1.1, 4.1.2 | Qualys SSL Labs grade B or higher for every public hostname (the lab asks for this report). Live check 2026-11-25: TLS 1.2/1.3 only, Let's Encrypt cert valid to 2027-02-22 covering all four names, HSTS 1 y, CSP with `frame-ancestors 'none'`, nosniff; TLS 1.2 still offers CBC-SHA suites (see below). |

## Email surface validation (2026-11-25)

Scope: the Gmail/Outlook/IMAP mailbox product only (`email/**`, email, account,
mailbox-connect and shared-inbox routes, the auth/RLS plumbing they use, the web
Emails pages and mailbox settings, the iOS email views). Audited read-only against
`main` @ `89b17993`, which is what production runs, plus live probes of
hadalspace.com and the prod container. Rows above that this re-checked keep their
status unless noted here.

### Scorecard (email surface)

| Chapter | Pass | Partial | Fail | N/A |
|---|---|---|---|---|
| 1 Authentication | 1.1.2, 1.2.1, 1.3.3 | 1.3.1, 1.3.2, 1.3.4 | 1.1.1 | 1.1.3 |
| 2 Sessions | 2.2.3, 2.3.3 | 2.2.2, 2.3.1, 2.3.2, 2.3.4, 2.4.1 | 2.1.1, 2.2.1 | — |
| 3 Access control | 3.1.6, 3.2.1 | 3.1.1, 3.1.2, 3.1.4, 3.1.5 | 3.1.3, 3.2.2, 3.3.1 | — |
| 4 Communications | 4.1.2 | 4.1.1, 4.1.3, 4.1.4 | — | — |
| 5 Data validation | 5.1.2, 5.1.3, 5.1.4, 5.1.6, 5.1.8, 5.1.9, 5.1.10 | 5.1.1, 5.1.7, 5.2.1 | 5.1.5 | — |
| 6 Configuration | 6.3.1 | 6.2.1, 6.6.1, 6.7.1 | 6.1.1, 6.5.1 | 6.4.1 (DNS, owner check) |
| **Total (48)** | **16** | **21** | **9** | **2** |

Re-checks of rows above: encoded-path rate-limit bypass and nginx `dry_run`
**fixed and live** (running nginx has both `limit_req` zones, no `dry_run`);
missing-membership → Owner **fixed** (now Guest); Gmail push fail-open **fixed**
(503 when unset). **Still open:** 3.3.1 — no TOTP in `main` (`feat/admin-totp-mfa`
is not merged, so the ✔ above does not describe production); 6.1.1 — `cargo audit`
still 33 advisories, email-relevant: lettre 0.11.22 (SMTP command injection,
STARTTLS injection, misrouted quoted local parts), actix-http 3.12.1 / actix-web
4.13.0 (smuggling, decompression DoS), rustls 0.23.40, h2; `cargo deny`
licenses/bans/sources pass; `npm audit` 0 high/critical; gitleaks 5 history / 3
tree hits, all test fixtures.

### New gaps — email surface

| ID | Sev | Gap | Where | Fix |
|---|---|---|---|---|
| 3.1.1, 3.1.2 | P1 | ✔ `POST /api/emails/internal` accepts any `recipient_user_ids` with no tenant/contact check and stores recipients' addresses on the sender's Sent copy: any account can spam every user in every tenant and dump the user directory. | `email/send.rs:395,454,521-534` | Restrict recipients to tenant/known contacts; don't store addresses on the Sent copy. |
| 3.1.3, 3.1.4 | P1 | ✔ Shared-inbox access never checks `is_shared`; `PATCH {is_shared:false}` keeps members, who keep reading and sending as the owner. | `email/shared_inbox.rs:57-77`, `email/repo.rs:279-288`, `email/account.rs:136-146`, `body_handlers.rs:125`, RLS `init.sql:3072,3084,3116,3126` | `AND a.is_shared` in every member branch and policy; delete members in the same tx as unshare. |
| 3.2.2 | P1 | ✔ Microsoft sign-in matches existing `auth_provider='google'` users by email (cross-provider takeover); identity not keyed on `tid`+`oid`. Prod pins `consumers`, which limits but doesn't close it. | `email/outlook_oauth.rs:383,470-479` | Match only `microsoft` rows keyed on `tid`+`oid`. |
| 3.2.2 | P1 | ✔ Google sign-in ignores `verified_email` and keys identity on email, not `sub`. | `email/oauth_flow.rs:389,402-424` | Require `verified_email`; key on `sub`. |
| 3.2.2 | P1 | Login CSRF defeats the pending-grant confirm: an attacker signs the victim's browser into the attacker's account, the victim connects Gmail, the grant confirms into the attacker's account. No PKCE. | `email/oauth_flow.rs:279-570`, `email/outlook_oauth.rs:172`, `email/pending_grant.rs:115` | Pre-auth nonce cookie bound to the state row; PKCE. |
| 5.1.5, 1.1.1 | P1 | IMAP/SMTP host+port unchecked: SSRF/port scan into the VPC and metadata service; `imap/test-login` is an unlimited password oracle against any IMAP server; SMTP errors echoed. Fixed 2026-11-29 (not deployed): IMAP and SMTP resolve through the outbound guard and connect to the vetted address; `imap/test-login` and `imap/connect` are limited to 10 per 5 minutes per IP. Still open: any port on a public host is allowed, the limit is per IP only, SMTP send errors are still echoed. | `email/imap_routes.rs:108-134`, `email/imap.rs:84-122,302-335` | Private-IP guard (`mcp::client::is_blocked_ip`) at save and connect; per-user/IP limit; generic errors. |
| 4.1.4 | P1 | Email `sender`/`receiver` still written in plaintext beside their ciphertext (confirmed in prod data). | `email/repo.rs:1329-1330,1387-1388,1647-1648,1680-1681` | Bind NULL, null on conflict, backfill, drop plaintext readers. |
| 2.2.1 | P1 | Deleting a user cascades `email_accounts` (prod FK) but never revokes the Google grant; the primary mailbox can't be disconnected at all, so its grant can never be revoked from the app. | `routes/user/organizations.rs:1088-1095`, `routes/account.rs:79-96` | Call `revoke_after_mailbox_delete` on every user-delete path; allow primary disconnect after re-auth. |
| 2.2.3 | P1 | ✔ `POST /api/session/mode` re-mints a fresh 24 h JWT for any session, so a stolen token never expires. Fixed on `feat/token-revocation`: the new token keeps the old `exp`, the old token is revoked, and an API key or embed token (no session) gets 401. | `routes/auth.rs` | — |
| 3.1.1, 2.3.4 | P1 | Embed-token scopes are never checked; any embed token reads `/api/emails*` bodies and attachments. | `embed/middleware.rs:134`, `wayve-security/src/jwt.rs:186-192` | Check `required_scope(method, path)` against token scopes. |
| 1.3.4, 4.1.3 | P1 | Secure-message passphrase brute-forceable offline (ciphertext + salt public to link holders, 6-char min client-only, server PBKDF2 floor 100k, no ceiling → recipient DoS). | `email/secure.rs:82,196-240`, `frontend/src/emails/secureSend.ts:68` | Clamp 600k–2M; ≥12-char or generated passphrase; shorter TTL. |
| 6.5.1 | P1 | ✔ Secure-message bearer token logged in clear on a failed revoke. | `email/secure.rs:269` | Log a hash prefix. |
| 6.5.1, 2.1.1 | P1 | Default root span and nginx `combined` log full URLs: Gmail push `?token=`, OAuth `code`/`state`, `/api/secure-messages/{token}`. Secure tokens stored unhashed. | `main.rs:109`, `infra/nginx/nginx.prod.conf.template:10`, `email/secure.rs:201,226,263` | Route-only root span; nginx `log_format` with `$uri`; hash tokens at rest; Pub/Sub OIDC push auth. **Progress:** nginx access log now drops the query and Referer; path-embedded secure tokens still logged. |
| 6.5.1, 2.1.1 | P2 | `ActivityLogMiddleware` stores the raw request path in the activity table for every signed-in request, so the secure-message bearer token in `DELETE /api/emails/secure/{token}` (and `/api/email/send-secure/{token}`), and in `GET /api/secure-messages/{token}` when opened while signed in, is persisted in clear. The root span's `http.target` also keeps these path tokens (it redacts only query values). Found 2026-11-25. | `middleware/activity_log.rs:60,72`, `observability/root_span.rs:100` | Record `match_pattern()` (`/api/secure-messages/{token}`) instead of the raw path, in both places; or move the token out of the path. **Progress:** root span half fixed (path params redacted, uncommitted 2026-11-25); activity table still open. |
| 6.5.1, 2.1.1 | P1 | The frontend container's own nginx (`nginxinc/nginx-unprivileged`, `frontend/nginx.prod.conf` sets no `access_log`) keeps the image default `log_format main`: full `$request` **with query** plus `$http_referer`, to stdout (`docker logs`). The edge proxies every page request to it unchanged, so `/reset-password?token=…`, `/m/{secure token}` and the Referer of every asset those pages load are logged in clear, undoing the edge `no_query` fix for page routes. Confirmed against the image 2026-11-25. | `frontend/nginx.prod.conf`, `frontend/Dockerfile.prod:20` | `access_log off;` in the frontend server block (the edge already logs), or a path-only `log_format` like the edge's. **Progress:** `access_log off;` added (uncommitted 2026-11-25); needs a frontend image rebuild + deploy. |
| 6.5.1, 2.1.1 | P2 | Secure-message bearer token in the URL path is logged in clear: the root span's `http.target` (written on span close to `logs/tracing.log`, JSON, `FmtSpan::CLOSE`) redacts only query values, and the edge `no_query` format keeps the path. Affects `GET /api/secure-messages/{token}` (public, called by the `/m/{token}` page), `DELETE /api/emails/secure/{token}`, `DELETE /api/email/send-secure/{token}` and the page load `/m/{token}`. Confirmed in code 2026-11-25. | `observability/root_span.rs:100`, `infra/nginx/nginx.prod.conf.template:21-28`, `email/secure.rs:80` | Log `match_pattern()` instead of the raw path in the root span; in nginx, map `^/(api/secure-messages|api/emails/secure|api/email/send-secure|m)/[^/?]+` to `/$1/[REDACTED]` for `$log_path`. Longer term, move the token to the URL fragment (`/m#token`) and a POST body. **Progress:** both fixed in code (uncommitted 2026-11-25): `redact_path` in the root span; `$log_path` map regex verified on nginx 1.29. Edge nginx needs a rebuild + deploy; tokens already in logs need a purge. |
| 3.1.1, 3.1.2 | P0 | API-key scope was judged on the raw path while actix routes on the percent-decoded one: a `profile:read` key calling `GET /api/me/%62asic-key` matched `/api/me` (profile:read) but reached `get_basic_key`, which returns the user's server-decrypted PKCS#8 private key. Same for `%77rapped-key`, `login-wrap` and any other scope boundary. One prod user still has a legacy basic key. Reported 2026-11-26, reproduced by test. | `middleware/api_key.rs:115` | Judge `req.match_info().as_str()` (the routed path), as the rate limiter does. **Progress:** fixed in code + regression test `encoded_key_material_path_is_denied_like_the_plain_one` (uncommitted 2026-11-26); needs deploy. After deploy: search `api_key_audit_log` for `%` in `path` to see if it was used, and migrate or delete the last legacy basic key. **2026-11-26:** deployed (f392af7a); audit log has no encoded paths (but key id 1's rows were cascade-deleted, see the 6.5.1 audit row); last basic-key account (user 34) deleted, 0 remain. |
| 2.2.1 | P1 | ✔ `session_revocation.rs` checked the WebSocket `?token=` for revocation only when the raw path started with `/ws/`, so `/%77s/chat?token=<revoked JWT>` routed to the chat socket and skipped the check. Found 2026-11-26 before merge; fixed on `feat/token-revocation` (the query token is checked on every path, test `a_revoked_websocket_query_token_is_refused`). | `middleware/session_revocation.rs` | — |
| 6.5.1 | P2 | API-key audit rows are deleted with their key: `api_key_audit_log.api_key_id … ON DELETE CASCADE`, and `api_keys` cascades from `users`. Deleting a key or its user erases the only record of what the key did. Confirmed in prod 2026-11-26: key id 1 (the only key ever created) is gone, and so are all its rows, so its use from 2026-07-24 to 2026-10-31 can't be audited for the encoded-path scope bypass (#437). `activity_events` also cascades on user delete and only goes back to 2026-11-19. | `infra/postgres/init.sql:2597`, `:2617` | `ON DELETE SET NULL` plus a copied `key_preview`/`key_name` column on the audit row; never hard-delete audit rows; keep `activity_events` on user delete (SET NULL). |
| 6.5.1, 2.1.1 | P2 | nginx `error_log` (format not configurable) writes the full request line, upstream URL and `referrer` on every `[error]` line: upstream down/timeout and `limit_req` rejections. So `?token=`, push secret, OAuth `code` and reset tokens still reach the error log on failures. Confirmed with the prod template on 2026-11-26. | `infra/nginx/nginx.prod.conf.template` (`error_log … warn`) | Remove the secrets from URLs (Bearer header, Pub/Sub OIDC, reset token in the fragment or a POST body); or raise `error_log` to `crit` and accept the lost diagnostics. |
| 6.6.1 | P1 | Session expiry keeps the private key that decrypts mail. (`rwayve.emailAccountNames` is no longer written or read since the sidebar rename was removed; the Emails page deletes any leftover copy.) **Progress (2026-11-29, not deployed):** the session-expiry handler now calls `clearKeys()` and `clearUserStorage()`, same as logout; users unlock their key again at the next sign-in. Row stays until deployed. | `frontend/src/auth/AuthContext.tsx:614-631` | Clear keys and mailbox caches on expiry and logout. |
| 3.1.4 | P2 | Body cache serves plaintext for 5 min after a shared-inbox member is removed. | `email/body_handlers.rs:20-21,101-105` | Re-check access before serving cache. |
| 3.1.4 | P1 | RLS is barely engaged on email: the app pool is superuser and only 4 email files use `with_rls_user_tx`; the rest rely on hand-written `WHERE`. | `db.rs:41-45`, `email/**` | Run email handlers in `with_rls_user_tx` or connect as a non-superuser role. |
| 3.1.4, 5.1.8 | P1 | RLS bypass flag is self-service: every policy trusts `current_setting('app.bypass') = 'on'`, and any role (including `wayve_app`) may set a custom GUC, so one injected `set_config('app.bypass','on',true)` inside an RLS-scoped tx disables every policy. Confirmed on dev 2026-11-26: as `wayve_app` with `app.user_id=-1`, notes went from 0 to all 26 rows after the role set the flag itself. | `infra/postgres/init.sql:2999-3240` (every `*_rls` policy), `startup.rs:332-358`, `db.rs:64-71` | Drop `app.bypass` from the policies; do privileged cross-tenant work on a separate `BYPASSRLS` login with its own pool that the API login is not a member of. |
| 3.1.4, 5.1.8 | P1 | `SET LOCAL ROLE wayve_app` is reversible: the session user is the superuser `wayve_user` (`rolsuper`, `rolbypassrls`), so `RESET ROLE` / `SET ROLE` inside the tx restores full rights: RLS off, plus `COPY … TO PROGRAM`, file reads, `ALTER TABLE … DISABLE ROW LEVEL SECURITY`. RLS therefore gives no protection against SQL injection. Confirmed on dev 2026-11-26 (`RESET ROLE` → `current_user = wayve_user`, all rows visible). The `db.rs`/`init.sql` comments claiming a missed path is "a 0-rows bug, never a leak" only hold for a non-superuser login. | `db.rs:41-62`, `email/repo.rs:732-744`, `infra/postgres/init.sql:2970-2974` | Connect the API as a `LOGIN NOSUPERUSER NOBYPASSRLS` role (no membership in privileged roles); schema/DDL under a separate owner role; workers on their own login. **Progress (prod check 2026-11-29):** since #454 the API logs in as `wayve_backend`, which is NOT superuser, so `COPY … TO PROGRAM` / file reads are gone. It still has `rolbypassrls`, owns all 107 tables (so it can `ALTER TABLE … DISABLE ROW LEVEL SECURITY`) and has `CREATE` on `public`, so `RESET ROLE` inside an RLS tx still turns RLS off. |
| 3.1.4 | P2 | `app_is_channel_member` is `SECURITY DEFINER` (runs as its superuser owner) without `SET search_path`, unlike the other definer functions in `init.sql`. Exploitable only if a role can create objects in a schema on the caller's path. | `infra/postgres/init.sql:3148-3151` | Add `SET search_path = public, pg_temp`; qualify `public.channel_members`. **Prod check 2026-11-29:** still unset; owner is now `wayve_backend` (BYPASSRLS, not superuser). |
| 1.2.1, 2.5.4 | P0 | Seeded RBAC test accounts live in prod: 16 users created 2026-05-21 by `seed_rbac.sql` — 7 `@platform.com` platform members (incl. **owner** and **super_admin**) and 9 `@acme.com` members of org 1 "Acme" (incl. owner), all `email_verified`, all sharing one seed password, hashed by pgcrypto at bcrypt cost 6 (`$2a$06$`; the app uses cost 12). `platform.com`/`acme.com` are real third-party domains and the seed addresses are in the public repo, so whoever receives mail for them can `POST /api/forgot-password`, follow the emailed link and become platform owner (no MFA). No audit activity from these accounts since logging began 2026-11-22. Found by prod DB audit 2026-11-29. | prod `users` / `platform_members` / `organization_members`, `infra/postgres/seed_rbac.sql`, `routes/auth.rs:649-770` | Delete the 16 accounts and the Acme org (after a backup); make `seed_rbac_users.sh` refuse when `RWAYVE_ENV=production`; seed only reserved domains (`example.com`/`.test`). **Progress:** ✔ prod data fixed 2026-11-29 15:20Z — all 16 accounts and org 1 "Acme" deleted in one guarded transaction (backup `wayve-prod-20261129T150004Z-pre-seed-delete.sql.gz`, audit row `seed_accounts_deleted`); 0 seed-domain users and 0 cost-6 hashes remain, 2 real platform owners left. Still open in code: the seed script has no production guard and still uses `platform.com`/`acme.com`. |
| 4.1.1, 3.1.1 | P2 | Postgres and Redis on the internal `rwayve_prod_data` network run without TLS (`ssl = off`; Redis has no `requirepass`, `protected-mode no`). Neither is published on the host and the network is `internal`, so exposure is limited to containers on it (backend + workers), but any SSRF or code execution there reaches Redis with no credential. Found 2026-11-29. | `infra/docker-compose.prod.yml`, prod `pg_settings` | Redis `requirepass` (or ACL user) from a server-only env file; Postgres `ssl = on` with a self-signed cert and `hostssl` in `pg_hba`. |
| 6.7.1 | P2 | Full plaintext DB dumps (~1.9 GB each: password hashes, encrypted mail, audit data) sit in `/home/ubuntu/backups` with mode `664` in a `775` directory, unencrypted, on the same disk as the database. Found 2026-11-29. | prod `~/backups/*.sql.gz` | `umask 077` / `chmod 600` in the backup step, encrypt (age/gpg) to a key not on the box, copy off-box, prune. **Progress:** 2026-11-29 `~/backups` is now `700` and every file `600`; new dumps are taken under `umask 077`. Still open: dumps are unencrypted, on the same disk (22 dumps, ~20 GB, disk 86%), with no off-box copy. |
| 1.3.2 | P3 | Expired auth artefacts are never purged: 74 expired `oauth_states`, 21 expired email-verification codes, 1 expired admin-create code (all codes stored as raw 6-digit values), 1 expired `revoked_sessions` row. Also `channels.link_token` (14 invite tokens, 32 chars) is stored raw. Found 2026-11-29. | prod DB | Periodic `DELETE … WHERE expires_at < now()` in a worker; store SHA-256 of codes and invite tokens. |
| 6.5.1 | P1 | Secure-message bearer token and recipient address logged in clear on every SUCCESSFUL send (`info!(… recipient, token = %token …)`); the earlier row covers only the failed-revoke line. Anyone who can read the logs can open the secure link. Found by ADA-spec code review 2026-11-29 (main 4d8df623). | `email/secure.rs:148-154` | Log a SHA-256 prefix; drop the recipient. |
| 6.5.1, 2.1.1 | P2 | Private-channel invite link token is logged in clear twice on `POST /api/chat/channels/{id}/join?t=…` and `GET …/preview?t=…`: the query parameter is named `t`, which `SECRET_PARAM_HINTS` does not match, so the root span's `http.target` keeps it; and `#[instrument(skip(req, pool))]` leaves `link` unskipped, so the span records `LinkQuery { t: Some("…") }`. Anyone who can read `tracing.log` can join the channel. Not present in the local logs (route not exercised). Found by log + code audit 2026-11-29. | `chat/channel_join.rs:46,152`, `observability/root_span.rs:25` | Add `link` to `skip(...)` on both handlers; rename the parameter to `token` (or add an exact-match `t` hint); longer term send it in the POST body. |
| 6.5.1 | P3 | Mail subject, sender and recipient of every synced or acted-on email are written in clear to `audit_logs.metadata` and `logs/user_actions.log` (`email_received`, `email_read`, `email_deleted`, …), although `emails.subject` is encrypted at rest. Subjects carry third-party one-time codes ("Sign in with code: 123456"): 9 such lines in the dev `user_actions.log`, 5 rows in dev `audit_logs` (19,368 `email_received` rows in 7 days). The code comment says this is by design (admin-readable audit). Found by log scan 2026-11-29. | `email/sync.rs:1638`, `email/send.rs:363`, `routes/email.rs` audit calls, `audit.rs:240` | Decide: keep (documented exception), or store `message_id` + a subject hash and resolve the subject from `emails` at read time; at minimum keep it out of the flat file. |
| 6.5.1 | P3 | Gemini transport and parse errors are logged with `error = ?e`; a `reqwest::Error` prints its URL, and the Gemini URL carries `?key=<api key>` (same root cause as the "Gemini key in a logged URL" row). Android logs `"$method $path failed: $e"` to logcat, path unredacted. Re-confirmed 2026-11-29. | `ai/agent.rs:403-425`, `android/.../api/ApiClient.kt:91` | Send the key in the `x-goog-api-key` header; log `e.without_url()`. |
| 2.2.2, 2.2.1 | P2 | A stolen session survives password change, reset and "sign out everywhere": revocation keeps any token with `iat >= cutoff` and the cutoff is truncated to the second, while `POST /api/session/mode` re-mints a token with `iat = now` for any session (normal→normal too) with no rate limit. A holder who calls it a few times a second always has a token minted in the revoke's second, valid until the original `exp` (≤ 24 h). Confirmed in code 2026-11-29. | `session_revocation.rs:76,122`, `routes/auth.rs:571-613`, `wayve-security/src/jwt.rs:131` | Carry the current token's `iat` into the re-minted one; store and compare the cutoff at sub-second precision; rate-limit the route. |
| 1.3.x, 1.1.2 | P2 | Admin-create code does not prove control of the new account's address: the code goes to a caller-chosen `delivery_email`, then the account is inserted under `account_email` with `email_verified = true`. A caller who passes the `members:manage` gate (personal accounts do, see the 3.1.1 row) creates a verified account under someone else's address with a password they chose. Confirmed in code 2026-11-29. | `routes/user/organizations.rs:1154-1158,1573-1580` | Send the code to `account_email` only, or insert unverified when the two differ. |
| 3.1.4 | P2 | Figma link CREATE never checks the ticket/story is visible to the caller, so any account with Figma connected can attach a link to another tenant's ticket or story (the earlier Figma row covers only list/delete). Confirmed in code 2026-11-29. **Progress (2026-11-29, not deployed):** resolved by removal: the Figma integration and its endpoints were deleted. After deploy, hand-apply `infra/postgres/migrations/2026-11-drop-figma.sql` to drop the tables (and the stored Figma tokens). | `figma.rs:487-563` | `ticket_visible_to` / `story_visible_to` in create, list and delete. |
| 3.1.2 | P2 | Repo-access grant/revoke takes any `user_id`: it is never checked against the caller's org, so an org owner can insert a grant for a foreign user, or delete a foreign user's grant when both orgs link the same repo. Confirmed in code 2026-11-29. **Progress (2026-11-29, not deployed):** fixed in code: `resolve_target` checks the target with `target_in_scope` (caller's organization; a `platform_members` row for platform staff; the account itself for a personal owner). An explicit foreign `user_id` gets 404 and a GitHub login that maps to another tenant's user is treated as a GitHub-only collaborator, so no foreign grant row is written or deleted. Regression test `grants_refuse_users_from_another_organization`. Still open: grants are keyed by repo name, so the access grid (`get_access`) still lists users of another tenant that links the same repo. | `repo_access/handler.rs:456-485,596-625` | Target must be in the caller's org (platform: a `platform_members` row); key grants by org. |
| 5.1.5 | P2 | The MCP/AI outbound guard resolves the host, validates the IPs, then lets reqwest resolve again (DNS rebinding; the file header admits it). It is the template for every planned 5.1.5 fix, and the unauthenticated Redis sits on the backend's network. Found 2026-11-29. Fixed 2026-11-29 (not deployed): guarded clients resolve through `GuardedResolver` and connect only to the addresses it vetted. | `integrations/mcp/client.rs:103-113` | Pin the vetted address (`ClientBuilder::resolve_to_addrs` or a filtering `dns_resolver`); one shared guard for webhooks, Jira, GitLab, SSO, SIEM, IMAP/SMTP. |
| 6.1.1 | P2 | Dependency gate is red with no documented exceptions: `cargo audit` reports 5 advisories (cookie 0.16.2, libsqlite3-sys 0.30.1, rustls 0.20.9, h2 0.3.27, webpki-roots 0.22.6; none ≥ CVSS 7, none looks reachable at runtime) and `cargo deny` fails `advisories`; `npm audit` 8 moderate (2 in prod deps via `swagger-ui-react`). Found 2026-11-29. | `backend/Cargo.lock`, `backend/deny.toml`, `frontend/package-lock.json` | Upgrade, or add reasoned ignores; drop actix-web `http2`/`secure-cookies` default features if unused. |
| 2.2.2 | P3 | Login `upgrade` (scheme 1 → 2) replaces the stored credential with a client-supplied one after a correct password, with no proof it derives from the same password, no session revocation and no audit event. Found 2026-11-29. | `routes/auth.rs:398-402,452-468` | Audit it and call `revoke_all_sessions` (keep the new session). |
| 1.1.1 | P3 | `POST /api/platform/provision-chat-keys` verifies one supplied password against every user without a public key and returns the matching emails (seed tooling in the prod binary: a password-spray oracle for a platform owner). Re-auth limits on `/api/profile/password` and `/api/me/wrapped-key` are per IP only. Found 2026-11-29. | `routes/chat_keys.rs:29-90,154`, `middleware/rate_limit.rs:33-41` | Remove or compile out of prod; key re-auth buckets on user id too. |
| 3.1.1, 3.1.2 | P3 | `POST /api/billing/usage` lets any member or guest write any `metric` and signed `quantity` (falsifies the Usage page; no quota reads it). `GET /api/billing/payment-method/default` returns the org card brand/last4/`payment_method_id` to any org member. Found 2026-11-29. | `billing/usage_metering.rs:32-55`, `billing/checkout.rs:491-530` | Remove the usage route or gate + allowlist it; `require_feature("billing")` on the card read. |
| 3.1.3 | P3 | SCIM activate/deactivate changes `account_type` without `rbac::invalidate_role_context`, so the cached role lives up to 45 s. Found 2026-11-29. | `scim/handler.rs:365-430`, `rbac_cache.rs:19` | Invalidate after both updates. |
| 5.1.1, 5.1.2 | P3 | SSO callback reflects the IdP `error` value unencoded into the redirect fragment, so `?error=x%26detail%3D<text>` injects attacker-chosen text on the real login page (React-escaped: spoofing only). Desktop `shell.openExternal` has no scheme allowlist. Found 2026-11-29. | `routes/sso.rs:506`, `frontend/src/auth/Login.tsx:34-42`, `desktop/main.cjs:231-244` | `urlencode()` or a fixed code list; open only `https:`/`http:`/`mailto:`. |
| 4.1.1, 6.2.1 | P3 | `ws://` is prefixed to a bare configured WS host; SMTP goes plaintext and unauthenticated when the host is `localhost`/`mailpit` with no production guard; raw Gmail rejection body returned to the client. Found 2026-11-29. | `frontend/src/config/env.ts:20`, `email/sender.rs:47-51`, `email/send.rs:668-669` | Scheme from `window.location.protocol`; refuse plaintext SMTP when `RWAYVE_ENV=production`; generic error message. |
| 6.6.1, 6.7.1 | P3 | `wayve.auth.v2:<email>` stays in localStorage after logout (email identifiers persist). Local `.env.secrets` and `test-users.txt` in the repo root are mode 644 (gitignored, outside docker contexts; they hold live API keys). Found 2026-11-29. | `frontend/src/auth/authKey.ts:90-95`, repo root | Key on a hash or clear at logout; `chmod 600` or move out of the tree. |
| 6.6.1 | P3 | More keys survive logout (full storage inventory 2026-11-29, 60+ keys read). localStorage: `rwayve.orgDomain.<domain>` (the org's domain name plus its DNS challenge token and verified date; removed only by the page's own Reset), `rwayve.emailHasAccounts.<userId>` (user id + has-mailbox flag), `wayve.rightGroup.v1` (right-pane tab paths and titles, same data as `wayve.tabs.v1`). sessionStorage, which outlives logout in the same tab: `rwayve.reminderPopups.{dismissed,snoozed,notified,chimed}` (meeting and task ids), `rwayve.errorlog.session` (one error-log session id shared by the next user in the tab). The remaining keys are layout, theme and view preferences with no user data. **Progress (2026-11-29, not deployed):** logout (manual and idle) now calls `clearUserStorage()` (`frontend/src/auth/clearUserStorage.ts`), which removes these keys and wipes the org key store (`clearOrgKeys`). Session expiry calls it too. Still open: `wayve.auth.v2:<email>` is kept (downgrade guard). The user's own private key is wiped on session expiry as well (`clearKeys`). | `frontend/src/organization/OrganizationDomains.tsx:11`, `emails/Emails.tsx:44`, `components/Layout.tsx:249`, `components/ReminderPopups.tsx:24-27`, `api/errorLogs.ts:80` | One `clearUserStorage()` in `frontend/src/auth/` called from logout and session expiry: remove these keys plus `wayve.tabs.v1` and `wayve.scheduler.*`, and sweep `rwayve.orgDomain.` / `rwayve.emailHasAccounts.` by prefix. |
| 6.4.1 | — | ✔ Checked 2026-11-29: `hadalspace.com`, `www.hadalspace.com`, `fluxze.com`, `www.fluxze.com` are A records to the prod box (no third-party CNAME); `rwayve.maheshg.me` / `wayve.maheshg.me` have no DNS records; the `fluxze-desktop-downloads` S3 bucket exists (403, private). No takeover candidate. Re-check when DNS changes. | DNS | — |
| 2.3.3, 3.1.1 | P2 | API-key `email:send` also allows `DELETE /api/accounts/{id}` (revokes the Google grant). | `wayve-security/src/api_key.rs:129-135` | Separate `email:manage` scope. |
| 3.1.2 | P2 | Shared-inbox `assignee_id` unvalidated; 404 vs 403 leaks email-id existence. | `email/shared_inbox.rs:166-175`, `routes/shared_inbox.rs:403-418` | Assignee must be owner/member; 404 both. |
| 3.1.3 | P2 | `account_may_attach_mailbox` allows when the user row is missing; guests/deprovisioned users can connect mailboxes. | `email/account.rs:330-331`, `email/oauth_flow.rs:25` | Deny on missing row; check active status. |
| 3.1.5 | P2 | No Origin check on cookie writes; `GET /emails/{id}/body` and `/thread` write state. | `email/body_handlers.rs:334`, middleware | Origin check on unsafe methods; move writes off GET. |
| 4.1.1 | P2 | TLS 1.2 cipher list not pinned (CBC-SHA offered); www server block lacks HSTS; iOS release plist has `NSAllowsLocalNetworking`. | `infra/nginx/nginx.prod.conf.template:94-95,357-365`, `ios/Fluxze/Info.plist:27-31` | AEAD-only `ssl_ciphers`; HSTS on www; Debug-only ATS key. |
| 4.1.3 | P2 | Gmail push secret compared with `!=`, no length floor, no `limit_req` on `/gmail/`. | `email/gmail_push.rs:143-149`, `wayve-server/src/config.rs:274-276` | Constant-time compare, ≥32-byte floor, nginx limit. |
| 5.1.7 | P2 | iOS email WebView loads unsanitized HTML and allows non-tap navigations (`meta refresh`, form submit) → in-app phishing page. | `ios/Fluxze/Views/EmailDetailView.swift:406,484-494` | Allow only the initial load; strip `meta`/`form`/`iframe`; open only http(s)/mailto. **Progress:** fixed in code (#460, merged 2026-11-28): `EmailContentPolicy` allows only the `about:` email load and cancels every other navigation; the page carries a CSP (`default-src 'none'`, `form-action 'none'`, `base-uri 'none'`, remote images/styles/fonts only after "Load images"); tapped links open only for https/http/mailto, other app schemes need a confirm, `javascript:`/`data:`/`file:` are refused; the web view uses a non-persistent data store; print uses the same CSP. Real-WebView test in `EmailTests`. Server-side sanitizing of email HTML is still not done. Row stays until the build ships to the App Store. |
| 6.2.1 | P2 | Raw internal error strings returned from email handlers. | `email/provider.rs:877,985`, `email/imap.rs:313,326,335`, `email/send.rs:635`, `email/body_handlers.rs:348` | Generic message; log details. |
| 5.1.1 | P2 | `connect_return.rs` hand-parses the query string. | `email/connect_return.rs:20-24` | `web::Query<…>`. |

Items marked ✔ were re-read in the deployed code by hand on 2026-11-25; the rest
come from the audit and should be confirmed while fixing.

## Full re-check (2026-11-29, `main` @ `e95e4db2`, deployed)

Every row above was re-read in the code at `e95e4db2`, which production runs
(deployed 2026-11-29 18:52Z; checkout and images confirmed on the box). The
automated checks were re-run, and production was probed read-only (headers,
TLS, env flags, DB settings). Where this section and a row above disagree,
this section is newer.

### Automated checks

| Check | Result |
|---|---|
| `casa_check.py required` | pass, 12 of 12 |
| `cargo clippy -- -D warnings`, `tsc --noEmit` | pass |
| `cargo audit` | **fail**: 5 advisories (cookie 0.16.2, h2 0.3.27, libsqlite3-sys 0.30.1, rustls 0.20.9, webpki-roots 0.22.6), none CVSS 7+ |
| `cargo deny check` | **fail** on `advisories`; bans, licenses, sources pass |
| `npm audit --audit-level=high` | pass (8 moderate) |
| gitleaks | 5 history findings (test fixtures), unchanged |
| Live TLS / headers | TLS 1.0/1.1 refused; HSTS, CSP, nosniff present. Still open: TLS 1.2 accepts `ECDHE-ECDSA-AES256-SHA384` (CBC); the `www` redirect sends no HSTS |
| Prod env | `AUTH_COOKIE_SECURE=true`, `RWAYVE_ENV=production`, `MICROSOFT_AUTHORITY=…/consumers`, `GITHUB_WEBHOOK_SECRET` set, `MCP_ALLOW_PRIVATE_HOSTS` unset |
| Prod DB | 0 seeded accounts, 0 plaintext mailbox tokens, Figma tables dropped, temp-password columns present. Still open: `ssl=off`, `wayve_backend` has BYPASSRLS, 25 policies trust `app.bypass`, 74 expired `oauth_states`, `app_is_channel_member` has no `search_path` |
| DNS (6.4.1) | four hostnames are A records to the prod box; no dangling record |

### Scorecard

| Chapter | Pass | Partial | Fail |
|---|---|---|---|
| 1 Authentication (8) | 1.1.3, 1.3.3 | 1.1.1, 1.1.2, 1.2.1, 1.3.1, 1.3.2, 1.3.4 | — |
| 2 Sessions (9) | 2.2.3, 2.3.3 | 2.1.1, 2.2.1, 2.2.2, 2.3.1, 2.3.2, 2.3.4, 2.4.1 | — |
| 3 Access control (9) | 3.1.6, 3.2.1 | 3.1.5, 3.2.2 | 3.1.1, 3.1.2, 3.1.3, 3.1.4, 3.3.1 |
| 4 Communications (4) | 4.1.2 | 4.1.1, 4.1.3, 4.1.4 | — |
| 5 Data validation (11) | 5.1.3, 5.1.4, 5.1.6, 5.1.8, 5.1.9 | 5.1.1, 5.1.2, 5.1.7, 5.1.10, 5.2.1 | 5.1.5 |
| 6 Configuration (7) | 6.3.1, 6.4.1 | 6.1.1, 6.2.1, 6.6.1, 6.7.1 | 6.5.1 |
| **Total (48)** | **14** | **27** | **7** |

Moved since the review earlier the same day: 1.1.2 and 6.6.1 fail → partial
(#468, #469). 3.1.1 partial → fail, and 5.1.2 and 5.1.10 pass → partial, are
stricter readings of unchanged code, not regressions.

### Rows whose status changed

| Row | Now |
|---|---|
| Session revocation (2.2.1, 2.2.2), `/api/session/mode` re-mint (2.2.3), encoded `/ws/` token check | Fixed on `main` and deployed. The same-second race row stays open. |
| Recovery envelope (2.4.1, 3.1.2) | Replace/delete needs the current credential on `main`. Open: first envelope is session-only; `PUT`/`DELETE /api/me/login-wrap` have no re-auth; `GET /api/me/basic-key` returns the decrypted private key on a session alone. |
| Admin-create role check (3.1.2), missing membership → Guest (3.1.3), API-key scope on decoded path | Fixed on `main` and deployed. Open: admin-create inserts are still not one transaction. |
| Temporary passwords (1.1.2), logout/expiry storage wipe (6.6.1), Figma (3.1.4), repo-access foreign `user_id` (3.1.2) | Deployed; the "not deployed" notes above are out of date. Open parts are unchanged. |
| 3.3.1 row and the 2.4.1 row's TOTP note | **Wrong for `main`:** no TOTP exists on `main`, and `login_session_mode` (`wayve-security/src/rbac.rs`) opens eligible owners directly in Admin mode. |
| `POST /api/mobile/installs` (1.1.1) | Fixed: 20 new install ids per IP per hour. Residual: no cap when the client IP is unknown. |
| Shared inbox flip by platform staff (3.1.4) | Partly fixed: create and add-member check ownership / `is_shared`; `PATCH` still flips false → true. |
| SCIM deprovision (3.1.3) | Partly fixed: sessions are revoked. Open, and worse than the row says: `account_type = 'guest'` has no RBAC effect, so the user keeps their role, password login and API keys. The role-cache row's 45 s premise is therefore moot. |
| GitHub proxy grant bypass (3.1.1) | Fixed for organization and personal scope; platform scope still skips the grant check for non-`repos/` paths (deliberate per the code comment). |
| iOS email WebView (5.1.7) | Fixed in code; stays until the build ships. |

Every other row was confirmed still open as written.

### New gaps found by the re-check

| ID | Sev | Gap | Where | Fix |
|---|---|---|---|---|
| 6.6.1 | P1 | ✔ A session found expired or revoked at page load (`/api/me` → 401) clears only the token: the user private key, org master key and cached user data stay in the browser. This is the usual way a 24 h session ends. The temporary-password boot branch has the same omission. | `frontend/src/auth/AuthContext.tsx:428-438,451-459` | Call `clearKeys()` + `clearUserStorage()` on both branches. |
| 5.1.5, 4.1.1 | P1 | ✔ Second SIEM SSRF sink: `SIEM_CLIENT` (default redirects, no IP guard, `http://` allowed) posts the bearer token to the configured URL on every API-key audit write. Fixed 2026-11-29 (not deployed): a user-saved target is rechecked and sent with the guarded client; the env target keeps a plain client with redirects off. | `wayve-security/src/api_key.rs:22-27,411` | Same shared outbound guard as the other 5.1.5 rows. |
| 5.1.5 | P2 | `is_blocked_ip` misses 198.18.0.0/15, 192.0.0.0/24, 240.0.0.0/4, IPv4 multicast, NAT64 `64:ff9b::/96`, 6to4 and IPv4-compatible IPv6; `MCP_ALLOW_PRIVATE_HOSTS` bypass has no production guard. SSO issuer check is a prefix test (`http://localhost.evil.tld` passes) and `jwks_uri` / `token_endpoint` schemes are never checked. Fixed 2026-11-29 (not deployed): block list completed, bypass ignored when `RWAYVE_ENV=production`, issuer and discovery endpoints parsed and held to https + public host. | `integrations/mcp/client.rs:38-73`, `routes/sso.rs:120`, `wayve-security/src/sso.rs:185,266` | Complete the block list; refuse the bypass when `RWAYVE_ENV=production`; parse the URL and require https. |
| 3.1.3, 3.1.4 | P2 | SCIM PUT with `active=true` demotes an `organization_admin` to `account_type = 'organization'`. | `scim/handler.rs:363-370` | Leave `account_type` alone for non-SCIM-provisioned users. |
| 3.1.4 | P2 | Repo-access grid returns the email and GitHub login of other tenants' grantees on the same repo name. | `repo_access/handler.rs:229-244,354-380` | Filter grants and `users_by_id` by the caller's tenant. |
| 3.1.1 | P3 | Embed principals are returned before the revocation check, so logout-all does not end an embed token (300 s TTL). The temporary-password gate covers session tokens only: an existing API key keeps working. | `wayve-security/src/jwt.rs:225-235`, `middleware/session_revocation.rs` | Check revocation for embed tokens; apply the gate to API-key principals. |
| 2.2.1 | P3 | Account and organization deletion never call `close_sockets`, so an open chat/call socket outlives the deleted user. | `routes/user/organizations.rs` (`delete_my_account`, `admin_delete_user`, `delete_my_organization`) | Call `session_revocation::close_sockets`. |
| 2.3.3 | P3 | `POST /api/admin/organizations/{id}/keys` creates an `external` key with no expiry and no `user_id` (reach limited to `GET /api/v1/me`). | `routes/user/api_keys.rs:31-98,176-191` | Require an expiry, or remove the route. |
| 1.1.2 | P3 | `POST /api/admin/organizations` creates the owner as `email_verified` with no code sent to that address (same handler as the open temp-password item). | `routes/user/organizations.rs:286-291` | Mark the password temporary and verify the address. |
| 1.1.1 | P3 | No backend rate limit on the member reset-password route, `POST /api/logout-all` or `POST /api/imap/test-login`; nginx prod has no `limit_req` on `/outlook/`, `/oauth/`, `/github/oauth/`, `/slack/oauth/`, `/webhooks/`, `/ws/`. | `middleware/rate_limit.rs`, `infra/nginx/nginx.prod.conf.template` | Add rules. |
| 6.5.1 | P2 | Failed-API reports send `extra: { path }` (raw API path with query) to `error_logs`, so secure-message and channel-link tokens are stored. `embed/middleware.rs` logs the raw path on a rejected non-GET. | `frontend/src/api/client.ts:121,200`, `embed/middleware.rs:95` | Send the route pattern; reuse `redact_path`. |
| 6.5.1 | P3 | SMTP send spans record `to`, `subject`, `cc`, `bcc`; `routes/auth.rs` logs the login email; `email/body_worker.rs` uses `println!`. | `email/sender.rs:63,71,133,315`, `routes/auth.rs:298`, `email/body_worker.rs:117-344` | Skip the fields or hash; use `tracing`. |
| 6.2.1 | P3 | SSO provisioning errors, including `db error: {sqlx error}`, are returned in the redirect fragment. | `routes/sso.rs:586-588,711-827` | Fixed error code; log the detail. |
| 4.1.4 | P2 | Internal mail (`source='wayve'`) stores subject, sender and receiver in plaintext with no ciphertext; `encrypt_subject_for_storage` and the address encrypt return empty on error and the row is still written. | `email/send.rs:494-535`, `email/repo.rs:22-48` | Encrypt internal mail; fail the write on an encrypt error. |
| 5.1.10 | P3 | Chat, support, drive and document uploads put the (separator-stripped, UUID-prefixed) client filename in the storage path. No traversal found. | `chat/attachments.rs:74`, `routes/support.rs:436`, `drive/handler.rs:142`, `documents/handler.rs:613,866` | UUID-only names, as tasks/tickets/stories do. |
| 6.7.1 | P3 | About a dozen gitignored root-level secret files are mode 644 (`.env*`, `client_secret*.json`, recovery-key files), not only the two the earlier row lists; `scripts/seed_test_users.sh` and `scripts/seed_users.sh` are also unguarded. | repo root, `scripts/` | `chmod 600`; production guard in every seed script. |

✔ rows were re-read by hand; the rest come from the reviewers' reading of the code.

### 6.5.1 progress (2026-12-09, in code, not deployed)

Fixed in the working tree: secure-message logs carry a SHA-256 prefix
(`log_ref`) and no recipient (`email/secure.rs`); the Gemini key is sent in
`x-goog-api-key` and errors are logged `without_url()` (`ai/agent.rs`); the
activity table and the embed middleware store `redact_path(…)`; the query
parameter `t` is redacted in the root span and `link` is skipped on both
channel-join handlers; SMTP send spans use `skip_all`; the frontend error
reporter sends `redactUrl(…)` for the page URL and the API path.
Still open for 6.5.1: tokens and codes stored unhashed; mail subjects in audit
metadata; secrets still carried in URLs (`?token=` WebSocket fallback, reset
link, Gmail push, channel `?t=`), which the nginx `error_log` can record; an
unmatched (404) path is stored unredacted; Android logcat line; `println!` in
`email/body_worker.rs`.
