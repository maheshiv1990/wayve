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
| 2.2.1 | 3.3.1 | Logout and expiry invalidate the session, including refresh tokens | Logout clears the cookie (`expired_auth_cookie`). Disconnecting a mailbox revokes its Google tokens (`email/revoke.rs`). |
| 2.2.2 | 3.3.3 | Password change ends other sessions | A password change or reset must invalidate tokens issued before it. |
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
| 5.1.5 | ✔ Webhook SSRF with response read-back: prefix check lets `http://localhost…`, `http://localhost.attacker.tld` and loopback through in production. | `webhooks/handler.rs:88-99`, `webhooks/dispatcher.rs:207` | Parse the URL, https only in prod, reuse the MCP IP guard (`integrations/mcp/client.rs:67`) at save and send. |
| 3.1.3 | SCIM deprovision only sets `account_type = 'guest'`; the user keeps access by password, session and API key. | `scim/handler.rs:415` | Add `users.disabled_at`, enforce in login, `resolve_role_context` and API-key resolution. |
| 3.1.4 | SCIM PUT can rewrite any org member's email (owner included), then password reset takes the account; SCIM tokens mintable by `developer`. | `scim/handler.rs:364` | Limit SCIM writes to SCIM-provisioned users; gate token minting on `SsoManage`. |
| 3.1.4 | Platform staff with `InboxManage` can PATCH any private mailbox to shared, join it, read it and send as the owner. | `routes/shared_inbox.rs:207` | PATCH never flips false to true; add `AND is_shared = TRUE`. |
| 3.2.2 | Microsoft sign-in takes identity from tenant-controlled `mail` / `otherMails`; with the `common` authority a foreign tenant can sign in as a victim. Depends on prod `MICROSOFT_AUTHORITY`. | `email/outlook_oauth.rs:463`, `external.rs:129` | Key identity on ID-token `tid`+`oid`; pin the authority. |
| 6.5.1, 2.1.1 | ✔ Session JWTs and the Gmail push secret are written to `tracing.log` and the nginx access log via `?token=` (iOS uses it; SSO puts the JWT in the redirect fragment). | `main.rs:109`, `chat/websocket.rs:229`, `call/handler.rs:521`, `routes/sso.rs:617`, `ios/Fluxze/Chat/ChatSocket.swift:32` | Drop `?token=`; iOS sends `Authorization`; log path without query; nginx `log_format` with `$uri`; purge logs, rotate `GMAIL_PUSH_SECRET`. |
| 6.1.1 | ✔ `cargo audit`: 33 vulnerabilities, incl. actix-http request smuggling and decompression bombs, actix-web memory exhaustion, lettre SMTP injection, rustls. | `backend/Cargo.lock` | `cargo update`; bump actix-web ≥ 4.18.2, actix-http ≥ 3.21.3, lettre ≥ 0.11.24, rustls ≥ 0.23.46, h2, url, cookie. |
| 3.3.1 | ✔ No second factor exists anywhere; entering admin mode needs only the session. Fixed on `feat/admin-totp-mfa`: every sign-in starts in normal mode; admin mode needs a TOTP or one-time recovery code (`routes/mfa.rs`, `switch_session_mode`), 5 wrong codes lock it for 15 min, enrolment needs a sign-in < 15 min old. Owners without a recovery path need a DB reset of `user_totp`. | `routes/auth.rs:503` | TOTP enrolment, required at login for admin accounts and in `switch_session_mode`. |

### P1: high or medium

| ID | Gap | Where |
|---|---|---|
| 2.3.1, 3.1.3 | ✔ `auth_cookie_secure()` defaults to **false** when `AUTH_COOKIE_SECURE` is unset, so a prod env file that omits it ships the session cookie without `Secure`. Only the `.env.production.example` sets it (now pinned by `casa_check.py required`); `preflight.sh` doesn't check it. Found 2026-11-23. | `wayve-security/src/config.rs:49`, `scripts/preflight.sh` (default to true unless explicitly dev, or fail preflight when unset in production) |
| 2.2.1, 2.2.2 | Logout, password change/reset, role change and deletion don't invalidate the JWT (valid up to 24 h). | `wayve-security/src/jwt.rs`, `routes/auth_scheme.rs` (add `users.token_version`) |
| 2.3.2 | Same JWT returned in JSON to the browser and kept in JS memory, defeating HttpOnly. | `routes/auth.rs:441,571`, `frontend/src/auth/token.ts`, `frontend/src/api/client.ts:104` |
| 2.3.1, 6.2.1 | `AUTH_COOKIE_SECURE` and `RWAYVE_ENV` default to insecure values when unset. | `wayve-security/src/config.rs:49`, `wayve-server/src/config.rs:97` |
| 2.4.1 | No re-auth for account/org delete, API key creation, role changes, first password on Google accounts (admin mode now needs a TOTP code, 3.3.1). | `routes/user/organizations.rs`, `routes/api_keys.rs`, `routes/user/members.rs` |
| 1.1.2 | Admin-issued temporary passwords never expire or force a change. | `routes/user/organizations.rs:1712` |
| 3.1.1 | Embed tokens act as a full session for any GET, including `/ws/chat`. | `embed/middleware.rs:91` |
| 3.1.1 | Personal accounts resolve to Owner, reaching `/api/admin/users` and SIEM settings. | `wayve-security/src/rbac.rs:494`, `routes/audit.rs:734` |
| 3.1.1 | Slack integration has no role check; repo-grant check bypassed for non-`repos/` GitHub proxy paths. | `integrations/slack/handler.rs:29`, `github_proxy.rs:539` |
| 3.1.2 | `github_login` unvalidated into a GitHub API path signed with the shared PAT (path traversal). | `repo_access/handler.rs:456`, `repo_access/github.rs:155` |
| 3.1.2 | Channel `member_ids` unchecked: any account can add arbitrary users and read their emails. | `chat/channel_create.rs:49` |
| 3.1.3 | GitHub webhook accepts unsigned requests when the secret is unset; `visible_projects` fails open; un-sharing a mailbox leaves members. | `integrations/github.rs:120`, `github_proxy.rs:1684`, `routes/shared_inbox.rs:204` |
| 3.1.4 | Figma links readable and deletable cross-tenant; repo grants keyed by repo name; no rank ceiling for admin-over-member ops. | `figma.rs:584,616`, `repo_access/handler.rs:229`, `wayve-security/src/rbac.rs:660` |
| 3.2.2 | Google, Microsoft and SSO sign-in callbacks are not bound to the starting browser (login CSRF); no PKCE outside SSO. | `email/oauth_flow.rs:234`, `email/outlook_oauth.rs:112`, `routes/sso.rs:446` |
| 5.1.5 | SSRF via Jira/GitLab base URL, SSO discovery (`jwks_uri`, `token_endpoint`), SIEM webhook, IMAP/SMTP host; shared HTTP client follows redirects. | `integrations/jira/handler.rs:103`, `integrations/gitlab/handler.rs:103`, `wayve-security/src/sso.rs:118`, `routes/audit.rs:783`, `email/imap.rs:93` |
| 5.2.1 | No size limit or quota on task, ticket, story and support attachments; chat and email attachments echo client MIME type. | `tasks/attachments.rs`, `tickets/attachments.rs`, `user_stories/attachments.rs`, `routes/support.rs:439`, `chat/attachments.rs:201` |
| 6.5.1 | Gemini key in a logged URL; page URL with reset/invite tokens sent to error logs; reset tokens, codes and webhook secrets stored unhashed. | `ai/agent.rs:403`, `frontend/src/api/errorLogs.ts:113`, `routes/auth.rs:622`, `webhooks/handler.rs:154` |
| 6.6.1 | Org master private key (IndexedDB `wayve_org_keys`) never cleared; user private key kept after session expiry; tab titles, calendar list, mailbox names survive logout. | `frontend/src/orgKeys/orgKeyStore.ts:85`, `frontend/src/auth/AuthContext.tsx:614-684` |
| 6.7.1 | gitleaks reports 5 findings (test fixtures, likely false positives); allowlist is broad; root-level live secrets protected only by `.gitignore`. | `.gitleaks.toml` |
| 4.1.1 | Jira, GitLab and SIEM accept `http://` and send credentials in clear. | same files as 5.1.5 |

### P2: low

| ID | Gap | Where |
|---|---|---|
| 1.3.1 | Reset link 30 min and admin code 15 min exceed the 10 min in ASVS 2.7.2. | `routes/auth.rs:23,26` |
| 1.3.2 | Reset-token consume not atomic; older reset tokens stay valid after a reset. | `routes/auth.rs:659-692` |
| 1.3.4 | Attempt cap is read-then-write (racy); `/api/verify-email` has no rate limit. | `routes/auth.rs:1029-1063`, `routes/user/organizations.rs:1262` |
| 2.3.4 | No JWT secret length floor; no `iss`/`aud`; one secret for sessions, embed tokens and the fake salt. | `wayve-security/src/config.rs`, `embed/tokens.rs:67` |
| 3.1.5 | No Origin check on cookie-authenticated writes or WebSocket upgrades; `GET /api/chat/direct-messages` changes state. | `main.rs`, `chat/direct_messages.rs:110` |
| 4.1.3 | Gmail push secret compared with `!=`; `AES_KEY` accepts ASCII; client PBKDF2 floor 100k. | `email/gmail_push.rs:147`, `wayve-security/src/encryption.rs:205`, `email/secure.rs:82` |
| 4.1.4 | Several decrypt call sites fall back to the stored or plaintext value on failure. | `organization/impersonate.rs:28`, `email/repo.rs:33,1041`, `scheduler/handler.rs:29` |
| 5.1.1 | Raw query strings hand-parsed and forwarded to GitHub. | `github_proxy.rs:102,122,742`, `email/connect_return.rs:18` |
| 5.1.7 | Docs page uses a regex sanitizer (safe only while docs are compiled in); GitLab `web_url` href unchecked; non-prod nginx CSP allows `unsafe-inline`. | `frontend/src/marketing/Docs.tsx:11`, `frontend/src/tasks/GitlabBadge.tsx:14` |
| 6.2.1 | Several handlers return raw internal error strings; `MCP_ALLOW_PRIVATE_HOSTS` honoured in production. | `email/provider.rs:877,985`, `email/imap.rs:326`, `ai/handler.rs:82`, `routes/sso.rs:386`, `external.rs:154` |

### Not verifiable from the code

| ID | What the owner must check |
|---|---|
| 6.4.1 | DNS: `rwayve.maheshg.me`, `status.rwayve.maheshg.me`, `maheshg.me`, `fluxze.com`, `www.hadalspace.com` point only at resources you own; the S3 bucket `fluxze-desktop-downloads` (desktop auto-update feed) must never be deleted. |
| 2.3.1, 3.2.2, 3.1.3 | Production values of `AUTH_COOKIE_SECURE`, `RWAYVE_ENV`, `MICROSOFT_AUTHORITY`, `GITHUB_WEBHOOK_SECRET`. |
| 6.7.1 | The historical Zoom, Google and Outlook credentials in git history were really rotated. |
| 4.1.1, 4.1.2 | Qualys SSL Labs grade B or higher for every public hostname (the lab asks for this report). |
