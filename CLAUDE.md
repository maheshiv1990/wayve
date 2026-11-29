# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Security: CASA compliance (mandatory for every change)

The app holds restricted Gmail scopes, so it must pass Google's yearly CASA assessment. **Every code change, current or future, must satisfy the CASA requirements in [docs/security/casa.md](docs/security/casa.md).** That file lists all 48 requirements with the concrete rule for this repo.

Before writing or committing any change:
- Read the rows of `docs/security/casa.md` that the change touches. A new endpoint always touches access control (3.1.x), input validation (5.1.x) and logging (6.5.1).
- Do not introduce a violation, even when asked for a quick fix. If the request cannot be met without one, stop and tell the user which requirement it breaks and offer a compliant alternative.
- Never weaken an existing control to make something work: no longer JWT lifetime, no disabled TLS verification, no auth bypass, no plaintext fallback, no new credential in a URL, no secret in a log.
- A dependency change requires `cargo audit` + `cargo deny check` (backend) or `npm audit --audit-level=high` (frontend) to pass.
- An address a user supplies and the server then fetches (URL or mail host) must go through `wayve_security::outbound`: `check_url` when it is saved, `parse_public_url` before every request, and a client from `outbound::client()` / `client_builder()` (or `resolve_host` for raw TCP). Never `reqwest::Client::new()` or a prefix test for such an address (5.1.5).
- If you notice existing code that violates a requirement, report it and add it to the "Known gaps" table in that file. Do not silently leave it.
- State in the commit or PR description which CASA rows were checked when the change touches auth, sessions, access control, crypto, input handling, uploads, logging or dependencies.

### The gate (enforced, not optional)

Every check judges only what a change **adds**; existing code with known gaps is not re-judged until an edit adds a violation. Two checks look the other way:
- **Removed controls:** a Rust function that ends up with fewer security-gate calls (`get_user_id_from_request`, `require_*`, `ensure_*`, `verify_*`, `consume_state`, `callback_session_is`, `with_rls_user_tx`, …) than before, or an nginx file with fewer security headers / `limit_req` / `ssl_protocols` / `server_tokens off` lines, fails as `control-removed`. Moving a gate elsewhere is fine but needs a `casa-allow: control-removed -- <where it went>` on the function.
- **Required controls** (`casa_check.py required`, every run): `auth_cookie` keeps `http_only(true)` + `secure(auth_cookie_secure())` + `SameSite`, JWTs live ≤ 24h and are verified with `Validation::new(HS256)`, prod nginx allows only TLS 1.2/1.3 and sends HSTS (≥ 1 year), nosniff, CSP and `frame-ancestors 'none'`, `main.rs` wraps `ApiKeyMiddleware` + `RateLimitMiddleware` + `SessionRevocationMiddleware` + `build_cors`, `get_user_id_from_request` refuses a revoked token, CORS stays single-origin, RLS uses `SET LOCAL ROLE wayve_app`, encryption stays AES-256-GCM + HKDF-SHA512, and `.env.production.example` sets `AUTH_COOKIE_SECURE=true`.
- **While Claude edits:** a PostToolUse hook (`.claude/settings.json`) runs `scripts/casa_check.py lint --hook` on each edited file and blocks on an added violation. A Stop hook runs `scripts/verify.sh quick` on the uncommitted changes; Claude cannot finish a turn while it fails.
- **`git commit`:** `.githooks/pre-commit` runs `scripts/verify.sh quick --staged` (CASA rules, rustfmt + `clippy -D warnings` if Rust is staged, `tsc` + ESLint if frontend is staged, gitleaks), then `scripts/claude-review.sh`, a read-only Claude review of the staged diff against this section and `docs/security/casa.md`. A review FAIL blocks the commit.
- **`git push`:** `.githooks/pre-push` runs `scripts/verify.sh full` on the pushed commits: the quick checks, `cargo audit` (fails only on advisories the lockfile change adds) + `cargo deny check licenses bans sources` when `Cargo.lock`/`Cargo.toml` changed, `npm audit --audit-level=high` when `package-lock.json` changed, `vitest related` for changed frontend files, gitleaks over the commits. `CASA_BACKEND_TESTS=1` adds `cargo test`.
- **New clone:** run `scripts/install-hooks.sh` once. `python3 scripts/casa_check.py list-rules` lists the rules; `lint --all` shows every finding including old ones (audit only).
- A rule hit that is provably safe gets `// casa-allow: <rule-id> -- <justification>` on the same or previous line; the Claude review audits each one. Test samples that look like secrets get `// gitleaks:allow`.
- Never bypass the gate (`--no-verify`, deleting a rule or test, loosening a check) without the user's explicit approval. `CASA_SKIP_CLAUDE_REVIEW=1` skips only the Claude review (e.g. offline) and says so.

## Repo layout

- `backend/` — Rust + Actix Web 4 **Cargo workspace** (`backend/Cargo.toml`, resolver 2). Three crates under `backend/crates/`: `wayve-server` (the binary, package name `rwayve` — all feature modules, routes, workers), `wayve-security` (auth + crypto: jwt, rbac, api_key, encryption, oauth, password, sso), and `wayve-db` (Postgres pool + retry loop). Shared dep versions are centralized in the workspace root's `[workspace.dependencies]`. Postgres via sqlx, Redis for cache, Gmail OAuth + sync, WebSocket chat/call, AES-256-GCM at-rest encryption. See `backend/WORKSPACE.md` for the extraction history and crate boundaries.
- `frontend/` — React 18 + TypeScript + Vite. React Compiler is enabled (via `@vitejs/plugin-react`). React Router v7.
- `ios/` — native SwiftUI iPhone app (Tasks and Calendar tabs), calling the same `/api`. Project generated from `ios/project.yml` with XcodeGen (`cd ios && xcodegen generate`); tests via `xcodebuild test -scheme Fluxze`.
- `android/` — native Kotlin + Jetpack Compose app (sign-in, end-to-end key, Tasks), calling the same `/api`. Open the folder in Android Studio; JVM unit tests via `./gradlew test` (crypto vectors shared with `ios/` via `make-crypto-vectors.mjs`). See `android/README.md`.
- `infra/` — `docker-compose.yml` (postgres, redis, backend, frontend, nginx), `docker-compose.dev.yml` (full dev stack including `mailpit`), `justfile` of common commands, `postgres/init.sql` (the canonical schema), `nginx/nginx.conf`.
- `scripts/smoke.sh` — end-to-end docker smoke that brings up the stack and hits a handful of endpoints. Used by CI.
- `.github/workflows/smoke.yml` — runs backend `cargo test`, frontend `tsc --noEmit` + `vitest`, then the docker smoke.

Env files: root `.env` (compose / postgres creds), `backend/.env` (loaded by `dotenvy`; also loaded from the repo root when `cargo run` is invoked from there — see `load_env_files` in `backend/crates/wayve-server/src/main.rs`), `frontend/.env` (`VITE_API_URL`, baked at build time).

## Common commands

Backend (Rust, run from the workspace root `backend/`; cargo commands span all crates unless you pass `-p wayve-server` / `-p wayve-security` / `-p wayve-db`):
- `cargo run` — start server on `:8080` (requires `DATABASE_URL` and `FRONTEND_URL`). The binary is `rwayve` in `wayve-server`.
- `cargo build` / `cargo build --release`.
- `cargo clippy -- -D warnings` — lint (denies warnings; see `clippy.toml` below).
- `cargo fmt`.
- `cargo test --no-fail-fast -- --test-threads=1` — CI runs single-threaded; tests mutate process env and use `serial_test`.
- Single test: `cargo test <name_substring>` or `cargo test -- --exact <full::path>`.
- Tests need `TEST_DATABASE_URL` or `DATABASE_URL` against a Postgres that has `infra/postgres/init.sql` applied (`psql "$DATABASE_URL" -f infra/postgres/init.sql`).

Frontend (in `frontend/`):
- `npm run dev` — Vite dev server on `:5173`, proxies `/api`, `/gmail`, `/oauth` to backend `:8080` and `/ws` over WebSocket.
- `npm run build` — `tsc -b && vite build`.
- `npm run lint` — ESLint flat config.
- `npm test` — Vitest (jsdom). Watch: `npm run test:watch`. UI: `npm run test:ui`.
- Single test: `npx vitest run path/to/file.test.tsx -t "test name"`.
- Type-check only: `npx tsc --noEmit`.

Docker / full stack (from `infra/` via `just`, or from repo root with `docker compose -f infra/docker-compose.yml ...`):
- `just up` (build + run the dev stack) / `just up-d` (detached) / `just dev-down`. Frontend/backend dev recipes also exist (`just run`, `just dev`, `just fe-dev`, `just fe-install`); cargo/npm recipes use the `[working-directory]` attribute to run in `../backend` or `../frontend`.
- `just db-shell` — `psql` into the running `postgres_db` container as `wayve_user`.
- `just db-reset` — wipes the volume and restarts postgres (re-runs `init.sql`).
- Smoke: `./scripts/smoke.sh` (set `KEEP_RUNNING=1` to leave the stack up).
- Mailpit (catches outbound SMTP, UI at `http://localhost:8025`): part of the dev stack — `docker compose -f infra/docker-compose.dev.yml up -d mailpit` (or just bring up the full dev stack).

## Backend architecture

Entry point `backend/crates/wayve-server/src/main.rs` (paths below are relative to `crates/wayve-server/src/` unless noted):
- Declares the feature modules (`mod ai; mod chat; mod email; …`) and orchestrates startup. **Route wiring lives in one hub: `routing.rs`** (`routing::wire`), which `.configure(...)`s every feature's `routes()`/`public_routes()`/`ws_routes()`. To add a feature endpoint: give the module a `pub fn routes(cfg)`, `mod <feature>;` in `main.rs`, and one `.configure(<feature>::routes)` in `routing.rs`. See [docs/architecture/adding-a-feature.md](docs/architecture/adding-a-feature.md).
- Routes are split between **feature modules** (each owns its `routes()`) and a **cross-cutting `routes/` module** for endpoints not owned by one feature. `routes/mod.rs` is a thin aggregator — each domain submodule (`routes/auth.rs`, `routes/user/`, `routes/account.rs`, `routes/audit.rs`, …) owns its own `pub fn routes(cfg)`, so a new core endpoint touches only that submodule.
- Startup side-effects are centralized in `startup.rs`: one-time process state in `init_feature_state`, all background workers + the chat pub/sub subscriber in `spawn_role_workers` (no ad-hoc spawning in `main`).
- API surface is mounted under `/api`, with `/gmail/login`, `/oauth/callback`, `/ws/chat`, and `/ws/call` mounted at the root. Uploaded drive files are not served statically; they are delivered through authenticated `/api/files/{id}/download`.
- CORS allowlist is a **single origin** read from `FRONTEND_URL` — change it (or rework the CORS builder) for multi-origin support.
- Two background workers spawn at startup:
  - `start_sync_worker` — `email::sync::sync_all`, every 30s with exponential backoff to 5 min on error.
  - `start_body_worker` — fetches Gmail message bodies for rows where `body_encrypted = ''` (the index `idx_emails_pending_body` exists for this).
- Postgres connect loop (`wayve_db::pool::connect_with_retries`, in the `wayve-db` crate) retries forever (logs first failure verbosely, then dot-counter); Redis is best-effort — if it fails to connect, the app continues with `cache: None`.

`prelude.rs` (in `wayve-server`) re-exports the heavy imports (Actix, sqlx, serde, chrono, reqwest, futures, etc.) plus `MAX_EMAIL_CONCURRENCY = 20` and `BATCH_SIZE = 50`. Prefer `use crate::prelude::*;` in new `wayve-server` files. The auth/crypto and DB primitives live in sibling crates — reach them as `wayve_security::{jwt, rbac, api_key, encryption, …}` and `wayve_db::{pool, config}`.

The workspace-root `clippy.toml` bans `Option::unwrap` and `Result::expect` (test code uses `unwrap_or_else(|err| panic!(...))` as the accepted workaround) and sets `too-many-arguments-threshold = 5`. Production code must propagate errors with `?` or `match`.

### Database

The schema lives in `infra/postgres/init.sql` and is applied **once** when the Postgres container first initializes (via `docker-entrypoint-initdb.d`). It is **not** managed by `sqlx migrate` despite the `just sqlx-migrate` recipe (there is no `backend/migrations/` dir, so that recipe reports "no migrations found") — the file is idempotent (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... IF NOT EXISTS`) and is re-applied verbatim in CI. To evolve the schema, edit this file and `just db-reset` locally.

Key tables: `users` (local + Google auth, `auth_provider` discriminator, nullable `password` for OAuth signups; `account_type` is the RBAC scope discriminator), `organizations` + `organization_members` / `platform_members` (RBAC role rows — see Authorization), `email_accounts`, `emails`, `meetings` + `meeting_participants` (with optional Zoom / Google Calendar linkage), `messages` (server-encrypted chat content, `message_status` ENUM `sent|delivered|read`), `files`, `notes`, `password_reset_tokens`, the Stripe billing projection (`plans`, `subscriptions`, `invoices`, `billing_customers`, `entitlements`, `usage_events`), and `api_keys` + `api_key_audit_log`.

Per-recipient delivery state is intended to live in a separate `message_recipients` table — **do not name it `message_status`**, which collides with the existing ENUM.

### Encryption

`wayve-security`'s `encryption.rs` (`wayve_security::encryption`) provides `encrypt`/`decrypt` (AES-256-GCM, random 12-byte nonce). `AES_KEY` should be high-entropy Hex64: 64 hex characters decoded as input key material, then expanded with HKDF-SHA512 into the 32-byte AES-256 key. `AES_HKDF_SALT` is optional; if set, keep it stable forever because changing it prevents decrypting HKDF-encrypted rows. Decrypt keeps a legacy fallback for rows encrypted with the old direct AES key. Stored ciphertext columns come in pairs: `*_iv` (base64 nonce) + `*_encrypted` (base64 ciphertext) — used for `messages.content_*`, `emails.body_*`, and the mailbox OAuth tokens `email_accounts.access_token_*` / `refresh_token_*` (read via `email::account::open_refresh_token` / `open_access_token`; the legacy plaintext `access_token` / `refresh_token` columns are always NULL, and `backfill_token_encryption` seals any plaintext it finds at boot and on every sync tick).

Chat uses client-side envelope encryption for new direct and channel messages. The frontend encrypts content into a `WAYVE_CHAT_E2E_V1` RSA/AES hybrid envelope for every participant key before sending; `chat/websocket.rs` rejects plaintext normal messages and then applies the backend AES-GCM layer only as storage-at-rest protection for the envelope. `chat/direct_messages.rs` and `chat/channel_messages.rs` decrypt only the storage layer and return the client envelope, which the browser decrypts locally. Legacy rows or manually inserted plaintext are not E2E.

Realtime / chat reliability (heartbeat + client reconnect, `since_id` reconnect resync, and Redis pub/sub fan-out for multi-instance via `chat/pubsub.rs`) is documented in `docs/architecture/realtime-chat.md`. Cross-instance delivery needs Redis; with Redis down, `fan_out_user` falls back to local delivery so a single instance still works.

1-on-1 WebRTC audio/video calling (the `/ws/call` signaling relay, RBAC scope gate, Cloudflare TURN, and the `useCallSession` client state machine) is documented in `docs/architecture/calling.md`. Peer-to-peer, no media server, so 1-on-1 only; Zoom remains for *scheduled* meetings.

`wayve-security`'s `jwt.rs` (`wayve_security::jwt`) mints HS256 JWTs from `JWT_SECRET`. `get_user_id_from_request` is the single auth chokepoint for HTTP handlers — it also resolves API-key requests (see API keys). Session tokens are revocable before `exp` (logout, `POST /api/logout-all`, password change/reset, SCIM deprovision): `session_revocation.rs` + `middleware/session_revocation.rs` mark a revoked token and the chokepoint returns `None`; a credential change must call `session_revocation::revoke_all_sessions` in its transaction. Read a session token only through `get_user_id_from_request` / `session_claims` / `user_id_from_query_token`, never a bare `decode_jwt`. The WebSocket endpoints (`chat_ws`, `call_ws`) authenticate via `get_user_id_from_request` with a `?token=` query fallback, deriving `user_id` from verified credentials and **never an unverified query value** — preserve that when adding WS routes.

### Authorization (RBAC)

Two privileged scopes — **platform** and **organization** — plus personal accounts. `users.account_type` (`personal | organization | organization_admin | platform_admin`) discriminates the scope; the role *within* a scope is a row in `organization_members.role` / `platform_members.role`. Nine roles: `owner, super_admin, admin, security, billing, developer, support, member, guest` (CHECK-constrained in `init.sql`).

`wayve-security`'s `rbac.rs` (`wayve_security::rbac`) is the authority — a fixed `Permission` catalog, the role→permission matrix (`owner` = everything; `super_admin` = everything except billing), `resolve_role_context` (resolves a user's scope + role from the DB), and the request gates `require_permission` / `require_org_access`. Authorization is computed per request from the DB and **never trusted from the JWT**, so a role change takes effect on the next request. Role-management endpoints live in `routes/user.rs` (`/api/organizations/{id}/members…`, `/api/platform/members…`); `/api/me` and `/profile` return `scope` + `permissions[]`. `frontend/src/auth/permissions.ts` mirrors the matrix for UI gating only — never for real authorization. `scripts/seed_rbac_users.sh` seeds one test user per role in both scopes.

### API keys

An `X-API-KEY` header lets a service call any endpoint without a login. `middleware/api_key.rs` (`ApiKeyMiddleware`, in `wayve-server`, wrapped in `main.rs`) is a no-op unless the header is present; otherwise it validates the key, enforces the route's required scope and a per-key rate limit, records the outcome in `api_key_audit_log`, and injects an `ApiKeyPrincipal` into the request extensions — which `get_user_id_from_request` returns, so a key authenticates **as a designated `user_id`** across every handler with no per-handler change.

`wayve-security`'s `api_key.rs` (`wayve_security::api_key`) owns the scope catalog, the `required_scope(method, path)` route map, `resolve_api_key`, and the audit writer. Keys are `internal` (may hold the `*` scope) or `external` (explicit scopes, mandatory expiry). Management endpoints (`/api/keys*`) are in `routes/api_keys.rs`, gated by the `api_keys:manage` permission. The raw key is shown once at creation; only its SHA-256 hash is stored.

### Logging

There are two paths:
- `tracing` + `tracing-actix-web::TracingLogger` wraps every request.
- `observability::devlog` is a small `log::Log` impl that writes to `backend/logs/dev.log` (mounted into the container via the `../logs` bind in docker-compose). It filters noisy framework targets (`hyper`, `h2`, `rustls`, `mio`, `tokio`, `sqlx::query`) above WARN. Use `target = "auth" | "ws" | "worker" | "db"` on `info!`/`warn!`/`error!` macros — existing code relies on these targets to keep `dev.log` readable.

### Backend tests

Test helpers in `backend/crates/wayve-server/src/test_support.rs` (`test_pool`, `insert_local_user`, `insert_google_user`, `jwt_for`, `random_email`, `next_synthetic_user_id`).

Backend integration tests live in `backend/crates/wayve-server/src/tests/*.rs` and are wired in via `tests/mod.rs`, which is itself declared `#[cfg(test)] mod tests;` from `wayve-server/src/main.rs`. Adding a new test file means appending a `mod foo_test;` line to `tests/mod.rs` — the file itself uses the pattern `#[cfg(test)] mod tests { ... }` with explicit `use crate::...` paths into the items it exercises. `cargo test` compiles and runs them.

Tests that mutate env vars use `#[serial_test::serial]`; CI runs `--test-threads=1` for the same reason. OAuth flows are mocked with `wiremock` and `external::gmail_api_base()` indirection (set the env var to point at the mock server). Mailpit-dependent tests skip themselves when `MAILPIT_API` is unset.

## Frontend architecture

Routing in `src/App.tsx`: public routes (`/login`, `/register`, `/forgot-password`, `/reset-password`), a root `/` (Home), and protected routes (`/home`, `/emails`, `/chat`, `/scheduler`, `/drive`, `/notes`, `/aichat`, `/profile`, `/settings`) gated by `ProtectedRoute` and wrapped in `Layout`. Protected pages are `lazy()`-imported; `Layout`, `Header`, and `AuthContext` are eagerly loaded and listed in `vite.config.ts`'s `server.warmup.clientFiles`.

Auth state lives in `src/auth/AuthContext.tsx`. API base URLs come from `src/config/env.ts` (`API_BASE`, `WS_BASE`, both reading `VITE_API_URL`/`VITE_WS_URL` with localhost fallbacks). HTTP calls go through `src/api/client.ts`; auth-specific calls through `src/api/Auth.ts`.

Client-side RSA/AES hybrid encryption helpers live in `src/crypto/` (key handling). They are used by encrypted email and chat E2E envelopes (`src/chat/e2ee.ts`). Keep chat plaintext out of WebSocket payloads; only encrypted envelopes should cross the backend boundary.

### Stale `.js` siblings — resolved

There are **no** compiled `.js` siblings under `frontend/src/` anymore (they were all removed). As defense-in-depth, `vite.config.ts` and `vitest.config.ts` set `resolve.extensions` to prefer `.tsx`/`.ts` over `.js`. Don't commit a compiled `.js` next to a `.ts(x)` source — if one ever reappears, Vite/Vitest would still pick the TypeScript source, but delete the stray `.js` to keep the tree clean.

### Frontend tests

Vitest + jsdom + Testing Library. Setup in `src/test/setup.ts` polyfills `localStorage`/`sessionStorage` (jsdom 29 + vitest 4 don't always expose working `Storage`) and defaults `import.meta.env.VITE_API_URL` to `http://test.local` so tests don't depend on a real `.env`. Tests live in `src/test/` (not co-located with components).

## CI

`.github/workflows/smoke.yml` has three jobs: `backend-tests` (spins up Postgres + Mailpit services, applies `init.sql`, runs `cargo test --test-threads=1`), `frontend-tests` (`tsc --noEmit` + `npm test`), then `docker-smoke` (depends on both; generates throwaway `.env`s + `client_secret.json`, then runs `scripts/smoke.sh`). Match this locally before pushing breaking changes.

## Commit conventions and Versioning

Commits use **Conventional Commits**: `type(scope): summary` (`fix`, `feat`, `chore`, `docs`, `refactor`, `test`, `perf`, `ci`, `build`), scope being the area (`chat`, `sidebar`, `emails`, `audit`, `api`, …); a breaking change adds `!`/`BREAKING CHANGE:`. **No `Co-Authored-By: Claude` trailer.**

Versions live in **annotated git tags** `vMAJOR.MINOR.PATCH` (the source of truth — `Cargo.toml`/`package.json` versions are not actively managed). Bump level from commits since the last tag: any breaking → **major**, any `feat` → **minor**, otherwise (`fix`/…) → **patch**. Cut a release by creating and pushing an annotated `v*` tag (`git bump <level>` then `git push origin <tag>`); `.github/workflows/release.yml` fires on the tag and publishes the GitHub Release with generated notes. Neither pushing to `main` nor `scripts/deploy.sh` ever tags. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.
