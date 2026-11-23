#!/usr/bin/env node
// =====================================================================
// Local CASA Readiness / OWASP ASVS Self-Check
// This is an internal checklist, not an official CASA assessment or certificate.
// ---------------------------------------------------------------------
// Methodically verifies the codebase, configuration, schemas, and
// security controls against CASA Tier 2 / OWASP ASVS v4.0 requirements
// for applications requesting Google API Restricted Scopes.
//
// Verification Areas:
//   1. OAuth Scopes & Data Minimization (Google Restricted Scope Policy)
//   2. Cryptography at Rest & Transit (OWASP ASVS V6, V9)
//   3. Multi-Tenant Isolation & Access Control (OWASP ASVS V4)
//   4. Authentication & Session Management (OWASP ASVS V2, V3)
//   5. Rate Limiting & Business Logic (OWASP ASVS V11)
//   6. Transport Security & Infrastructure Hardening (OWASP ASVS V14)
//   7. Automated Scanners & Test Verification (Gitleaks, Vitest, Rust)
//
// Usage:
//   node scripts/casa_verification_test.mjs
// =====================================================================

import { readFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve, join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

// fileURLToPath rather than import.meta.dirname, which needs Node >= 20.11.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// ---------------------------------------------------------------------
// Pretty printer
// ---------------------------------------------------------------------
const colors = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  green: "\x1b[32m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  dim: "\x1b[2m",
};

const ok = (msg) => console.log(`  ${colors.green}✓${colors.reset} ${msg}`);
const warn = (msg) => console.log(`  ${colors.yellow}!${colors.reset} ${msg}`);
const fail = (msg) => console.log(`  ${colors.red}✗${colors.reset} ${msg}`);
const info = (msg) => console.log(`  ${colors.cyan}…${colors.reset} ${msg}`);
const heading = (msg) =>
  console.log(`\n${colors.bold}${colors.cyan}── ${msg} ──${colors.reset}`);

const results = [];
function record(surface, code, name, passed, note = "") {
  results.push({ surface, code, name, passed, note });
  if (passed) {
    ok(`[${code}] ${name}`);
  } else {
    fail(`[${code}] ${name} — ${colors.red}${note}${colors.reset}`);
  }
}

// A missing file is recorded as one failure and read as "", so the checks that
// depend on it fail with their own notes and the run still reaches the summary.
const reportedMissing = new Set();
function readFile(relPath) {
  const fullPath = join(REPO_ROOT, relPath);
  if (!existsSync(fullPath)) {
    if (!reportedMissing.has(relPath)) {
      reportedMissing.add(relPath);
      record("Files", "CASA-FILE", `Required file present: ${relPath}`, false, "File not found (renamed or removed?)");
    }
    return "";
  }
  return readFileSync(fullPath, "utf8");
}

// Drops `//` line comments so prose that mentions an identifier or URL can't
// satisfy (or fail) a check meant for real code.
function stripLineComments(src) {
  return src
    .split("\n")
    // Rust URLs contain `//` inside quoted strings. A comment begins at a
    // line start or after whitespace, so do not strip URL scheme separators.
    .map((line) => line.replace(/(^|\s)\/\/.*$/, "$1"))
    .join("\n");
}

// The body of a top-level Rust `fn name(...)`, up to its closing brace at
// column 0; "" when the function is missing.
function rustFnBody(src, name) {
  const m = src.match(new RegExp(`fn\\s+${name}\\s*\\([^)]*\\)[^{]*\\{([\\s\\S]*?)\\n\\}`));
  return m ? m[1] : "";
}

// First few lines of a child process's output, for a readable failure note.
function firstLines(text, n = 6) {
  return String(text ?? "")
    .trim()
    .split("\n")
    .slice(0, n)
    .join(" | ");
}

// =====================================================================
// Domain 1: OAuth Scopes & Data Minimization (Google CASA Policy)
// =====================================================================
function verifyOAuthAndScopes() {
  heading("Domain 1: Google OAuth Scopes & Data Minimization");

  const oauthFlow = readFile("backend/crates/wayve-server/src/email/oauth_flow.rs");
  const privacy = readFile("frontend/src/marketing/Privacy.tsx");
  const accountRoutes = readFile("backend/crates/wayve-server/src/routes/account.rs");
  const initSql = readFile("infra/postgres/init.sql");

  // CASA-SCOPE-01: Restricted scope detection — only what gmail_scope() actually
  // returns counts, not scopes named in comments or tests elsewhere in the file.
  const requestedScopes = stripLineComments(rustFnBody(oauthFlow, "gmail_scope"));
  const hasGmailModify = requestedScopes.includes("https://www.googleapis.com/auth/gmail.modify");
  const hasGmailReadonly = requestedScopes.includes("https://www.googleapis.com/auth/gmail.readonly");
  const restrictedPresent = hasGmailModify || hasGmailReadonly;
  record(
    "OAuth & Scopes",
    "CASA-SCOPE-01",
    "Restricted Scope Identification",
    restrictedPresent,
    restrictedPresent
      ? ""
      : requestedScopes
        ? "No restricted scopes found in gmail_scope()"
        : "gmail_scope() not found in email/oauth_flow.rs"
  );

  // CASA-SCOPE-02: Scope Minimization (Google review objection check)
  // gmail.modify supports the app's read and send operations too; avoid
  // requesting additional overlapping Gmail scopes alongside it.
  const hasRedundantGmailScopes =
    hasGmailModify &&
    (hasGmailReadonly || requestedScopes.includes("https://www.googleapis.com/auth/gmail.send"));
  record(
    "OAuth & Scopes",
    "CASA-SCOPE-02",
    "Scope Minimization (No Redundant Overlaps)",
    !hasRedundantGmailScopes,
    hasRedundantGmailScopes
      ? "gmail.modify covers this app's read and send operations; remove overlapping gmail.readonly/gmail.send scopes"
      : ""
  );

  // CASA-OAUTH-01: Anti-CSRF OAuth State generation
  const oauthSecurity = readFile("backend/crates/wayve-security/src/oauth.rs");
  const hasCsprngState =
    oauthSecurity.includes("rand::thread_rng().fill_bytes") &&
    oauthSecurity.includes("URL_SAFE_NO_PAD.encode(bytes)");
  record(
    "OAuth & Scopes",
    "CASA-OAUTH-01",
    "CSPRNG Anti-CSRF OAuth State",
    hasCsprngState,
    hasCsprngState ? "" : "OAuth state does not use 32-byte CSPRNG bytes"
  );

  // CASA-OAUTH-02: Atomic single-use state consumption
  const hasAtomicConsume =
    oauthSecurity.includes("DELETE FROM oauth_states") &&
    oauthSecurity.includes("expires_at > NOW()") &&
    oauthSecurity.includes("RETURNING user_id, flow");
  record(
    "OAuth & Scopes",
    "CASA-OAUTH-02",
    "Single-Use Atomic State Consumption",
    hasAtomicConsume,
    hasAtomicConsume ? "" : "consume_state does not delete state on retrieval"
  );

  // CASA-POLICY-01: Limited Use Disclosure
  const hasLimitedUseText = /adhere to the.*Google API Services User Data Policy.*Limited Use requirements/s.test(
    privacy
  );
  record(
    "OAuth & Scopes",
    "CASA-POLICY-01",
    "Google Limited Use Disclosure",
    hasLimitedUseText,
    hasLimitedUseText ? "" : "Privacy policy lacks exact Limited Use compliance text"
  );

  // CASA-POLICY-02: Link to Google User Data Policy
  const hasPolicyUrl = privacy.includes(
    "https://developers.google.com/terms/api-services-user-data-policy"
  );
  record(
    "OAuth & Scopes",
    "CASA-POLICY-02",
    "Google User Data Policy Hyperlink",
    hasPolicyUrl,
    hasPolicyUrl ? "" : "Privacy policy missing link to User Data Policy URL"
  );

  // CASA-POLICY-03: AI Model Training Prohibition
  const hasAiProhibition = /to develop,\s*improve\s*or\s*train\s*generalized\s*artificial\s*intelligence\s*or\s*machine\s*learning\s*models/s.test(
    privacy
  );
  record(
    "OAuth & Scopes",
    "CASA-POLICY-03",
    "Prohibition of AI Model Training on User Data",
    hasAiProhibition,
    hasAiProhibition ? "" : "Privacy policy lacks required AI model training prohibition"
  );

  // CASA-REVOKE-01: Token Revocation on Disconnect. The chain is
  // routes/account.rs (DELETE /accounts/{id}) → email::revoke::
  // revoke_after_mailbox_delete → POST external::google_revoke_url(), whose
  // default is Google's revoke endpoint. Each link must be present in code.
  const revokeRs = readFile("backend/crates/wayve-server/src/email/revoke.rs");
  const externalRs = readFile("backend/crates/wayve-server/src/external.rs");
  const routeCallsRevoke = /revoke_after_mailbox_delete\s*\(/.test(stripLineComments(accountRoutes));
  const revokePostsToGoogle = /\.post\(\s*crate::external::google_revoke_url\(\)\s*\)/.test(stripLineComments(revokeRs));
  const revokeUrlIsGoogle = /fn\s+google_revoke_url[\s\S]*?"https:\/\/oauth2\.googleapis\.com\/revoke"/.test(externalRs);
  const hasRevokeCall = routeCallsRevoke && revokePostsToGoogle && revokeUrlIsGoogle;
  record(
    "OAuth & Scopes",
    "CASA-REVOKE-01",
    "Token Revocation on Mailbox Disconnect",
    hasRevokeCall,
    hasRevokeCall
      ? ""
      : !routeCallsRevoke
        ? "DELETE /accounts/{id} (routes/account.rs) no longer calls revoke_after_mailbox_delete"
        : !revokePostsToGoogle
          ? "email/revoke.rs does not POST to external::google_revoke_url()"
          : "external::google_revoke_url() does not default to https://oauth2.googleapis.com/revoke"
  );

  // CASA-CASCADE-01: Foreign Key Cascade on Synced Meetings
  const hasMeetingsCascade = /ALTER\s+TABLE\s+meetings\s+ADD\s+CONSTRAINT\s+fk_meetings_account\s+FOREIGN\s+KEY\s*\(\s*account_id\s*\)\s*REFERENCES\s+email_accounts\s*\(\s*id\s*\)\s*ON\s+DELETE\s+CASCADE/i.test(
    initSql
  );
  record(
    "OAuth & Scopes",
    "CASA-CASCADE-01",
    "Cascade Cleanup of Synced Google Calendar Events",
    hasMeetingsCascade,
    hasMeetingsCascade ? "" : "meetings.account_id lacks foreign key constraint with ON DELETE CASCADE"
  );
}

// =====================================================================
// Domain 2: Cryptography & Data Protection (OWASP ASVS V6)
// =====================================================================
function verifyCryptography() {
  heading("Domain 2: Cryptography & Data Protection at Rest");

  const encryptionRs = readFile("backend/crates/wayve-security/src/encryption.rs");
  const accountRs = readFile("backend/crates/wayve-server/src/email/account.rs");
  const initSql = readFile("infra/postgres/init.sql");

  // CASA-CRYPTO-01: AES-256-GCM authenticated cipher
  const hasAes256Gcm =
    encryptionRs.includes("use aes_gcm::{") &&
    encryptionRs.includes("Aes256Gcm");
  record(
    "Cryptography",
    "CASA-CRYPTO-01",
    "AES-256-GCM Authenticated Encryption",
    hasAes256Gcm,
    hasAes256Gcm ? "" : "Encryption does not use Aes256Gcm"
  );

  // CASA-CRYPTO-02: 96-bit CSPRNG Nonce per encryption
  const hasCsprngNonce =
    encryptionRs.includes("let mut nonce_bytes = [0u8; 12];") &&
    encryptionRs.includes("thread_rng().fill_bytes(&mut nonce_bytes);") &&
    encryptionRs.includes("Nonce::from_slice(&nonce_bytes);");
  record(
    "Cryptography",
    "CASA-CRYPTO-02",
    "96-bit CSPRNG Nonce per Record",
    hasCsprngNonce,
    hasCsprngNonce ? "" : "Nonce generation does not use 12-byte CSPRNG bytes"
  );

  // CASA-CRYPTO-03: Domain-separated HKDF key derivation
  const hasHkdfInfo =
    encryptionRs.includes("rwayve:v1:aes-256-gcm:messages-email-bodies") &&
    encryptionRs.includes("rwayve:v1:hmac-sha256:email-address-hash");
  record(
    "Cryptography",
    "CASA-CRYPTO-03",
    "HKDF Key Derivation with Domain Separation",
    hasHkdfInfo,
    hasHkdfInfo ? "" : "HKDF info context missing or not domain separated"
  );

  // CASA-CRYPTO-04: OAuth tokens encrypted at rest
  const hasTokenEncryption =
    accountRs.includes("seal_token") &&
    accountRs.includes("open_token") &&
    accountRs.includes("access_token_encrypted") &&
    accountRs.includes("refresh_token_encrypted");
  record(
    "Cryptography",
    "CASA-CRYPTO-04",
    "OAuth Access & Refresh Token Encryption",
    hasTokenEncryption,
    hasTokenEncryption ? "" : "Tokens not sealed with dedicated IV and ciphertext columns"
  );

  // CASA-CRYPTO-05: Email bodies encrypted at rest
  const hasEmailEncryption =
    initSql.includes("body_encrypted TEXT") &&
    initSql.includes("body_iv TEXT");
  record(
    "Cryptography",
    "CASA-CRYPTO-05",
    "Email Body Encryption at Rest (Schema)",
    hasEmailEncryption,
    hasEmailEncryption ? "" : "emails table missing body_encrypted / body_iv columns"
  );

  // CASA-CRYPTO-06: Plaintext column clearing & backfill
  const hasPlaintextClearing =
    accountRs.includes("access_token = NULL") &&
    accountRs.includes("backfill_token_encryption");
  record(
    "Cryptography",
    "CASA-CRYPTO-06",
    "Legacy Plaintext Credential Purge",
    hasPlaintextClearing,
    hasPlaintextClearing ? "" : "Plaintext columns not purged to NULL upon encryption"
  );
}

// =====================================================================
// Domain 3: Multi-Tenant Isolation & Access Control (OWASP ASVS V4)
// =====================================================================
function verifyAccessControl() {
  heading("Domain 3: Multi-Tenant Isolation & Access Control");

  const rlsSql = readFile("infra/postgres/migrations/2026-06-rls-emails.sql");
  const accountRs = readFile("backend/crates/wayve-server/src/email/account.rs");
  const oauthFlow = readFile("backend/crates/wayve-server/src/email/oauth_flow.rs");

  // CASA-RLS-01: RLS Enabled on emails
  const hasRlsEnabled = rlsSql.includes("ALTER TABLE emails ENABLE ROW LEVEL SECURITY;");
  record(
    "Access Control",
    "CASA-RLS-01",
    "PostgreSQL Row Level Security Enabled (emails)",
    hasRlsEnabled,
    hasRlsEnabled ? "" : "emails table lacks ENABLE ROW LEVEL SECURITY"
  );

  // CASA-RLS-02: RLS Forced on emails
  const hasRlsForced = rlsSql.includes("ALTER TABLE emails FORCE ROW LEVEL SECURITY;");
  record(
    "Access Control",
    "CASA-RLS-02",
    "PostgreSQL Row Level Security Forced (emails)",
    hasRlsForced,
    hasRlsForced ? "" : "emails table lacks FORCE ROW LEVEL SECURITY"
  );

  // CASA-RLS-03: Attachments inherit RLS
  const hasAttachmentRls =
    rlsSql.includes("ALTER TABLE email_attachments ENABLE ROW LEVEL SECURITY;") &&
    rlsSql.includes("ALTER TABLE email_attachments FORCE ROW LEVEL SECURITY;");
  record(
    "Access Control",
    "CASA-RLS-03",
    "Row Level Security Forced (email_attachments)",
    hasAttachmentRls,
    hasAttachmentRls ? "" : "email_attachments lacks forced RLS"
  );

  // CASA-RLS-04: Mailbox ownership check in queries
  const hasUserOwnershipCheck = accountRs.includes("account.user_id == user_id");
  record(
    "Access Control",
    "CASA-RLS-04",
    "User ID Ownership Verification on Account Load",
    hasUserOwnershipCheck,
    hasUserOwnershipCheck ? "" : "load_email_account does not enforce user_id match"
  );

  // CASA-IDOR-01: Pre-connect actor authorization
  const hasActorCheck = oauthFlow.includes("require_external_mailbox_actor");
  record(
    "Access Control",
    "CASA-IDOR-01",
    "RBAC Actor Validation Pre-Connect",
    hasActorCheck,
    hasActorCheck ? "" : "Connect URL generation lacks require_external_mailbox_actor check"
  );
}

// =====================================================================
// Domain 4: Authentication, Session Management & Rate Limiting
// =====================================================================
function verifyAuthAndRateLimits() {
  heading("Domain 4: Authentication, Session Management & Rate Limiting");

  const jwtRs = readFile("backend/crates/wayve-security/src/jwt.rs");
  const rateLimitRs = readFile("backend/crates/wayve-server/src/middleware/rate_limit.rs");
  const pushRs = readFile("backend/crates/wayve-server/src/email/gmail_push.rs");

  // CASA-AUTH-01: HttpOnly auth cookie
  const hasHttpOnly = jwtRs.includes(".http_only(true)");
  record(
    "Auth & Sessions",
    "CASA-AUTH-01",
    "Auth Cookie HttpOnly Attribute",
    hasHttpOnly,
    hasHttpOnly ? "" : "Auth cookie missing http_only(true)"
  );

  // CASA-AUTH-02: SameSite Lax auth cookie
  const hasSameSite = jwtRs.includes(".same_site(SameSite::Lax)");
  record(
    "Auth & Sessions",
    "CASA-AUTH-02",
    "Auth Cookie SameSite Attribute",
    hasSameSite,
    hasSameSite ? "" : "Auth cookie missing same_site(SameSite::Lax)"
  );

  // CASA-AUTH-03: Cookie Secure flag
  const hasSecureConfig = jwtRs.includes(".secure(secure)");
  record(
    "Auth & Sessions",
    "CASA-AUTH-03",
    "Auth Cookie Secure Attribute Enforcement",
    hasSecureConfig,
    hasSecureConfig ? "" : "Auth cookie does not set secure attribute"
  );

  // CASA-RATE-01: Auth rate limiting
  const hasAuthRateLimit =
    rateLimitRs.includes('"/api/login"') &&
    rateLimitRs.includes('"/api/auth/prelogin"') &&
    rateLimitRs.includes('"/api/register"');
  record(
    "Auth & Sessions",
    "CASA-RATE-01",
    "Authentication Endpoint Rate Limiting",
    hasAuthRateLimit,
    hasAuthRateLimit ? "" : "Rate limit middleware missing login/register rules"
  );

  // CASA-RATE-02: Mnemonic recovery rate limiting
  const hasMnemonicRateLimit = rateLimitRs.includes('"/api/auth/recover-with-mnemonic"');
  record(
    "Auth & Sessions",
    "CASA-RATE-02",
    "Mnemonic Recovery Rate Limiting (DoS Defense)",
    hasMnemonicRateLimit,
    hasMnemonicRateLimit
      ? ""
      : "Endpoint /api/auth/recover-with-mnemonic is un-rate-limited and runs 600k PBKDF2 iterations"
  );

  // CASA-PUSH-01: Webhook fails closed when secret unset. Requires the positive
  // shape: an unset secret returns early with 503/401/403, then the token is
  // compared against the secret. Any other form (including an `if let` that
  // skips the check when unset) fails.
  const pushCode = stripLineComments(pushRs);
  const pushFailsClosed =
    /let\s+Some\(\s*secret\s*\)\s*=\s*crate::config::gmail_push_secret\(\)\s*else\s*\{[\s\S]{0,400}?return\s+HttpResponse::(ServiceUnavailable|Unauthorized|Forbidden)\(\)/.test(
      pushCode
    ) && /query\.token\.as_deref\(\)\s*!=\s*Some\(\s*secret\.as_str\(\)\s*\)/.test(pushCode);
  record(
    "Auth & Sessions",
    "CASA-PUSH-01",
    "Push Webhook Fail-Closed Authentication",
    pushFailsClosed,
    pushFailsClosed ? "" : "Push endpoint /gmail/push executes unauthenticated if GMAIL_PUSH_SECRET is unset"
  );
}

// =====================================================================
// Domain 5: Transport Security & Edge Hardening (ASVS V9 & V14)
// =====================================================================
function verifyTransportAndEdge() {
  heading("Domain 5: Transport Security & Infrastructure Hardening");

  const nginxProd = readFile("infra/nginx/nginx.prod.conf.template");
  const nginxDocker = readFile("infra/nginx/Dockerfile");

  // CASA-TLS-01: TLS 1.2 and 1.3 only
  const hasTlsProtocols = nginxProd.includes("ssl_protocols TLSv1.2 TLSv1.3;");
  record(
    "Transport & Edge",
    "CASA-TLS-01",
    "Modern TLS Enforcement (TLS 1.2 & 1.3)",
    hasTlsProtocols,
    hasTlsProtocols ? "" : "ssl_protocols does not specify TLSv1.2 TLSv1.3 exclusively"
  );

  // CASA-HSTS-01: HSTS max-age >= 1 year
  const hasHsts = nginxProd.includes(
    'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
  );
  record(
    "Transport & Edge",
    "CASA-HSTS-01",
    "HTTP Strict Transport Security (HSTS >= 1 Year)",
    hasHsts,
    hasHsts ? "" : "Strict-Transport-Security header missing or max-age < 31536000"
  );

  // CASA-CSP-01: Strict Content-Security-Policy
  const hasCsp =
    nginxProd.includes("add_header Content-Security-Policy") &&
    nginxProd.includes("default-src 'self'") &&
    nginxProd.includes("object-src 'none'");
  record(
    "Transport & Edge",
    "CASA-CSP-01",
    "Content-Security-Policy Configuration",
    hasCsp,
    hasCsp ? "" : "Content-Security-Policy header missing or lacks default-src 'self'"
  );

  // CASA-CSP-02: Clickjacking defense
  const hasClickjackingDefense =
    nginxProd.includes("frame-ancestors 'none'") &&
    nginxProd.includes('add_header X-Frame-Options "DENY" always;');
  record(
    "Transport & Edge",
    "CASA-CSP-02",
    "Clickjacking Defense (frame-ancestors 'none' & XFO)",
    hasClickjackingDefense,
    hasClickjackingDefense ? "" : "Clickjacking headers missing"
  );

  // CASA-HDR-01: X-Content-Type-Options nosniff
  const hasNosniff = nginxProd.includes(
    'add_header X-Content-Type-Options "nosniff" always;'
  );
  record(
    "Transport & Edge",
    "CASA-HDR-01",
    "MIME Sniffing Defense (X-Content-Type-Options nosniff)",
    hasNosniff,
    hasNosniff ? "" : "X-Content-Type-Options nosniff header missing"
  );

  // CASA-HDR-02: Referrer-Policy
  const hasReferrer = nginxProd.includes(
    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'
  );
  record(
    "Transport & Edge",
    "CASA-HDR-02",
    "Referrer-Policy strict-origin-when-cross-origin",
    hasReferrer,
    hasReferrer ? "" : "Referrer-Policy header missing"
  );

  // CASA-EDGE-01: HTTP Port 80 301 Redirect to HTTPS
  const hasHttpRedirect =
    nginxProd.includes("listen 80;") &&
    nginxProd.includes("return 301 https://$host$request_uri;");
  record(
    "Transport & Edge",
    "CASA-EDGE-01",
    "HTTP Port 80 Mandatory 301 Redirect to HTTPS",
    hasHttpRedirect,
    hasHttpRedirect ? "" : "Port 80 server block missing 301 redirect to HTTPS"
  );

  // CASA-EDGE-02: Client IP Spoofing Prevention
  const hasIpSpoofingDefense =
    nginxProd.includes("proxy_set_header X-Forwarded-For $remote_addr;") &&
    nginxProd.includes('proxy_set_header Forwarded "";');
  record(
    "Transport & Edge",
    "CASA-EDGE-02",
    "Reverse Proxy Client IP Spoofing Defense",
    hasIpSpoofingDefense,
    hasIpSpoofingDefense ? "" : "Nginx does not overwrite X-Forwarded-For or strip Forwarded"
  );

  // CASA-CONT-01: Non-root container execution
  const runsAsNonRoot = /USER\s+\w+/i.test(nginxDocker);
  record(
    "Transport & Edge",
    "CASA-CONT-01",
    "Container Hardening (Non-Root User in Dockerfile)",
    runsAsNonRoot,
    runsAsNonRoot ? "" : "infra/nginx/Dockerfile executes as root (Trivy DS-0002)"
  );
}

// =====================================================================
// Domain 6: Automated Scanners & Test Verification
// =====================================================================
function verifyAutomatedScanners() {
  heading("Domain 6: Automated Scanners & Test Verification");

  // CASA-TEST-01: Vitest frontend privacy & Limited Use test
  info("Running Vitest for Privacy policy and Limited Use disclosures...");
  let vitestPassed = false;
  let vitestMsg = "";
  try {
    const out = execFileSync("npx", ["vitest", "run", "src/test/marketing/privacy.test.tsx"], {
      cwd: join(REPO_ROOT, "frontend"),
      encoding: "utf8",
      stdio: "pipe",
    });
    vitestPassed = /\b1 passed\b/.test(out) || /\b3 passed\b/.test(out);
  } catch (err) {
    vitestMsg = err.message;
  }
  record(
    "Automated Scans",
    "CASA-TEST-01",
    "Frontend Privacy & Limited Use Vitest Suite",
    vitestPassed,
    vitestPassed ? "" : `Vitest failure: ${vitestMsg}`
  );

  // CASA-TEST-02: Gitleaks repository secret scan
  info("Running Gitleaks on repository commits...");
  let gitleaksPassed = false;
  let gitleaksNote = "";
  try {
    const reportPath = "/tmp/casa-gitleaks.json";
    execFileSync("gitleaks", ["detect", "--source", REPO_ROOT, "--no-banner", "--exit-code", "0", "--report-path", reportPath], {
      encoding: "utf8",
      stdio: "pipe",
    });
    if (existsSync(reportPath)) {
      const data = JSON.parse(readFileSync(reportPath, "utf8"));
      // Check if all findings are known dummy fixtures
      const realLeaks = data.filter((item) => {
        const isFixture =
          item.File.includes("HadalCryptoTest.kt") ||
          item.File.includes("APIClientTests.swift") ||
          item.File.includes("oauth_provider_test.rs");
        return !isFixture;
      });
      gitleaksPassed = realLeaks.length === 0;
      gitleaksNote = gitleaksPassed
        ? `Clean (0 real leaks; ${data.length} test vectors acknowledged)`
        : `${realLeaks.length} real secret leaks detected`;
    }
  } catch (err) {
    gitleaksNote = err.message;
  }
  record(
    "Automated Scans",
    "CASA-TEST-02",
    "Gitleaks Commit History Secret Scan",
    gitleaksPassed,
    gitleaksPassed ? "" : gitleaksNote
  );
}

// =====================================================================
// Main Runner & Scorecard
// =====================================================================
function main() {
  console.log(`${colors.bold}${colors.cyan}`);
  console.log("╔══════════════════════════════════════════════════════════════╗");
  console.log("║       CASA READINESS / OWASP ASVS LOCAL SELF-CHECK            ║");
  console.log("╚══════════════════════════════════════════════════════════════╝");
  console.log(`${colors.reset}`);

  verifyOAuthAndScopes();
  verifyCryptography();
  verifyAccessControl();
  verifyAuthAndRateLimits();
  verifyTransportAndEdge();
  verifyAutomatedScanners();

  // ── Summary table ─────────────────────────────────────────────
  console.log(`\n${colors.bold}╔══════════════════════════════════════════════════════════════╗`);
  console.log(`║                 CASA READINESS SELF-CHECK SUMMARY            ║`);
  console.log(`╚══════════════════════════════════════════════════════════════╝${colors.reset}`);

  const total = results.length;
  const passed = results.filter((r) => r.passed).length;
  const failed = total - passed;
  const pct = Math.round((passed / total) * 100);

  const bySurface = {};
  for (const r of results) {
    if (!bySurface[r.surface]) bySurface[r.surface] = { passed: 0, failed: 0, items: [] };
    bySurface[r.surface][r.passed ? "passed" : "failed"]++;
    bySurface[r.surface].items.push(r);
  }

  for (const [surface, stats] of Object.entries(bySurface)) {
    const count = stats.passed + stats.failed;
    const symbol = stats.failed === 0 ? `${colors.green}✓${colors.reset}` : `${colors.yellow}!${colors.reset}`;
    console.log(`  ${symbol} ${colors.bold}${surface.padEnd(20)}${colors.reset} ${stats.passed}/${count} passed`);
    if (stats.failed > 0) {
      for (const item of stats.items.filter((i) => !i.passed)) {
        console.log(`      ${colors.red}× [${item.code}] ${item.name}${colors.reset}`);
        console.log(`        ${colors.dim}↳ ${item.note}${colors.reset}`);
      }
    }
  }

  const progressBar = "█".repeat(Math.floor(pct / 5)) + "░".repeat(20 - Math.floor(pct / 5));
  console.log(`\n  Local check pass rate: [${colors.cyan}${progressBar}${colors.reset}] ${colors.bold}${pct}%${colors.reset}`);
  console.log(`  Self-check status:    ${colors.bold}${passed}/${total} checks passed${colors.reset} (${colors.red}${failed} local check failures${colors.reset})`);

  process.exit(failed === 0 ? 0 : 1);
}

main();
