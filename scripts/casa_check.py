#!/usr/bin/env python3
"""CASA gate for Wayve (rules in docs/security/casa.md and CLAUDE.md).

The codebase predates this gate and has known gaps (see "Known gaps" in
docs/security/casa.md), so every check is a ratchet: it judges only what a
change ADDS. A finding fails only when the changed file has more of it than the
base version had. Existing code is never re-judged until someone edits it in a
way that adds a violation.

  casa_check.py lint --staged          added violations in the staged diff (pre-commit)
  casa_check.py lint --worktree        ... in all uncommitted changes vs HEAD (Claude Stop hook)
  casa_check.py lint --range A..B      ... in commits A..B (pre-push)
  casa_check.py lint --hook            Claude Code PostToolUse hook: the edited file vs HEAD
  casa_check.py lint --all [FILES]     every violation, old ones included (audit only, not a gate)
  casa_check.py eslint --staged|--worktree|--range A..B
                                       ESLint errors added to changed frontend files
  casa_check.py changed --staged|--worktree|--range A..B
                                       print the changed paths (used by verify.sh)
  casa_check.py required --staged|--worktree|--range A..B
                                       controls that must ALWAYS exist (cookie flags, 24h JWT,
                                       TLS 1.2+, nginx headers, middleware, CORS, RLS, AES-GCM)
  casa_check.py audit [BASE]           cargo-audit advisories the Cargo.lock change adds vs BASE
  casa_check.py list-rules             every rule and the CASA rows it enforces

Stdlib only. Exit 0 = pass, 1 = violations, 2 = hook violation (blocks Claude).
Suppress one finding with a comment on the same or previous line:
    casa-allow: <rule-id> -- <justification of at least 15 chars>
The pre-commit Claude review audits every suppression.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCAN_GLOBS = [
    "backend/crates/*.rs", "backend/Cargo.toml", "backend/crates/*/Cargo.toml",
    "frontend/src/*", "frontend/index.html", "frontend/vite.config.ts", "frontend/package.json",
    "infra/nginx/*", "infra/*.yml", "infra/postgres/*.sql",
    "ios/Fluxze/*.swift", "android/*.kt",
]
# Test code may use fixtures, fake secrets and shortcuts the rules forbid.
TEST_GLOBS = [
    "backend/crates/*/src/tests/*", "backend/crates/*/src/test_support.rs",
    "frontend/src/test/*", "*.test.ts", "*.test.tsx", "*.spec.ts",
    "ios/FluxzeTests/*", "android/*/src/test/*", "android/*/src/androidTest/*",
]
RS = ["*.rs"]
WEB = ["*.ts", "*.tsx", "*.js", "*.jsx", "*.html"]
MOBILE = ["*.swift", "*.kt"]
CONF = ["*.conf", "*.template"]
ALL = ["*"]
# Hosts that are only ever reached inside the docker network or on a dev box.
# The host must END there: `http://backend.evil.example` is not local.
LOCAL_HOSTS = (r"(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|backend|frontend|postgres|redis|mailpit|nginx|db)"
               r"(?=[:/'\"`\s)>\]}]|$)|www\.w3\.org/")
# Query parameters that carry a credential.
SECRET_PARAM = r"(access_token|id_token|refresh_token|token|jwt|password|passwd|api_?key|session(_?id)?|secret)"


@dataclass
class Rule:
    id: str
    casa: list[str]
    files: list[str]
    pattern: str | None
    message: str
    multiline: bool = False
    custom: str | None = None
    exclude: list[str] = field(default_factory=list)


RULES: list[Rule] = [
    Rule("sql-string-building", ["5.1.8"], RS,
         r"\b(query|query_as|query_scalar|query_with|raw_sql)\s*(::<[^>]*>)?\s*\(\s*&?\s*(format!|concat!)"
         r"|(?i:format!\s*\(\s*\"[^\"]*\b(select|insert\s+into|update|delete\s+from|where|order\s+by)\b)"
         r"|(?i:\"[^\"]*\b(select|insert\s+into|update|delete\s+from|where)\b[^\"]*\"\s*(\.to_(owned|string)\(\))?\s*\+)"
         # Appending a formatted SQL fragment, or pushing one into a QueryBuilder.
         r"|(?i:push_str\(\s*&\s*format!\(\s*\"[^\"]*\b(and|or|where|order\s+by|group\s+by|limit|offset|set|values|from|join|in)\b)"
         r"|\b(qb|query_builder|sql_builder|builder)\.push\(\s*&?\s*format!",
         "SQL must be static text with .bind() parameters; never format!/concatenate SQL (incl. ORDER BY, table names)."),
    Rule("shell-command", ["5.1.9"], RS + WEB,
         r"Command::new\(\s*\"(sh|bash|zsh|cmd|powershell)\"|\.arg\(\s*\"-c\"\s*\)|child_process|\bexecSync\b",
         "No shell. Use Command with a fixed program and an argument array, never user input in a shell string."),
    Rule("filesystem-path", ["5.1.10"], RS,
         r"\b(std::fs|tokio::fs|File::open|File::create|NamedFile|actix_files)\b",
         "Filesystem access: the path must never come from user input (look files up by database id)."),
    Rule("directory-listing", ["3.1.6"], RS + CONF,
         r"(show_files_listing|autoindex\s+on)", "Directory listing must stay disabled."),
    Rule("origin-header-auth", ["6.3.1"], RS,
         r"(?i)(header::(ORIGIN|REFERER)|headers\(\)\.get\(\s*\"(origin|referer)\")",
         "Never authorize a request because of its Origin or Referer."),
    Rule("sensitive-logging", ["6.5.1"], RS,
         r"\b(trace|debug|info|warn|error|event)!\s*\((?:(?!\);).)*?"
         r"(\b(?i:password|passwd|secret|token|jwt|api_?key|authorization|cookie|reset_code|refresh_token|access_token|database_url"
         r"|body|plaintext|mnemonic|recovery_phrase|otp|verification_code)\b\s*(=|%|\?|,|\))"
         r"|\.headers\(\)|\bcookies?\(\))",
         "Never log passwords, JWTs, API keys, OAuth tokens, reset codes or bodies (log an id or a hash).",
         multiline=True),
    Rule("sensitive-logging-js", ["6.5.1"], WEB,
         r"console\.\w+\([^)]*\b(?i:password|token|secret|authorization|cookie|privateKey)\b",
         "Never log credentials, tokens or keys from the frontend."),
    Rule("weak-crypto", ["4.1.3"], RS + WEB,
         r"\b(md5|md_5|sha1|sha_1|Md5|Sha1|des|rc4|Rc4|Ecb|ecb)::|\b(Sha1|Md5|Aes128Gcm|Aes128)\b"
         r"|SHA1_FOR_LEGACY_USE_ONLY|createHash\(\s*['\"](md5|sha1)['\"]|['\"]SHA-1['\"]"
         r"|modulusLength\s*:\s*(512|768|1024|1536)\b|RsaPrivateKey::new\([^)]*,\s*(512|768|1024|1536)\s*\)",
         "Weak hash/cipher; use SHA-256+, AES-256-GCM, HKDF-SHA512, RSA >= 2048."),
    Rule("weak-crypto-deps", ["4.1.3"], ["Cargo.toml", "package.json"],
         r"(?m)^\s*\"?(md5|md-5|sha1|sha-1|des|rc4|rust-crypto|crypto-js|md5-js)\"?\s*[=:]",
         "Weak crypto crate/package as a direct dependency."),
    Rule("insecure-randomness", ["1.3.3", "4.1.3"], RS + WEB,
         r"\b(SmallRng|seed_from_u64|StdRng::seed|Math\.random|fastrand::|oorandom::|nanorand::|rand_pcg::|rand_xorshift::|Pcg32|Pcg64|XorShiftRng)",
         "Use a CSPRNG (rand::rngs::OsRng / crypto.getRandomValues) for anything security relevant."),
    Rule("dynamic-code", ["5.1.3"], WEB,
         r"\beval\s*\(|new\s+Function\s*\(|set(Timeout|Interval)\s*\(\s*['\"`]",
         "No eval, new Function or string setTimeout."),
    Rule("raw-html-sink", ["5.1.7"], WEB, None,
         "Raw HTML sink: let React escape; dangerouslySetInnerHTML only with DOMPurify-sanitized HTML.",
         custom="raw_html"),
    Rule("tabnabbing", ["5.1.7"], WEB, None,
         "target=\"_blank\" requires rel=\"noopener noreferrer\".", custom="tabnabbing"),
    Rule("browser-storage", ["6.6.1"], WEB,
         r"\b(localStorage|sessionStorage)\.setItem\b|\bindexedDB\.open\b|document\.cookie\s*=(?!=)"
         r"|\b(localStorage|sessionStorage)\s*\[[^\]]+\]\s*=(?!=)"
         r"|\b(localStorage|sessionStorage)\.(?!getItem|setItem|removeItem|clear|key|length)\w+\s*=(?!=)"
         r"|\bopenDB\s*\(",
         "New browser-storage key: if it holds user data it must be removed in the logout path (frontend/src/auth/)."),
    Rule("secret-in-url", ["2.1.1"], RS + WEB + MOBILE,
         rf"(?i)[?&]{SECRET_PARAM}="
         # The same parameter added by a URL builder instead of a literal.
         rf"|\.query\(\s*&\s*\[[^\]]*\(\s*\"{SECRET_PARAM}\""
         rf"|searchParams\.(set|append)\(\s*['\"`]{SECRET_PARAM}['\"`]"
         rf"|URLSearchParams\(\s*\{{[^}}]*\b{SECRET_PARAM}\s*[:,}}]"
         rf"|URLQueryItem\(\s*name:\s*\"{SECRET_PARAM}\""
         rf"|appendQueryParameter\(\s*\"{SECRET_PARAM}\"",
         "Credentials/tokens never travel in URLs; use the rwayve_auth cookie, a header or the body."),
    Rule("oauth-implicit-flow", ["3.2.1"], RS + WEB + MOBILE,
         r"(?i)(response_type['\"]?\s*[=:,]\s*\(?\s*['\"]?(token|id_token)\b|grant_type['\"]?\s*[=:,]\s*\(?\s*['\"]?password\b)",
         "Authorization-code flow only; no implicit flow, no password grant."),
    Rule("open-redirect", ["5.1.2"], RS + WEB, None,
         "Redirect only to fixed paths or FRONTEND_URL; justify a computed target with casa-allow.",
         custom="redirect"),
    Rule("insecure-transport", ["4.1.1"], ALL,
         rf"\b(http|ws)://(?!{LOCAL_HOSTS})",
         "Plain http:// or ws:// to a non-local host; use https:// / wss://."),
    Rule("tls-verification-disabled", ["4.1.2"], ALL,
         r"(danger_accept_invalid_(certs|hostnames)|\.dangerous\(\)|sslmode=(disable|allow)\b|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|proxy_ssl_verify\s+off|ssl_protocols[^;]*TLSv1(\.1)?\b(?!\.)|NSAllowsArbitraryLoads|usesCleartextTraffic=\"true\")",
         "Never disable certificate verification or allow TLS < 1.2."),
    Rule("default-accounts", ["1.2.1"], ["*.sql"],
         r"(?i)insert\s+into\s+(public\.)?(users|platform_members|organization_members|api_keys)\b",
         "Schema files must not seed accounts or keys (default credentials)."),
    Rule("cors-wildcard", ["3.1.5"], RS + CONF,
         r"(allow_any_origin|send_wildcard|Cors::permissive\(\)|allowed_origin_fn\s*\(|Access-Control-Allow-Origin\"?\s+\"?(\*|\$http_origin))",
         "Wildcard CORS is forbidden; keep the single FRONTEND_URL origin."),
    Rule("hardcoded-secret", ["6.7.1", "1.2.1"], ALL,
         r"(?i)\b(secret|password|passwd|api_?key|client_secret|private_key|access_token|aes_key|jwt_secret)\s*[:=]\s*[\"'][^\"'\s$]{8,}[\"']"
         r"|postgres(ql)?://[^:\s/@]+:(?![^@\s\"']*\$)[^@\s\"']+@"
         # Rust `const JWT_SECRET: &str = "...";` / `static API_KEY: &'static str = "...";`
         r"|(?i:\b(const|static)\s+\w*(secret|password|passwd|api_?key|private_key|token|aes_key)\w*\s*:\s*&\s*('static\s+)?str\s*=\s*\"[^\"]{8,}\")",
         "Hardcoded secret; load it from the server-only env."),
    Rule("secret-default-value", ["6.7.1", "3.1.3"], RS,
         r"\b(env|dotenvy|dotenv)::var\(\s*\"[A-Z0-9_]*(SECRET|KEY|TOKEN|PASSWORD|PASSWD|SALT|PRIVATE)[A-Z0-9_]*\"\s*\)\s*"
         r"(\.ok\(\)\s*)?\.(unwrap_or|unwrap_or_else|unwrap_or_default)\s*\(",
         "A missing secret must disable the feature (fail closed), never fall back to a default value.",
         multiline=True),
    Rule("debug-artifacts", ["6.2.1"], RS + WEB + ["vite.config.ts"],
         r"\b(dbg|println|eprintln)!|\bdebugger\b|sourcemap\s*:\s*true",
         "No debug output or source maps in shipped code; use tracing/log with a target."),
    Rule("raw-query-string", ["5.1.1"], RS,
         r"\.query_string\(\)", "Parse query params into a typed web::Query<T>, not by hand."),
    Rule("state-changing-get", ["3.1.5"], RS,
         r"web::get\(\)\s*\.to\(\s*[\w:]*?(delete|remove|create|update|revoke|disconnect|logout|reset|set_|add_|approve|confirm)\w*\s*\)"
         r"|#\[get\([^)]*\)\]\s*(pub\s+)?async\s+fn\s+(delete|remove|create|update|revoke|disconnect|logout|reset|set_|add_|approve|confirm)",
         "State-changing routes must not be GET (CSRF).", multiline=True),
    Rule("access-attribute-from-body", ["3.1.2"], RS, None,
         "Request struct takes an access attribute (user_id/role/org/account_type/is_admin) from the client; "
         "take it from verified credentials and the database.", custom="access_attr"),
    Rule("cookie-outside-helper", ["2.3.1", "2.3.2"], RS, None,
         "Build auth cookies only with jwt::auth_cookie; any other cookie needs secure(true), http_only(true), same_site.",
         custom="cookie_flags"),
    Rule("env-file-committed", ["6.7.1"], [], None,
         ".env files with secrets must never be committed (only *.example).", custom="env_tracked"),
    Rule("control-removed", ["3.1.1", "3.1.3", "3.1.4", "4.1.1"], [], None,
         "A security control was removed (auth/permission/state/RLS gate call, or an nginx header/limit/TLS line)",
         custom="removed"),
]
RULE_IDS = {r.id for r in RULES}
ALLOW_RE = re.compile(r"casa-allow:\s*([\w-]+)\s*--\s*(.{15,})")
ACCESS_FIELDS = re.compile(
    r"^\s*(pub(\([^)]*\))?\s+)?(user_id|owner_id|role|roles|organization_id|org_id|account_type|is_admin|is_owner|permissions|scope)\s*:")
ACCESS_RENAME = re.compile(
    r"#\[serde\([^)]*\b(rename|alias)\s*=\s*\"(user_?id|userId|owner_?id|ownerId|role|roles|org_?id|orgId|organization_?id"
    r"|organizationId|account_?type|accountType|is_?admin|isAdmin|permissions|scope)\"")
# Identifiers a redirect target may be built from: the configured origin and
# fixed landing paths. Anything else interpolated into the URL is request input
# until a casa-allow comment says otherwise.
SAFE_REDIRECT_IDENTS = {"frontend", "frontend_url", "FRONTEND_URL", "frontend_for_errors",
                        "APP_CALLBACK", "landing_path"}
SAFE_REDIRECT_CALL = re.compile(r"^(crate::)?([\w]+::)*(\w*_landing|frontend_url)\s*\(")
RUST_REDIRECT = re.compile(
    r"(\bLOCATION\b|\"[Ll]ocation\")\s*,\s*(?P<v>(?:(?!\)\)).){0,240})|\b(web::Redirect|Redirect::to)\s*\((?P<w>[^;]{0,240})", re.S)
JS_REDIRECT = re.compile(
    r"\blocation\.(assign|replace)\s*\(|\b(window|document)\.location(\.href)?\s*=(?!=)|\blocation\.href\s*=(?!=)|\bwindow\.open\s*\("
    # A router navigation whose target comes from the URL (?next=, ?redirect=, ...).
    r"|\b(navigate|redirect)\s*\([^)]*\b(searchParams|params\.get|location\.(search|hash)|query\.get"
    r"|next|redirect(To|_to|Url|_url)?|returnTo|return_to|continueTo)\b")
# Comment lines can't redirect, log or query anything; secrets in them still count.
COMMENT = re.compile(r"^\s*(//|/\*|\*|--|#(?!\[|!\[))")
COMMENT_OK_RULES = {"hardcoded-secret", "env-file-committed"}
ENV_OK = re.compile(r"(\.example$|^backend/\.env\.test$)")


@dataclass
class Finding:
    rule: str
    path: str
    line: int
    text: str
    message: str
    casa: list[str]

    def key(self) -> tuple[str, str]:
        return self.rule, re.sub(r"\s+", " ", self.text.strip())

    def __str__(self) -> str:
        return (f"{self.path}:{self.line}: [{self.rule}] (CASA {', '.join(self.casa)}) "
                f"{self.message}\n    {self.text.strip()[:160]}")


def git(*args: str, check: bool = True) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                          check=check).stdout


def in_scope(rel: str) -> bool:
    return (any(fnmatch.fnmatch(rel, g) for g in SCAN_GLOBS)
            and not any(fnmatch.fnmatch(rel, g) for g in TEST_GLOBS))


# Only an attribute that starts a line: `// #[cfg(test)]` or one inside a string
# must not blank the code after it.
CFG_TEST = re.compile(r"(?m)^[ \t]*#\[cfg\(\s*test\s*\)\]")


def _skip_literal(text: str, i: int) -> int:
    """If a string/char literal or comment starts at `i`, the index just past it, else `i`."""
    n = len(text)
    if text.startswith("//", i):
        j = text.find("\n", i)
        return n if j < 0 else j
    if text.startswith("/*", i):
        depth, j = 1, i + 2
        while j < n and depth:
            if text.startswith("/*", j):
                depth, j = depth + 1, j + 2
            elif text.startswith("*/", j):
                depth, j = depth - 1, j + 2
            else:
                j += 1
        return j
    m = re.match(r'b?r(#*)"', text[i:i + 300])
    if m and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
        end = text.find('"' + m.group(1), i + m.end())
        return n if end < 0 else end + 1 + len(m.group(1))
    if text[i] == '"' or text.startswith('b"', i):
        j = i + (2 if text[i] == "b" else 1)
        while j < n and text[j] != '"':
            j += 2 if text[j] == "\\" else 1
        return j + 1
    if text[i] == "'":
        m = re.match(r"'(\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'", text[i:i + 12])
        if m:
            return i + m.end()
    return i


def _item_end(text: str, start: int) -> int:
    """End of the Rust item (or statement/expression) that begins at `start`: the
    brace that closes its first `{` block, or the first `;` outside any braces,
    skipping strings, chars and comments. Further attributes before it are part
    of the item."""
    i, n, depth = start, len(text), 0
    while i < n:
        j = _skip_literal(text, i)
        if j != i:
            i = j
            continue
        c = text[i]
        if c == "#" and depth == 0 and text.startswith("[", i + 1):
            # Another attribute stacked on the same item: skip the whole `#[...]`.
            k, d = i + 1, 0
            while k < n:
                if text[k] == "[":
                    d += 1
                elif text[k] == "]":
                    d -= 1
                    if d == 0:
                        break
                k += 1
            i = k + 1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth <= 0:
                return i + 1
        elif c == ";" and depth == 0:
            return i + 1
        i += 1
    return n


def strip_rust_tests(text: str) -> str:
    """Blank every item marked `#[cfg(test)]` (a `mod tests { ... }`, a test-only fn,
    `use`, static or block), keeping line count so line numbers stay right.

    Only the marked item is removed: production code after a mid-file
    `#[cfg(test)]` helper is still scanned."""
    out, pos = [], 0
    for m in CFG_TEST.finditer(text):
        if m.start() < pos:
            continue  # inside an item already blanked
        end = _item_end(text, m.end())
        out.append(text[pos:m.start()])
        out.append(re.sub(r"[^\n]", " ", text[m.start():end]))
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _format_args(rest: str) -> list[str]:
    """The comma-separated arguments of a `format!(..., a, b)` call, given the
    text after its format string; stops at the call's closing parenthesis."""
    args, cur, depth = [], "", 0
    for c in rest.lstrip().lstrip(","):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        if c == "," and depth == 0:
            args.append(cur)
            cur = ""
        else:
            cur += c
    if cur.strip():
        args.append(cur)
    return [a.strip().lstrip("&").strip() for a in args if a.strip()]


def _safe_redirect_part(expr: str) -> bool:
    expr = expr.strip().lstrip("&").strip()
    if re.fullmatch(r'"[^"{]*"', expr):           # a literal with nothing interpolated
        return True
    if SAFE_REDIRECT_CALL.match(expr):
        return True
    # `frontend`, `ctx.frontend`, `crate::config::FRONTEND_URL`, `frontend.trim_end_matches('/')`
    m = re.fullmatch(r"((?:self|ctx|\w+)\.|(?:\w+::)+)?(\w+)((?:\.\w+\([^()]*\))*)", expr)
    return bool(m and m.group(2) in SAFE_REDIRECT_IDENTS)


def safe_redirect_target(value: str) -> bool:
    """Whether a Rust redirect target is a fixed origin or path, not request input."""
    v = value.strip().lstrip("&").strip()
    if re.match(r'"/', v) or SAFE_REDIRECT_CALL.match(v) or _safe_redirect_part(v.rstrip().rstrip(",")):
        return True
    m = re.match(r'format!\(\s*"((?:[^"\\]|\\.)*)"(.*)', v, re.S)
    if not m:
        return False
    fmt, rest = m.groups()
    inline = re.findall(r"\{([A-Za-z_]\w*)[^}]*\}", fmt)
    return all(i in SAFE_REDIRECT_IDENTS for i in inline) and all(
        _safe_redirect_part(a) for a in _format_args(rest))


def matches_files(rule: Rule, rel: str) -> bool:
    name = os.path.basename(rel)
    return any(fnmatch.fnmatch(name, g) for g in rule.files)


def suppressed(lines: list[str], idx: int, rule_id: str) -> bool:
    for j in (idx, idx - 1):
        if 0 <= j < len(lines):
            m = ALLOW_RE.search(lines[j])
            if m and m.group(1) == rule_id:
                return True
    return False


def lint_text(rel: str, text: str) -> list[Finding]:
    if rel.endswith(".rs"):
        text = strip_rust_tests(text)
    lines = text.split("\n")
    found: list[Finding] = []

    def add(rule: Rule, pos: int, is_line: bool = False) -> None:
        line_no = pos if is_line else text.count("\n", 0, pos) + 1
        if suppressed(lines, line_no - 1, rule.id):
            return
        if rule.id not in COMMENT_OK_RULES and COMMENT.match(lines[line_no - 1]):
            return
        found.append(Finding(rule.id, rel, line_no, lines[line_no - 1], rule.message, rule.casa))

    for rule in RULES:
        if not matches_files(rule, rel):
            continue
        if rule.custom == "tabnabbing":
            for i, ln in enumerate(lines, 1):
                if re.search(r"target\s*=\s*[{\"']*_blank", ln) and "noopener" not in ln:
                    add(rule, i, True)
        elif rule.custom == "raw_html":
            for i, ln in enumerate(lines, 1):
                if re.search(r"\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write(ln)?|createContextualFragment)\b\s*[=(]", ln):
                    add(rule, i, True)
                # Safe only when the line itself calls the sanitizer; a variable
                # merely NAMED like it (`unsanitizedHtml`) proves nothing.
                elif "dangerouslySetInnerHTML" in ln and not re.search(
                        r"DOMPurify\.sanitize\s*\(|\bsanitize\w*\s*\(", ln):
                    add(rule, i, True)
        elif rule.custom == "redirect":
            if rel.endswith(".rs"):
                for m in RUST_REDIRECT.finditer(text):
                    if not safe_redirect_target(m.group("v") or m.group("w") or ""):
                        add(rule, m.start())
            else:
                for i, ln in enumerate(lines, 1):
                    if JS_REDIRECT.search(ln):
                        add(rule, i, True)
        elif rule.custom == "access_attr":
            for m in re.finditer(
                r"#\[derive\([^)]*\bDeserialize\b[^)]*\)\](?:\s*#\[[^\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+(\w+)[^{;]*\{",
                text,
            ):
                # Only bodies we RECEIVE FROM an upstream API are exempt; a request
                # struct named `UpdateState` or `WebhookCallback` is still client input.
                if re.search(r"(Response|Claims)$", m.group(1)):
                    continue
                start = text.count("\n", 0, m.end())
                depth = 1
                for i in range(start, len(lines)):
                    seg = lines[i] if i > start else text[m.end():].split("\n", 1)[0]
                    if i > start and depth == 1 and (ACCESS_FIELDS.search(seg) or ACCESS_RENAME.search(seg)):
                        add(rule, i + 1, True)
                    depth += seg.count("{") - seg.count("}")
                    if depth <= 0:
                        break
        elif rule.custom == "cookie_flags":
            if rel.endswith("wayve-security/src/jwt.rs"):
                continue
            for m in re.finditer(r"\bCookie(?:Builder)?::(?:build|new)\s*\((?:(?!;).)*;", text, re.S):
                body = m.group(0)
                if not ("secure(true)" in body and "http_only(true)" in body and "same_site(" in body):
                    add(rule, m.start())
        elif rule.pattern:
            if rule.multiline:
                for m in re.finditer(rule.pattern, text, re.S):
                    add(rule, m.start())
            else:
                for i, ln in enumerate(lines, 1):
                    if re.search(rule.pattern, ln):
                        add(rule, i, True)
    return found


# ---- change sets ------------------------------------------------------------

@dataclass
class Change:
    path: str          # path after the change
    old_path: str | None  # path in the base (None = new file)
    new_text: str
    old_text: str


def show(rev: str, path: str) -> str:
    out = subprocess.run(["git", "show", f"{rev}:{path}"], cwd=ROOT, capture_output=True)
    return out.stdout.decode("utf-8", "replace") if out.returncode == 0 else ""


def name_status(args: list[str]) -> list[tuple[str, str | None, str]]:
    """(status, old_path, new_path) for every changed file."""
    rows = []
    for line in git("diff", "--name-status", "-M", "--no-color", *args).splitlines():
        parts = line.split("\t")
        status = parts[0][:1]
        if status == "D":
            continue
        if status in "RC":
            rows.append((status, parts[1], parts[2]))
        else:
            rows.append((status, None if status == "A" else parts[1], parts[1]))
    return rows


def has_head() -> bool:
    return subprocess.run(["git", "rev-parse", "-q", "--verify", "HEAD"], cwd=ROOT,
                          capture_output=True).returncode == 0


def changes(scope: str, rng: str | None = None) -> list[Change]:
    out: list[Change] = []
    base = "HEAD" if has_head() else None
    if scope == "staged":
        rows = name_status(["--cached"] + ([] if base else ["--root"]))
        for _, old, new in rows:
            out.append(Change(new, old, show("", new), show(base, old) if (base and old) else ""))
    elif scope == "worktree":
        rows = name_status(["HEAD"]) if base else []
        for _, old, new in rows:
            p = ROOT / new
            if p.is_file():
                out.append(Change(new, old, p.read_text("utf-8", "replace"),
                                  show("HEAD", old) if old else ""))
        for new in git("ls-files", "-o", "--exclude-standard").splitlines():
            p = ROOT / new
            if new and p.is_file():
                out.append(Change(new, None, p.read_text("utf-8", "replace"), ""))
    elif scope == "range" and rng:
        a, _, b = rng.partition("..")
        b = b or "HEAD"
        for _, old, new in name_status([f"{a}..{b}"]):
            out.append(Change(new, old, show(b, new), show(a, old) if old else ""))
    return out


def ratchet(change: Change) -> list[Finding]:
    """Findings the change adds: those whose (rule, line text) count grew."""
    if not in_scope(change.path):
        return []
    new = lint_text(change.path, change.new_text)
    old = Counter(f.key() for f in lint_text(change.old_path or change.path, change.old_text)) \
        if change.old_text else Counter()
    seen: Counter = Counter()
    added = []
    for f in new:
        seen[f.key()] += 1
        if seen[f.key()] > old[f.key()]:
            added.append(f)
    return added + removed_controls(change)


# ---- removed controls -------------------------------------------------------
# The ratchet above only sees bad code being ADDED. These catch good code being
# REMOVED: a handler that stops authenticating, a header nginx stops sending.

# Calls that ARE a security control: authentication, authorization, OAuth state,
# session binding, password checks, row-level security, ownership/policy gates.
CONTROL_CALL = re.compile(
    r"\b(get_user_id_from_request|require_\w+|ensure_\w+|verify_\w+|consume_state|callback_session_is"
    r"|can_assign_role|with_rls_user_tx|domain_verified|email_owned_by_other_user|account_may_attach_mailbox"
    r"|resolve_role_context\w*)\s*\(")
FN_DEF = re.compile(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)")
# nginx directives that are a control; each kind is counted per file.
NGINX_CONTROLS = {
    "Strict-Transport-Security": r"^\s*add_header\s+Strict-Transport-Security\b",
    "X-Content-Type-Options": r"^\s*add_header\s+X-Content-Type-Options\b",
    "X-Frame-Options": r"^\s*add_header\s+X-Frame-Options\b",
    "Content-Security-Policy": r"^\s*add_header\s+Content-Security-Policy\b",
    "Referrer-Policy": r"^\s*add_header\s+Referrer-Policy\b",
    "limit_req": r"^\s*limit_req(_zone)?\s",
    "ssl_protocols": r"^\s*ssl_protocols\s",
    "server_tokens off": r"^\s*server_tokens\s+off\b",
}


def _code_only(text: str) -> str:
    """Rust text with `//` comments dropped, so a commented-out gate doesn't count."""
    return re.sub(r"//[^\n]*", "", text)


def fn_controls(text: str) -> dict[str, tuple[int, int]]:
    """fn name -> (control calls in its body, line of its definition)."""
    text = strip_rust_tests(text)
    out: dict[str, tuple[int, int]] = {}
    for m in FN_DEF.finditer(text):
        body = text[m.start():_item_end(text, m.end())]
        n = len(CONTROL_CALL.findall(_code_only(body)))
        prev = out.get(m.group(1), (0, text.count("\n", 0, m.start()) + 1))
        out[m.group(1)] = (prev[0] + n, prev[1])
    return out


def removed_controls(change: Change) -> list[Finding]:
    rule = next(r for r in RULES if r.id == "control-removed")
    if not change.old_text or not in_scope(change.path):
        return []
    new_lines = change.new_text.split("\n")
    found = []

    def flag(line: int, what: str) -> None:
        if not suppressed(new_lines, line - 1, rule.id):
            found.append(Finding(rule.id, change.path, line, new_lines[line - 1] if line <= len(new_lines) else "",
                                 f"{rule.message} ({what})", rule.casa))

    if change.path.endswith(".rs"):
        old, new = fn_controls(change.old_text), fn_controls(change.new_text)
        for name, (n_old, _) in old.items():
            if name in new and new[name][0] < n_old:
                flag(new[name][1], f"fn {name}: {n_old} -> {new[name][0]} security-gate calls")
    elif re.search(r"\.(conf|template)$", change.path) and change.path.startswith("infra/nginx/"):
        for what, pat in NGINX_CONTROLS.items():
            n_old = len(re.findall(pat, change.old_text, re.M))
            n_new = len(re.findall(pat, change.new_text, re.M))
            if n_new < n_old:
                flag(1, f"{what}: {n_old} -> {n_new}")
    return found


# ---- required controls (absolute, checked on every run) -----------------------

def fn_body(text: str, name: str) -> str | None:
    m = re.search(rf"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{name}\b", text)
    return text[m.start():_item_end(text, m.end())] if m else None


def _need(text: str | None, where: str, needed: list[str], forbidden: list[str] = ()) -> list[str]:
    if text is None:
        return [f"{where} not found"]
    code = _code_only(text)
    return ([f"{where}: missing `{p}`" for p in needed if not re.search(p, code, re.M)]
            + [f"{where}: contains `{p}`" for p in forbidden if re.search(p, code, re.M)])


def _jwt_lifetime(t: str) -> list[str]:
    probs = _need(fn_body(t, "create_jwt_with_mode"), "create_jwt_with_mode", [r"Duration::hours\(\s*\d+\s*\)"])
    code = _code_only(strip_rust_tests(t))
    probs += [f"Duration::hours({h}) exceeds 24" for h in re.findall(r"Duration::hours\(\s*(\d+)\s*\)", code) if int(h) > 24]
    probs += [f"`{d}` lifetime (stateless tokens live at most 24 hours)"
              for d in re.findall(r"Duration::(?:days|weeks)\(", code)]
    return probs


def _tls(t: str) -> list[str]:
    lines = [ln for ln in t.split("\n") if re.match(r"^\s*ssl_protocols\s", ln)]
    if not lines:
        return ["no ssl_protocols directive"]
    return [f"`{ln.strip()}` allows a protocol below TLS 1.2" for ln in lines
            if set(re.findall(r"\b(SSLv\d|TLSv[\d.]+)", ln)) - {"TLSv1.2", "TLSv1.3"}]


def _headers(t: str) -> list[str]:
    code = "\n".join(ln for ln in t.split("\n") if not ln.lstrip().startswith("#"))
    probs = []
    ages = [int(a) for a in re.findall(r"add_header\s+Strict-Transport-Security\s+\"max-age=(\d+)", code)]
    if not ages or min(ages) < 31536000:
        probs.append("Strict-Transport-Security with max-age >= 31536000 missing")
    for need, label in ((r"add_header\s+X-Content-Type-Options\s+\"?nosniff", "X-Content-Type-Options nosniff"),
                        (r"add_header\s+Content-Security-Policy\s", "Content-Security-Policy"),
                        (r"frame-ancestors\s+'none'|add_header\s+X-Frame-Options\s+\"?DENY", "frame-ancestors 'none' / X-Frame-Options DENY"),
                        (r"server_tokens\s+off", "server_tokens off")):
        if not re.search(need, code):
            probs.append(f"{label} missing")
    return probs


SEC = "backend/crates/wayve-security/src"
SRV = "backend/crates/wayve-server/src"
REQUIRED_CONTROLS = [
    ("auth-cookie-flags", ["2.3.1", "2.3.2", "3.1.5"], f"{SEC}/jwt.rs",
     lambda t: _need(fn_body(t, "auth_cookie"), "auth_cookie",
                     [r"\.http_only\(\s*true\s*\)", r"\.same_site\(\s*SameSite::(Lax|Strict)\s*\)",
                      r"\.secure\(", r"auth_cookie_secure\(\)"])),
    ("jwt-lifetime-24h", ["2.2.3"], f"{SEC}/jwt.rs", _jwt_lifetime),
    ("jwt-signature-verified", ["2.3.4"], f"{SEC}/jwt.rs",
     lambda t: _need(t, "jwt.rs", [r"decode::<", r"Validation::new\(\s*Algorithm::HS256\s*\)"],
                     [r"insecure_disable_signature_validation", r"validate_exp\s*=\s*false", r"dangerous_insecure_decode"])),
    ("tls-1.2-plus", ["4.1.1"], "infra/nginx/nginx.prod.conf.template", _tls),
    ("security-headers", ["4.1.1", "5.1.7", "6.2.1"], "infra/nginx/nginx.prod.conf.template", _headers),
    ("middleware-wired", ["3.1.1", "1.1.1", "3.1.5"], f"{SRV}/main.rs",
     lambda t: _need(t, "main.rs", [r"\.wrap\(\s*ApiKeyMiddleware\s*\)", r"\.wrap\(\s*RateLimitMiddleware\s*\)",
                                    r"\.wrap\(\s*startup::build_cors\("])),
    ("session-revocation-wired", ["2.2.1", "2.2.2"], f"{SRV}/main.rs",
     lambda t: _need(t, "main.rs", [r"\.wrap\(\s*SessionRevocationMiddleware\s*\)"])),
    ("session-revocation-honoured", ["2.2.1", "2.2.2"], f"{SEC}/jwt.rs",
     lambda t: _need(fn_body(t, "get_user_id_from_request"), "get_user_id_from_request",
                     [r"token_revoked\(\s*req\s*\)"])),
    ("cors-single-origin", ["3.1.5", "6.3.1"], f"{SRV}/startup.rs",
     lambda t: _need(fn_body(t, "build_cors"), "build_cors", [r"\.allowed_origin\("],
                     [r"Cors::permissive", r"allow_any_origin", r"allowed_origin_fn", r"send_wildcard"])),
    ("rls-restricted-role", ["3.1.4"], f"{SRV}/db.rs", lambda t: _need(t, "db.rs", [r"SET LOCAL ROLE wayve_app"])),
    # No self-service RLS bypass: a GUC any session can set is not a privilege.
    ("rls-no-bypass-flag", ["3.1.4", "5.1.8"], "infra/postgres/init.sql",
     lambda t: _need(t, "init.sql", [r"CREATE POLICY"], [r"current_setting\('app\.bypass'"])),
    # The RLS role is granted table by table: never every table, and never
    # future tables by default (they could be credential tables).
    ("rls-role-least-privilege", ["3.1.4", "5.1.8"], "infra/postgres/init.sql",
     lambda t: _need(t, "init.sql",
                     [r"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM wayve_app",
                      r"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM wayve_app"],
                     [r"GRANT\s[^;]*\bON\s+ALL\s+TABLES\s+IN\s+SCHEMA\s+public\s+TO\s+wayve_app",
                      r"DEFAULT\s+PRIVILEGES[^;]*\bGRANT\b[^;]*\bTO\s+wayve_app"])),
    ("aes-256-gcm-hkdf", ["4.1.3", "4.1.4"], f"{SEC}/encryption.rs",
     lambda t: _need(t, "encryption.rs", [r"\bAes256Gcm\b", r"Hkdf::<Sha512>"])),
    ("prod-cookie-secure-env", ["2.3.1"], "backend/.env.production.example",
     lambda t: [] if re.search(r"(?m)^AUTH_COOKIE_SECURE=true\s*$", t) else ["AUTH_COOKIE_SECURE=true missing"]),
]


def read_scoped(scope: str, rng: str | None, path: str) -> str | None:
    if scope == "staged":
        out = subprocess.run(["git", "show", f":{path}"], cwd=ROOT, capture_output=True)
        return out.stdout.decode("utf-8", "replace") if out.returncode == 0 else None
    if scope == "range" and rng:
        rev = rng.partition("..")[2] or "HEAD"
        out = subprocess.run(["git", "show", f"{rev}:{path}"], cwd=ROOT, capture_output=True)
        return out.stdout.decode("utf-8", "replace") if out.returncode == 0 else None
    p = ROOT / path
    return p.read_text("utf-8", "replace") if p.is_file() else None


def cmd_required(rest: list[str]) -> int:
    scope, rng = parse_scope(rest)
    failures = []
    for cid, casa, path, check in REQUIRED_CONTROLS:
        text = read_scoped(scope, rng, path)
        probs = [f"{path} is missing"] if text is None else check(text)
        failures += [f"[{cid}] (CASA {', '.join(casa)}) {p}" for p in probs]
    for f in failures:
        print(f, file=sys.stderr)
    print(f"required controls ({scope}): {len(REQUIRED_CONTROLS)} checked, {len(failures)} problem(s)",
          file=sys.stderr)
    return 1 if failures else 0


def env_added(chs: list[Change]) -> list[Finding]:
    rule = next(r for r in RULES if r.id == "env-file-committed")
    return [Finding(rule.id, c.path, 1, c.path, rule.message, rule.casa) for c in chs
            if c.old_path is None and re.search(r"(^|/)\.env(\.|$)", c.path) and not ENV_OK.search(c.path)]


def parse_scope(rest: list[str]) -> tuple[str, str | None]:
    if "--staged" in rest:
        return "staged", None
    if "--range" in rest:
        i = rest.index("--range")
        return "range", rest[i + 1] if i + 1 < len(rest) else None
    return "worktree", None


def cmd_lint(rest: list[str]) -> int:
    if "--hook" in rest:
        return cmd_hook()
    if "--all" in rest:
        files = [f for f in rest if f != "--all"] or git("ls-files", "-co", "--exclude-standard").split("\n")
        findings = [f for rel in files if rel and in_scope(rel) and (ROOT / rel).is_file()
                    for f in lint_text(rel, (ROOT / rel).read_text("utf-8", "replace"))]
        for f in findings:
            print(f)
        print(f"casa-lint --all: {len(findings)} finding(s) (existing code included; audit only)")
        return 1 if findings else 0
    scope, rng = parse_scope(rest)
    chs = changes(scope, rng)
    findings = [f for c in chs for f in ratchet(c)] + env_added(chs)
    for f in findings:
        print(f, file=sys.stderr)
    print(f"casa-lint ({scope}{' ' + rng if rng else ''}): {len(chs)} changed file(s), "
          f"{len(RULES)} rules, {len(findings)} added violation(s)", file=sys.stderr)
    return 1 if findings else 0


def cmd_hook() -> int:
    if os.environ.get("CASA_IN_REVIEW"):
        return 0
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    path = (payload.get("tool_input") or {}).get("file_path") or ""
    try:
        rel = str(Path(path).resolve().relative_to(ROOT.resolve()))
    except ValueError:
        return 0
    p = ROOT / rel
    if not in_scope(rel) or not p.is_file():
        return 0
    old = show("HEAD", rel) if has_head() else ""
    findings = ratchet(Change(rel, rel if old else None, p.read_text("utf-8", "replace"), old))
    if not findings:
        return 0
    print("CASA rule violation added in the file you just edited. Fix it before continuing "
          "(docs/security/casa.md; suppress only with a justified `casa-allow`):", file=sys.stderr)
    for f in findings:
        print(f, file=sys.stderr)
    return 2


def cmd_changed(rest: list[str]) -> int:
    scope, rng = parse_scope(rest)
    for c in changes(scope, rng):
        print(c.path)
    return 0


first_msg: dict = {}


def eslint_errors(rel: str, text: str) -> Counter:
    proc = subprocess.run(
        ["npx", "--no-install", "eslint", "--format", "json", "--stdin", "--stdin-filename", rel[len("frontend/"):]],
        cwd=ROOT / "frontend", input=text, capture_output=True, text=True)
    # Fail closed: exit 0 = clean, 1 = lint errors; anything else (2 = config or
    # crash, 127 = not installed) or a missing report means ESLint did not run.
    data = None
    if proc.returncode in (0, 1):
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            data = None
    if not isinstance(data, list) or not data:
        raise RuntimeError(f"eslint did not run on {rel} (exit {proc.returncode}): "
                           f"{(proc.stderr or proc.stdout).strip()[:400]}")
    lines = text.split("\n")
    errs: Counter = Counter()
    for res in data:
        for m in res.get("messages", []):
            if m.get("severity") == 2:
                src = lines[m["line"] - 1].strip() if m.get("line") else ""
                # Keyed on rule + source text only: messages embed line numbers,
                # which shift whenever code above them changes.
                errs[(m.get("ruleId") or "parse", src)] += 1
                first_msg.setdefault((m.get("ruleId") or "parse", src),
                                     (m.get("message") or "").split("\n", 1)[0][:200])
    return errs


def cmd_eslint(rest: list[str]) -> int:
    scope, rng = parse_scope(rest)
    targets = [c for c in changes(scope, rng)
               if c.path.startswith("frontend/") and re.search(r"\.(ts|tsx|js|jsx)$", c.path)]
    added = []
    for c in targets:
        try:
            new = eslint_errors(c.path, c.new_text)
            old = eslint_errors(c.old_path or c.path, c.old_text) if c.old_text else Counter()
        except RuntimeError as e:
            print(f"eslint ratchet: FAILED CLOSED. {e}", file=sys.stderr)
            return 1
        for k, n in new.items():
            if n > old[k]:
                added.append(f"{c.path}: [{k[0]}] {first_msg.get(k, '')}\n    {k[1][:160]}")
    for a in added:
        print(a, file=sys.stderr)
    print(f"eslint ratchet: {len(targets)} file(s), {len(added)} added error(s)", file=sys.stderr)
    return 1 if added else 0


def audit_ids(lock_text: str) -> set[str]:
    """RUSTSEC ids (vulnerabilities and warnings) cargo-audit reports for a Cargo.lock."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "Cargo.lock"
        lock.write_text(lock_text, encoding="utf-8")
        proc = subprocess.run(["cargo", "audit", "--json", "-q", "-f", str(lock)],
                              cwd=ROOT / "backend", capture_output=True, text=True)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"cargo audit produced no report: {proc.stderr.strip()[:400]}")
    ids = {f"{v['advisory']['id']} {v['package']['name']}" for v in data["vulnerabilities"]["list"]}
    for kind, items in (data.get("warnings") or {}).items():
        for w in items:
            adv = (w.get("advisory") or {}).get("id") or kind
            ids.add(f"{adv} {w['package']['name']} ({kind})")
    return ids


def cmd_audit_ratchet(rest: list[str]) -> int:
    """cargo audit: fail only on advisories the lockfile change adds (33 are known, casa.md 6.1.1)."""
    base = rest[0] if rest else "HEAD"
    old_lock = show(base, "backend/Cargo.lock")
    new_lock = (ROOT / "backend/Cargo.lock").read_text(encoding="utf-8")
    if old_lock == new_lock:
        print("cargo-audit ratchet: Cargo.lock unchanged", file=sys.stderr)
        return 0
    added = sorted(audit_ids(new_lock) - (audit_ids(old_lock) if old_lock else set()))
    for a in added:
        print(f"  new advisory: {a}", file=sys.stderr)
    print(f"cargo-audit ratchet (vs {base}): {len(added)} new advisory(ies)", file=sys.stderr)
    return 1 if added else 0


def cmd_list_rules() -> int:
    for r in RULES:
        print(f"{r.id:28} CASA {', '.join(r.casa):14} {r.message}")
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 1
    cmd, rest = argv[0], argv[1:]
    handlers = {"lint": lambda: cmd_lint(rest), "eslint": lambda: cmd_eslint(rest),
                "changed": lambda: cmd_changed(rest), "audit": lambda: cmd_audit_ratchet(rest),
                "required": lambda: cmd_required(rest),
                "list-rules": cmd_list_rules}
    if cmd not in handlers:
        print(__doc__, file=sys.stderr)
        return 1
    return handlers[cmd]()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
