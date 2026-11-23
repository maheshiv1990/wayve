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
LOCAL_HOSTS = r"localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\]|www\.w3\.org/|(backend|frontend|postgres|redis|mailpit|nginx|db)\b"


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
         r"|(?i:\"[^\"]*\b(select|insert\s+into|update|delete\s+from|where)\b[^\"]*\"\s*(\.to_(owned|string)\(\))?\s*\+)",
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
         r"\b(trace|debug|info|warn|error|event)!\s*\((?:(?!\);).)*?\b(?i:password|passwd|secret|token|jwt|api_?key|authorization|cookie|reset_code|refresh_token|access_token|database_url)\b\s*(=|%|\?|,|\))",
         "Never log passwords, JWTs, API keys, OAuth tokens, reset codes or bodies (log an id or a hash).",
         multiline=True),
    Rule("sensitive-logging-js", ["6.5.1"], WEB,
         r"console\.\w+\([^)]*\b(?i:password|token|secret|authorization|cookie|privateKey)\b",
         "Never log credentials, tokens or keys from the frontend."),
    Rule("weak-crypto", ["4.1.3"], RS + WEB,
         r"\b(md5|md_5|sha1|sha_1|Md5|Sha1|des|rc4|Rc4|Ecb|ecb)::|createHash\(\s*['\"](md5|sha1)['\"]|['\"]SHA-1['\"]",
         "Weak hash/cipher; use SHA-256+, AES-256-GCM, HKDF-SHA512, RSA >= 2048."),
    Rule("weak-crypto-deps", ["4.1.3"], ["Cargo.toml", "package.json"],
         r"(?m)^\s*\"?(md5|md-5|sha1|sha-1|des|rc4|rust-crypto|crypto-js|md5-js)\"?\s*[=:]",
         "Weak crypto crate/package as a direct dependency."),
    Rule("insecure-randomness", ["1.3.3", "4.1.3"], RS + WEB,
         r"\b(SmallRng|seed_from_u64|StdRng::seed|Math\.random)\b",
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
         r"\b(localStorage|sessionStorage)\.setItem\b|\bindexedDB\.open\b|document\.cookie\s*=",
         "New browser-storage key: if it holds user data it must be removed in the logout path (frontend/src/auth/)."),
    Rule("secret-in-url", ["2.1.1"], RS + WEB + MOBILE,
         r"(?i)[?&](access_token|id_token|refresh_token|token|jwt|password|passwd|api_?key|session(_?id)?|secret)=",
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
         r"(allow_any_origin|send_wildcard|Access-Control-Allow-Origin\"?\s+\"?\*)",
         "Wildcard CORS is forbidden; keep the single FRONTEND_URL origin."),
    Rule("hardcoded-secret", ["6.7.1", "1.2.1"], ALL,
         r"(?i)\b(secret|password|passwd|api_?key|client_secret|private_key|access_token|aes_key|jwt_secret)\s*[:=]\s*[\"'][^\"'\s$]{8,}[\"']"
         r"|postgres(ql)?://[^:\s/@]+:(?![^@\s\"']*\$)[^@\s\"']+@"
         r"|unwrap_or(_else)?\([^)]*\"[^\"]{12,}\"\)\s*;?\s*//?.*(?i:secret|key)",
         "Hardcoded secret or default secret value; load it from the server-only env."),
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
]
RULE_IDS = {r.id for r in RULES}
ALLOW_RE = re.compile(r"casa-allow:\s*([\w-]+)\s*--\s*(.{15,})")
ACCESS_FIELDS = re.compile(
    r"^\s*(pub(\([^)]*\))?\s+)?(user_id|owner_id|role|roles|organization_id|org_id|account_type|is_admin|is_owner|permissions|scope)\s*:")
# A redirect target built from one of these is a fixed origin, not request input.
SAFE_TARGET = re.compile(r"(?i)landing|frontend|FRONTEND_URL|APP_CALLBACK|^\s*\"/")
RUST_REDIRECT = re.compile(
    r"(\bLOCATION\b|\"[Ll]ocation\")\s*,\s*(?P<v>(?:(?!\)\)).){0,240})|\b(web::Redirect|Redirect::to)\s*\((?P<w>[^;]{0,240})", re.S)
JS_REDIRECT = re.compile(
    r"\blocation\.(assign|replace)\s*\(|\b(window|document)\.location(\.href)?\s*=(?!=)|\blocation\.href\s*=(?!=)|\bwindow\.open\s*\(")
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
                elif "dangerouslySetInnerHTML" in ln and not re.search(r"(?i)sanitiz|purify", ln):
                    add(rule, i, True)
        elif rule.custom == "redirect":
            if rel.endswith(".rs"):
                for m in RUST_REDIRECT.finditer(text):
                    if not SAFE_TARGET.search(m.group("v") or m.group("w") or ""):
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
                if re.search(r"(?i)(response|row|record|claims|config|event|payload_out|webhook|callback|state)$", m.group(1)):
                    continue
                start = text.count("\n", 0, m.end())
                depth = 1
                for i in range(start, len(lines)):
                    seg = lines[i] if i > start else text[m.end():].split("\n", 1)[0]
                    if i > start and depth == 1 and ACCESS_FIELDS.search(seg):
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
    return added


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
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        raise RuntimeError(f"eslint failed on {rel}: {proc.stderr.strip()[:400]}")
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
        new = eslint_errors(c.path, c.new_text)
        old = eslint_errors(c.old_path or c.path, c.old_text) if c.old_text else Counter()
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
                "list-rules": cmd_list_rules}
    if cmd not in handlers:
        print(__doc__, file=sys.stderr)
        return 1
    return handlers[cmd]()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
