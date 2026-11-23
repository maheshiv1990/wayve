"""Self-tests for the CASA gate: every rule fires on a known-bad sample and stays quiet
on the safe equivalent, and the ratchet only reports what a change adds.
Run: python3 -m unittest scripts/test_casa_check.py"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import casa_check as cc  # noqa: E402

# rule id (or alias) -> (file name, bad snippet, good snippet)
CASES = {
    "sql-string-building": ("x.rs",
        'sqlx::query(&format!("SELECT * FROM notes WHERE id = {id}"))',
        'sqlx::query("SELECT * FROM notes WHERE id = $1").bind(id)'),
    "sql-string-building-orderby": ("x.rs",
        'let q = format!("SELECT id FROM t ORDER BY {col}");',
        'let q = format!("{prefix}-{id}");'),
    "shell-command": ("x.rs", 'Command::new("sh").arg("-c").arg(cmd)', 'Command::new("git").args(["status"])'),
    "filesystem-path": ("x.rs", "let f = tokio::fs::read(p).await?;", "let f = 1;"),
    "directory-listing": ("a.conf", "autoindex on;", "autoindex off;"),
    "origin-header-auth": ("x.rs", 'req.headers().get("origin")', 'req.headers().get("x-real-ip")'),
    "sensitive-logging": ("x.rs",
        'info!(\n  target: "auth",\n  "login {} {}", user, token);',
        'info!(target: "auth", user_id, "login");'),
    "sensitive-logging-js": ("a.ts", "console.log('token', t)", "console.log('loaded')"),
    "weak-crypto": ("x.rs", "let h = md5::compute(b);", "let h = sha2::Sha256::digest(b);"),
    "weak-crypto-deps": ("Cargo.toml", 'md-5 = "0.10"', 'sha2 = "0.10"'),
    "insecure-randomness": ("a.ts", "const id = Math.random()", "crypto.getRandomValues(buf)"),
    "dynamic-code": ("a.ts", "eval(userInput)", "JSON.parse(userInput)"),
    "raw-html-sink": ("a.tsx", "<div dangerouslySetInnerHTML={{ __html: html }} />",
                      "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />"),
    "raw-html-sink-inner": ("a.ts", "el.innerHTML = html;", "el.textContent = text;"),
    "tabnabbing": ("a.tsx", '<a href={u} target="_blank">', '<a href={u} target="_blank" rel="noopener noreferrer">'),
    "browser-storage": ("a.ts", "localStorage.setItem('k', v)", "localStorage.getItem('k')"),
    "secret-in-url": ("a.ts", "new WebSocket(`${WS}/ws/chat?token=${t}`)", "fetch('/api/x', { headers })"),
    "secret-in-url-swift": ("A.swift", 'URL(string: "\\(base)/ws?token=\\(jwt)")', 'URL(string: "\\(base)/ws")'),
    "oauth-implicit-flow": ("x.rs", '("response_type", "token")', '("response_type", "code")'),
    "open-redirect": ("x.rs", "HttpResponse::Found().append_header((LOCATION, next))",
                      "HttpResponse::Found().append_header((LOCATION, connect_landing(&frontend, app, None)))"),
    "open-redirect-js": ("a.ts", "window.location.href = next", "const location = useLocation();"),
    "open-redirect-rust-var": ("x.rs", 'HttpResponse::Found().append_header(("Location", next))',
                               "let location = match parked { _ => 1 };"),
    "insecure-transport": ("a.ts", "fetch('http://api.example.com')", "fetch('http://localhost:8080')"),
    "insecure-transport-ws": ("a.ts", "new WebSocket('ws://chat.example.com')", "new WebSocket('ws://backend:8080')"),
    "tls-verification-disabled": ("x.rs", "builder.danger_accept_invalid_certs(true)", "builder.https_only(true)"),
    "default-accounts": ("init.sql", "INSERT INTO users (email) VALUES ('admin@x')",
                         "INSERT INTO plans (code) VALUES ('basic_user')"),
    "cors-wildcard": ("x.rs", "Cors::default().allow_any_origin()", 'Cors::default().allowed_origin(&frontend)'),
    "hardcoded-secret": ("x.rs", 'let client_secret = "GOCSPX-abcdefgh123";',  # gitleaks:allow (fake sample)
                         'let client_secret = env::var("CLIENT_SECRET")?;'),
    "debug-artifacts": ("x.rs", "dbg!(x);", 'log::debug!(target: "db", "{x:?}");'),
    "raw-query-string": ("x.rs", "let q = req.query_string();", "let q: web::Query<P> = q;"),
    "state-changing-get": ("x.rs", '.route("/x/{id}", web::get().to(delete_thing))',
                           '.route("/x/{id}", web::delete().to(delete_thing))'),
    "access-attribute-from-body": ("x.rs",
        "#[derive(Deserialize)]\npub struct NewNote {\n    title: String,\n    user_id: i32,\n}",
        "#[derive(Deserialize)]\npub struct NewNote {\n    title: String,\n}"),
    "cookie-outside-helper": ("x.rs",
        'let c = Cookie::build("sid", v).secure(true).finish();',
        'let c = Cookie::build("sid", v).secure(true).http_only(true).same_site(SameSite::Lax).finish();'),
}
ALIASES = {
    "open-redirect-js": "open-redirect",
    "open-redirect-rust-var": "open-redirect",
    "sql-string-building-orderby": "sql-string-building",
    "raw-html-sink-inner": "raw-html-sink",
    "secret-in-url-swift": "secret-in-url",
    "insecure-transport-ws": "insecure-transport",
}


def rules_hit(name: str, text: str) -> set[str]:
    return {f.rule for f in cc.lint_text(name, text)}


def added(path: str, old: str, new: str) -> list[str]:
    return [f.rule for f in cc.ratchet(cc.Change(path, path if old else None, new, old))]


class RuleSelfTest(unittest.TestCase):
    def test_every_rule_has_a_case(self):
        untested = cc.RULE_IDS - {ALIASES.get(c, c) for c in CASES} - {"env-file-committed"}
        self.assertFalse(untested, f"rules without self-tests: {untested}")

    def test_rules_fire_on_bad_and_pass_good(self):
        for case, (name, bad, good) in CASES.items():
            rule = ALIASES.get(case, case)
            with self.subTest(rule=case):
                self.assertIn(rule, rules_hit(name, bad), f"{case} missed: {bad}")
                self.assertNotIn(rule, rules_hit(name, good), f"{case} false positive: {good}")

    def test_suppression_requires_justification(self):
        bad = "window.location.href = next"
        self.assertIn("open-redirect", rules_hit("a.ts", bad + " // casa-allow: open-redirect -- ok"))
        self.assertNotIn("open-redirect", rules_hit(
            "a.ts", bad + " // casa-allow: open-redirect -- URL comes from our own backend"))

    def test_rust_test_modules_are_ignored(self):
        src = 'fn a() {}\n#[cfg(test)]\nmod tests { fn t() { dbg!(1); } }'
        self.assertNotIn("debug-artifacts", rules_hit("x.rs", src))

    def test_code_after_a_mid_file_cfg_test_item_is_still_scanned(self):
        bad = 'sqlx::query(&format!("SELECT * FROM t WHERE id = {id}"))'
        for marked in (
            "#[cfg(test)]\nfn helper() { let s = \"}\"; dbg!(s); }\n",       # fn with a brace in a string
            "#[cfg(test)]\npub(crate) use helpers::x;\n",                    # use statement
            "#[cfg(test)]\nstatic N: AtomicUsize =\n    AtomicUsize::new(0);\n",  # multi-line static
            "#[cfg(test)]\n#[allow(dead_code)]\nfn h() -> char { '{' }\n",   # stacked attribute, char literal
            "fn f() {\n    #[cfg(test)]\n    {\n        push(&row);\n    }\n    let a = 1;\n}\n",  # block in a fn
        ):
            with self.subTest(marked=marked):
                src = marked + "pub async fn h() {\n    " + bad + ";\n}\n"
                hits = cc.lint_text("x.rs", src)
                self.assertIn("sql-string-building", {f.rule for f in hits})
                self.assertNotIn("debug-artifacts", {f.rule for f in hits})
                line = next(f.line for f in hits if f.rule == "sql-string-building")
                self.assertEqual(src.split("\n")[line - 1].strip(), bad + ";")

    def test_cfg_test_in_a_comment_or_string_hides_nothing(self):
        bad = 'sqlx::query(&format!("SELECT * FROM t WHERE id = {id}"))'
        for decoy in ("// #[cfg(test)]\n", "/* #[cfg(test)] */\n", 'let s = "#[cfg(test)]";\n'):
            with self.subTest(decoy=decoy):
                src = decoy + "pub async fn h() { " + bad + "; }\n"
                self.assertIn("sql-string-building", rules_hit("x.rs", src))

    def test_a_test_module_with_nested_braces_is_fully_ignored(self):
        src = ('#[cfg(test)]\nmod tests {\n    fn a() { if x { dbg!(1); } }\n'
               '    fn b() { let s = r#"{"#; dbg!(s); }\n}\n')
        self.assertNotIn("debug-artifacts", rules_hit("x.rs", src))

    def test_comment_lines_are_skipped_but_secrets_in_them_are_not(self):
        self.assertNotIn("secret-in-url", rules_hit("x.rs", "//! logs `/ws/chat?token=[REDACTED]`"))
        self.assertIn("hardcoded-secret", rules_hit("x.rs", '// api_key = "sk_live_abcdefgh123"'))  # gitleaks:allow (fake sample)

    def test_test_files_are_out_of_scope(self):
        self.assertFalse(cc.in_scope("backend/crates/wayve-server/src/tests/foo_test.rs"))
        self.assertFalse(cc.in_scope("frontend/src/test/emails/x.test.tsx"))
        self.assertTrue(cc.in_scope("backend/crates/wayve-server/src/email/mod.rs"))
        self.assertTrue(cc.in_scope("frontend/src/emails/Emails.tsx"))


class RatchetTest(unittest.TestCase):
    P = "backend/crates/wayve-server/src/x.rs"

    def test_existing_violation_is_not_reported(self):
        old = "fn a() { dbg!(1); }\n"
        self.assertEqual(added(self.P, old, old + "fn b() {}\n"), [])

    def test_a_new_violation_is_reported(self):
        old = "fn a() { dbg!(1); }\n"
        self.assertEqual(added(self.P, old, old + "fn b() { let q = req.query_string(); }\n"),
                         ["raw-query-string"])

    def test_a_second_copy_of_an_existing_violation_is_reported(self):
        old = "fn a() {\n    dbg!(x);\n}\n"
        self.assertEqual(added(self.P, old, old + "fn b() {\n    dbg!(x);\n}\n"), ["debug-artifacts"])

    def test_a_new_file_is_judged_in_full(self):
        self.assertEqual(added(self.P, "", "fn a() { dbg!(1); }\n"), ["debug-artifacts"])

    def test_a_field_added_to_an_existing_struct_is_reported(self):
        old = "#[derive(Deserialize)]\npub struct Body {\n    title: String,\n}\n"
        new = "#[derive(Deserialize)]\npub struct Body {\n    title: String,\n    role: String,\n}\n"
        self.assertEqual(added(self.P, old, new), ["access-attribute-from-body"])

    def test_committed_env_file_is_reported(self):
        chs = [cc.Change("backend/.env.production", None, "X=1", ""),
               cc.Change("backend/.env.production.example", None, "X=", "")]
        self.assertEqual([f.path for f in cc.env_added(chs)], ["backend/.env.production"])


if __name__ == "__main__":
    unittest.main()
