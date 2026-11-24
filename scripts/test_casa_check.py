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


# Violations an earlier version of the rules let through (the 2026-11-23 review
# probe). Each must stay caught; the good twin keeps the fix from over-firing.
# name -> (rule, file, bad, good)
REGRESSIONS = {
    "cors-permissive": ("cors-wildcard", "x.rs", "let cors = Cors::permissive();",
                        "let cors = Cors::default().allowed_origin(frontend_url);"),
    "cors-origin-fn": ("cors-wildcard", "x.rs", "Cors::default().allowed_origin_fn(|_, _| true)",
                       "Cors::default().allowed_origin(&frontend)"),
    "cors-nginx-reflect": ("cors-wildcard", "a.conf", 'add_header Access-Control-Allow-Origin $http_origin;',
                           'add_header Access-Control-Allow-Origin "https://hadalspace.com";'),
    "secret-rust-const": ("hardcoded-secret", "x.rs",
                          'const JWT_SECRET: &str = "super-secret-signing-key-123";',  # gitleaks:allow (fake sample)
                          'const JWT_SECRET_VAR: &str = "JWT";'),
    "secret-default": ("secret-default-value", "x.rs",
                       'let k = env::var("AES_KEY").unwrap_or_else(|_| "0011223344556677889900".to_string());',
                       'let k = env::var("AES_KEY").map_err(|_| ConfigError::Missing("AES_KEY"))?;'),
    "secret-default-dotenvy-ok": ("secret-default-value", "x.rs",
                                  'let k = dotenvy::var("API_KEY").ok().unwrap_or("dev".into());',
                                  'let k = dotenvy::var("API_KEY").ok();'),
    "secret-default-multiline": ("secret-default-value", "x.rs",
                                 'let s = std::env::var("JWT_SECRET")\n    .unwrap_or_default();',
                                 'let port = std::env::var("PORT")\n    .unwrap_or_default();'),
    "url-reqwest-query": ("secret-in-url", "x.rs",
                          'client.get(url).query(&[("access_token", token)]).send().await?;',
                          'client.get(url).query(&[("page", page)]).bearer_auth(token).send().await?;'),
    "url-search-params": ("secret-in-url", "a.ts", 'url.searchParams.set("token", jwt);',
                          'url.searchParams.set("page", "2");'),
    "url-search-params-obj": ("secret-in-url", "a.ts", "new URLSearchParams({ token: jwt, a: 1 })",
                              "new URLSearchParams({ page: 2 })"),
    "url-swift-query-item": ("secret-in-url", "A.swift", 'URLQueryItem(name: "token", value: jwt)',
                             'URLQueryItem(name: "since_id", value: id)'),
    "url-kotlin-query": ("secret-in-url", "A.kt", '.appendQueryParameter("token", jwt)',
                         '.appendQueryParameter("since_id", id)'),
    "redirect-frontend-plus-input": ("open-redirect", "x.rs",
        'HttpResponse::Found().insert_header((LOCATION, format!("{frontend}{}", q.next))).finish()',
        'HttpResponse::Found().insert_header((LOCATION, format!("{}/emails?error=x", frontend))).finish()'),
    "redirect-named-arg": ("open-redirect", "x.rs",
        'HttpResponse::Found().insert_header((LOCATION, format!("{frontend}/{path}"))).finish()',
        'HttpResponse::Found().insert_header((LOCATION, format!("{frontend}/{landing_path}#signup=true"))).finish()'),
    "redirect-js-navigate-param": ("open-redirect", "a.tsx", "navigate(params.get('next')!)",
                                   "navigate('/emails')"),
    "html-name-not-call": ("raw-html-sink", "a.tsx", "<div dangerouslySetInnerHTML={{ __html: unsanitizedHtml }} />",
                           "<div dangerouslySetInnerHTML={{ __html: sanitizeEmailHtml(raw) }} />"),
    "transport-local-prefix": ("insecure-transport", "a.ts", "fetch('http://backend.evil.example/collect')",
                               "fetch('http://backend:8080/api/health')"),
    "transport-localhost-prefix": ("insecure-transport", "a.ts", "fetch('http://localhost.evil.example/x')",
                                   "fetch('http://localhost/x')"),
    "log-headers": ("sensitive-logging", "x.rs", 'info!(target: "auth", "headers {:?}", req.headers());',
                    'info!(target: "auth", path = %req.path(), "request");'),
    "log-body": ("sensitive-logging", "x.rs", 'info!(target: "chat", "message {}", body);',
                 'info!(target: "chat", len = body.len(), "message");'),
    "sql-push-str": ("sql-string-building", "x.rs", "sql.push_str(&format!(\" AND name = '{}'\", name));",
                     'label.push_str(&format!("{} items", n));'),
    "sql-query-builder": ("sql-string-building", "x.rs", 'qb.push(format!("name = \'{name}\'"));',
                          'qb.push(" AND name = ").push_bind(name);'),
    "crypto-hmac-sha1": ("weak-crypto", "x.rs", "type HmacSha1 = Hmac<Sha1>;", "type HmacSha256 = Hmac<Sha256>;"),
    "crypto-rsa-1024": ("weak-crypto", "a.ts", "generateKey({ name: 'RSA-OAEP', modulusLength: 1024 })",
                        "generateKey({ name: 'RSA-OAEP', modulusLength: 4096 })"),
    "crypto-aes128": ("weak-crypto", "x.rs", "let c = Aes128Gcm::new(&key);", "let c = Aes256Gcm::new(&key);"),
    "rand-fastrand": ("insecure-randomness", "x.rs", "let code = fastrand::u32(100000..999999);",
                      "let code = OsRng.gen_range(100000..999999);"),
    "storage-bracket": ("browser-storage", "a.ts", "localStorage['session'] = token;",
                        "const v = localStorage['session'];"),
    "storage-property": ("browser-storage", "a.ts", "sessionStorage.draft = text;", "sessionStorage.removeItem('draft');"),
    "storage-idb": ("browser-storage", "a.ts", "const db = await openDB('keys', 1);", "const db = cache.open('x');"),
    "access-struct-named-state": ("access-attribute-from-body", "x.rs",
                                  "#[derive(Deserialize)]\npub struct UpdateState {\n    role: String,\n}",
                                  "#[derive(Deserialize)]\npub struct GoogleTokenResponse {\n    scope: String,\n}"),
    "access-serde-rename": ("access-attribute-from-body", "x.rs",
                            '#[derive(Deserialize)]\npub struct Body {\n    #[serde(rename = "userId")]\n    uid: i32,\n}',
                            '#[derive(Deserialize)]\npub struct Body {\n    #[serde(rename = "title")]\n    t: String,\n}'),
}


def rules_hit(name: str, text: str) -> set[str]:
    return {f.rule for f in cc.lint_text(name, text)}


def added(path: str, old: str, new: str) -> list[str]:
    return [f.rule for f in cc.ratchet(cc.Change(path, path if old else None, new, old))]


class RuleSelfTest(unittest.TestCase):
    def test_every_rule_has_a_case(self):
        untested = (cc.RULE_IDS - {ALIASES.get(c, c) for c in CASES} - {r[0] for r in REGRESSIONS.values()}
                    - {"env-file-committed", "control-removed"})  # tested in RatchetTest / RemovedControlTest
        self.assertFalse(untested, f"rules without self-tests: {untested}")

    def test_previously_missed_violations_stay_caught(self):
        for case, (rule, name, bad, good) in REGRESSIONS.items():
            with self.subTest(case=case):
                self.assertIn(rule, rules_hit(name, bad), f"{case} missed: {bad}")
                self.assertNotIn(rule, rules_hit(name, good), f"{case} false positive: {good}")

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


HANDLER = ("pub async fn delete_note(req: HttpRequest, pool: Data<PgPool>) -> R {\n"
           "    let user_id = get_user_id_from_request(&req)?;\n"
           "    require_permission(&pool, user_id, Permission::NotesManage).await?;\n"
           "    do_it(&pool, user_id).await\n}\n")


class RemovedControlTest(unittest.TestCase):
    """The review found removals invisible: these must now fail."""
    P = "backend/crates/wayve-server/src/notes/handler.rs"

    def test_a_handler_losing_its_auth_and_permission_gate_is_reported(self):
        new = HANDLER.replace("    let user_id = get_user_id_from_request(&req)?;\n", "") \
                     .replace("    require_permission(&pool, user_id, Permission::NotesManage).await?;\n", "")
        self.assertEqual(added(self.P, HANDLER, new), ["control-removed"])

    def test_commenting_a_gate_out_counts_as_removing_it(self):
        new = HANDLER.replace("    require_permission", "    // require_permission")
        self.assertEqual(added(self.P, HANDLER, new), ["control-removed"])

    def test_moving_code_around_a_kept_gate_is_fine(self):
        new = HANDLER.replace("    do_it(&pool, user_id).await", "    let n = 1;\n    do_it(&pool, user_id).await")
        self.assertEqual(added(self.P, HANDLER, new), [])

    def test_a_justified_removal_can_be_allowed(self):
        new = ("// casa-allow: control-removed -- the gate moved into the NotesGuard extractor\n"
               + HANDLER.replace("    require_permission(&pool, user_id, Permission::NotesManage).await?;\n", ""))
        self.assertEqual(added(self.P, HANDLER, new), [])

    def test_nginx_losing_a_security_header_is_reported(self):
        old = ('server_tokens off;\nadd_header Strict-Transport-Security "max-age=31536000" always;\n'
               'add_header X-Content-Type-Options "nosniff" always;\n')
        new = old.replace('add_header X-Content-Type-Options "nosniff" always;\n', "")
        self.assertEqual(added("infra/nginx/nginx.prod.conf.template", old, new), ["control-removed"])

    def test_auth_cookie_losing_its_flags_is_reported(self):
        good = ('pub fn auth_cookie(token: String) -> Cookie<\'static> {\n'
                '    let secure = crate::config::auth_cookie_secure();\n'
                '    Cookie::build("rwayve_auth", token).http_only(true).secure(secure)'
                '.same_site(SameSite::Lax).finish()\n}\n')
        check = next(c[3] for c in cc.REQUIRED_CONTROLS if c[0] == "auth-cookie-flags")
        self.assertEqual(check(good), [])
        self.assertEqual(len(check(good.replace(".http_only(true)", "").replace(".secure(secure)", ""))), 2)


class RequiredControlTest(unittest.TestCase):
    def check(self, cid: str):
        return next(c[3] for c in cc.REQUIRED_CONTROLS if c[0] == cid)

    def test_jwt_lifetime_over_24h_fails(self):
        ok = "pub fn create_jwt_with_mode() { let e = now.checked_add_signed(ChronoDuration::hours(24)); }\n"
        self.assertEqual(self.check("jwt-lifetime-24h")(ok), [])
        self.assertTrue(self.check("jwt-lifetime-24h")(ok.replace("hours(24)", "hours(72)")))
        self.assertTrue(self.check("jwt-lifetime-24h")(ok + "let x = Duration::days(30);\n"))

    def test_tls_below_1_2_fails(self):
        self.assertEqual(self.check("tls-1.2-plus")("ssl_protocols TLSv1.2 TLSv1.3;\n"), [])
        self.assertTrue(self.check("tls-1.2-plus")("ssl_protocols TLSv1.1 TLSv1.2;\n"))
        self.assertTrue(self.check("tls-1.2-plus")("listen 443;\n"))

    def test_weak_hsts_fails(self):
        conf = ('server_tokens off;\nadd_header Strict-Transport-Security "max-age=31536000" always;\n'
                'add_header X-Content-Type-Options "nosniff" always;\nadd_header Content-Security-Policy '
                '"frame-ancestors \'none\'" always;\n')
        self.assertEqual(self.check("security-headers")(conf), [])
        self.assertTrue(self.check("security-headers")(conf.replace("31536000", "300")))
        self.assertTrue(self.check("security-headers")(conf.replace("server_tokens off;\n", "")))

    def test_cors_must_stay_single_origin(self):
        ok = "pub fn build_cors(frontend_url: &str) -> Cors {\n    Cors::default().allowed_origin(frontend_url)\n}\n"
        self.assertEqual(self.check("cors-single-origin")(ok), [])
        self.assertTrue(self.check("cors-single-origin")(ok.replace(".allowed_origin(frontend_url)", ".allow_any_origin()")))

    def test_the_real_tree_has_every_required_control(self):
        self.assertEqual(cc.cmd_required(["--worktree"]), 0)


class FailClosedTest(unittest.TestCase):
    def test_eslint_that_cannot_run_fails_instead_of_passing(self):
        import tempfile
        real = cc.ROOT
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "frontend").mkdir()
            cc.ROOT = Path(tmp)
            try:
                with self.assertRaises(RuntimeError):
                    cc.eslint_errors("frontend/src/a.ts", "const x = 1\n")
            finally:
                cc.ROOT = real


class RedirectTargetTest(unittest.TestCase):
    def test_fixed_targets_are_safe(self):
        for v in ('"/login"', "&frontend", "ctx.frontend", "crate::config::frontend_url()",
                  "crate::email::connect_return::pending_landing(&frontend, to_app, &grant_id),\n  ",
                  'format!("{}/login?error=email_exists", frontend_for_errors)',
                  'format!("{frontend}/{landing_path}#signup=true")'):
            with self.subTest(v=v):
                self.assertTrue(cc.safe_redirect_target(v))

    def test_request_input_is_not(self):
        for v in ("next", "redirect", 'format!("{frontend}{}", q.next)', 'format!("{}{}", frontend, path)',
                  'format!("{frontend}/{path}")', "query.redirect_uri.clone()"):
            with self.subTest(v=v):
                self.assertFalse(cc.safe_redirect_target(v))


if __name__ == "__main__":
    unittest.main()
