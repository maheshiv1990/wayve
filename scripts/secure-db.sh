#!/usr/bin/env bash
# scripts/secure-db.sh — passwords everywhere for production Postgres, and the
# backend on its own non-superuser login. Run ON THE PROD BOX, from the repo
# checkout, as root (it re-runs itself with sudo).
#
#   sudo scripts/secure-db.sh apply          # the whole cutover, checked step by step
#   sudo scripts/secure-db.sh status         # what is in force right now
#   sudo scripts/secure-db.sh rollback-hba   # seconds: back to the previous pg_hba.conf
#   sudo scripts/secure-db.sh rollback       # everything: hba, superuser login for the app
#   sudo scripts/secure-db.sh psql [args]    # psql as the superuser, password from the root file
#   sudo scripts/secure-db.sh pg_dump [args] | gzip > backup.sql.gz
#   sudo scripts/secure-db.sh fix-ownership  # after a hand migration: objects -> the schema owner
#   sudo scripts/secure-db.sh apply-roles    # split the app login: owner / migrator / API / workers
#   sudo scripts/secure-db.sh rollback-roles # undo apply-roles: wayve_backend owns and runs everything
#   sudo scripts/secure-db.sh add-admin <name>     # a super admin's own login, <name>_admin
#   sudo scripts/secure-db.sh remove-admin <name>
#
# What `apply` does, in an order that never locks the app out:
#   1. Creates /etc/hadal/db (root only) with a random password for the
#      superuser and one for `wayve_backend`, and backs up the current
#      pg_hba.conf and backend/.env.production there.
#   2. Applies infra/postgres/migrations/2026-11-app-login-role.sql:
#      `wayve_backend` (no superuser, owns the app objects, BYPASSRLS, member
#      of wayve_app) and CONNECT for named roles only.
#   3. Sets wayve_backend's password and checks it can log in over the docker
#      network and switch to wayve_app.
#   4. Points DATABASE_URL at wayve_backend, recreates the backend and both
#      email workers on their current images, reloads nginx, checks /api/health
#      and that every app connection is now wayve_backend.
#   5. Gives the superuser its new password.
#   6. Installs infra/postgres/pg_hba.prod.conf (checked by Postgres first) and
#      reloads Postgres: no restart, no dropped connections.
#   7. Checks: no password -> refused; superuser over the network -> refused;
#      wayve_backend on another database -> refused; the app still healthy.
#      A failed check puts the previous pg_hba.conf back.
#
# What `apply-roles` adds (infra/postgres/migrations/2026-12-role-split.sql):
#   - `wayve_owner` (no login) owns every app object; `wayve_migrator` runs the
#     boot schema checks as it (backend/.env.production.api, API container only);
#   - `wayve_backend` (API) and `wayve_worker` (the workers, via
#     backend/.env.production.worker) get rows only: no DDL, no TRUNCATE, no
#     grants;
#   - the superuser and every `<name>_admin` log every statement.
#   A super admin logs in over the socket with their own password and must run
#   `SET ROLE wayve_owner;` before they can read or change anything.
#
# Passwords are set as SCRAM-SHA-256 hashes computed here, so the plain text
# never reaches the pgaudit statement log, and they reach `docker exec` through
# the environment (`-e PGPASSWORD`), never the command line (`ps`).
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  exec sudo -E "$0" "$@"
fi

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PG="${PG_CONTAINER:-hadal_postgres_prod}"
APP_ROLE=wayve_backend
APP_CONTAINERS=(hadal_backend_prod hadal_email_body_worker_prod hadal_email_sync_worker_prod)
APP_SERVICES=(backend email_body_worker email_sync_worker)
SECRETS=/etc/hadal/db
SU_PW_FILE="$SECRETS/superuser.pw"
APP_PW_FILE="$SECRETS/app.pw"
HBA_BACKUP="$SECRETS/pg_hba.conf.pre-secure"
ENV_FILE="$REPO/backend/.env.production"
ENV_BACKUP="$SECRETS/backend.env.production.pre-secure"
HBA_SRC="$REPO/infra/postgres/pg_hba.prod.conf"
MIGRATION="$REPO/infra/postgres/migrations/2026-11-app-login-role.sql"
ROLE_MIGRATION="$REPO/infra/postgres/migrations/2026-12-role-split.sql"
GRANTS_MIGRATION="$REPO/infra/postgres/migrations/2026-12-table-grants.sql"
OWNER_ROLE=wayve_owner
WORKER_ROLE=wayve_worker
MIGRATOR_ROLE=wayve_migrator
WORKER_PW_FILE="$SECRETS/worker.pw"
MIGRATOR_PW_FILE="$SECRETS/migrator.pw"
API_ENV_FILE="$REPO/backend/.env.production.api"
WORKER_ENV_FILE="$REPO/backend/.env.production.worker"
HEALTH_URL="${HEALTH_URL:-https://hadalspace.com/api/health}"
COMPOSE=(docker compose -f "$REPO/infra/docker-compose.prod.yml" --env-file "$REPO/infra/.env.production")

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

docker ps --format '{{.Names}}' | grep -qx "$PG" || die "$PG is not running"
SU="$(docker exec "$PG" printenv POSTGRES_USER)"
DB="$(docker exec "$PG" printenv POSTGRES_DB)"

# The superuser's password, once set; empty while the socket is still `trust`.
su_password() { [ -s "$SU_PW_FILE" ] && cat "$SU_PW_FILE" || true; }

# psql as the superuser over the socket. Extra args go to psql.
su_psql() {
  PGPASSWORD="$(su_password)" docker exec -i -e PGPASSWORD "$PG" \
    psql -v ON_ERROR_STOP=1 -qAtX -U "$SU" -d "$DB" "$@"
}

# A SCRAM-SHA-256 verifier for the password on stdin, in Postgres' format.
scram() {
  python3 -c '
import base64, hashlib, hmac, os, sys
pw = sys.stdin.read().strip().encode()
salt, it = os.urandom(16), 4096
salted = hashlib.pbkdf2_hmac("sha256", pw, salt, it)
client = hmac.new(salted, b"Client Key", "sha256").digest()
server = hmac.new(salted, b"Server Key", "sha256").digest()
b = lambda x: base64.b64encode(x).decode()
print(f"SCRAM-SHA-256${it}:{b(salt)}${b(hashlib.sha256(client).digest())}:{b(server)}")'
}

set_password() { # role, password file
  local verifier
  verifier="$(scram < "$2")"
  printf "ALTER ROLE %s PASSWORD '%s';\n" "$1" "$verifier" | su_psql
}

hba_path() { su_psql -c 'SHOW hba_file'; }
pg_ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$PG"; }

# Exit status of a psql login over the docker network as $1 to database $2.
tcp_login() { # role, db, password
  PGPASSWORD="$3" docker exec -e PGPASSWORD "$PG" \
    psql -qAtX "host=$(pg_ip) user=$1 dbname=$2 connect_timeout=5" -c 'SELECT 1' >/dev/null 2>&1
}

recreate_app() {
  say "Recreating ${APP_SERVICES[*]} on their current images"
  BACKEND_IMAGE="$(docker inspect -f '{{.Config.Image}}' hadal_backend_prod)"
  FRONTEND_IMAGE="$(docker inspect -f '{{.Config.Image}}' hadal_frontend_prod)"
  export BACKEND_IMAGE FRONTEND_IMAGE
  "${COMPOSE[@]}" up -d --no-deps --no-build --force-recreate "${APP_SERVICES[@]}"
  local s=""
  for _ in $(seq 1 60); do
    s="$(docker inspect -f '{{.State.Health.Status}}' hadal_backend_prod 2>/dev/null || true)"
    [ "$s" = healthy ] && break
    sleep 3
  done
  [ "$s" = healthy ] || die "backend did not become healthy ($s); see: docker logs hadal_backend_prod"
  # The edge keeps the old container IP until it reloads.
  docker exec hadal_nginx_prod nginx -s reload
  sleep 2
  curl -fsS "$HEALTH_URL" | grep -q '"ok"' || die "$HEALTH_URL is not ok"
  echo "backend healthy, $HEALTH_URL ok"
}

# Rewrites DATABASE_URL's user and password in place (keeps owner and mode).
set_database_url() { # role, password file
  ROLE="$1" PWFILE="$2" python3 - "$ENV_FILE" <<'PY'
import os, sys, urllib.parse
path = sys.argv[1]
pw = open(os.environ["PWFILE"]).read().strip()
lines = open(path).read().splitlines(keepends=True)
out, done = [], False
for line in lines:
    if line.startswith("DATABASE_URL=") and not done:
        u = urllib.parse.urlsplit(line.split("=", 1)[1].strip())
        host = u.hostname + (f":{u.port}" if u.port else "")
        netloc = f"{urllib.parse.quote(os.environ['ROLE'])}:{urllib.parse.quote(pw, safe='')}@{host}"
        line = "DATABASE_URL=" + urllib.parse.urlunsplit(
            (u.scheme, netloc, u.path, u.query, u.fragment)) + "\n"
        done = True
    out.append(line)
if not done:
    sys.exit("DATABASE_URL not found in " + path)
with open(path, "r+") as f:
    f.seek(0); f.write("".join(out)); f.truncate()
PY
}

app_clients() {
  su_psql -c "SELECT usename || ' x' || count(*) FROM pg_stat_activity
               WHERE backend_type = 'client backend' AND client_addr IS NOT NULL
               GROUP BY usename ORDER BY 1"
}

install_hba() { # file
  local path; path="$(hba_path)"
  docker cp "$1" "$PG:$path"
  docker exec "$PG" sh -c "chown postgres:postgres '$path' && chmod 600 '$path'"
  local errors
  errors="$(su_psql -c "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL")"
  [ "$errors" = 0 ] || { su_psql -c "SELECT line_number, error FROM pg_hba_file_rules WHERE error IS NOT NULL" >&2; return 1; }
  su_psql -c 'SELECT pg_reload_conf()' >/dev/null
  sleep 1
}

rollback_hba() {
  [ -s "$HBA_BACKUP" ] || die "no backup at $HBA_BACKUP"
  say "Restoring the previous pg_hba.conf"
  install_hba "$HBA_BACKUP" || die "the backup pg_hba.conf did not parse"
  echo "previous pg_hba.conf in force"
}

checks() {
  local ok=1
  say "Checks"
  if docker exec "$PG" psql -qAtX -U "$SU" -d "$DB" -c 'SELECT 1' </dev/null >/dev/null 2>&1; then
    echo "FAIL  socket login without a password still works"; ok=0
  else echo "ok    socket login without a password is refused"; fi
  if [ "$(su_psql -c 'SELECT 1')" = 1 ]; then echo "ok    superuser with its password works"
  else echo "FAIL  superuser with its password"; ok=0; fi
  if tcp_login "$SU" "$DB" "$(su_password)"; then
    echo "FAIL  superuser over the network still works"; ok=0
  else echo "ok    superuser over the network is refused"; fi
  if tcp_login "$APP_ROLE" "$DB" "$(cat "$APP_PW_FILE")"; then echo "ok    $APP_ROLE over the network works"
  else echo "FAIL  $APP_ROLE over the network"; ok=0; fi
  if tcp_login "$APP_ROLE" postgres "$(cat "$APP_PW_FILE")"; then
    echo "FAIL  $APP_ROLE can reach the postgres database"; ok=0
  else echo "ok    $APP_ROLE on any other database is refused"; fi
  if curl -fsS "$HEALTH_URL" | grep -q '"ok"'; then echo "ok    $HEALTH_URL"
  else echo "FAIL  $HEALTH_URL"; ok=0; fi
  echo "app connections: $(app_clients | tr '\n' ' ')"
  [ "$ok" = 1 ]
}

cmd_apply() {
  [ -f "$HBA_SRC" ] && [ -f "$MIGRATION" ] || die "run from an up-to-date checkout (missing $HBA_SRC or $MIGRATION)"

  say "1. Secrets and backups in $SECRETS (root only)"
  install -d -m 700 -o root -g root "$SECRETS"
  umask 077
  [ -s "$SU_PW_FILE" ] || openssl rand -hex 32 > "$SU_PW_FILE.new"
  [ -s "$APP_PW_FILE" ] || openssl rand -hex 32 > "$APP_PW_FILE"
  [ -s "$HBA_BACKUP" ] || docker exec "$PG" cat "$(hba_path)" > "$HBA_BACKUP"
  [ -s "$ENV_BACKUP" ] || cp -p "$ENV_FILE" "$ENV_BACKUP"
  chmod 600 "$SECRETS"/*
  ls -l "$SECRETS"

  say "2. Migration: $APP_ROLE, ownership, CONNECT"
  su_psql < "$MIGRATION" >/dev/null
  # After apply-roles the owner is wayve_owner: don't hand the schema back.
  if roles_split; then su_psql < "$ROLE_MIGRATION" >/dev/null; fi
  su_psql -c "SELECT 'role ' || rolname || ' super=' || rolsuper || ' bypassrls=' || rolbypassrls
                FROM pg_roles WHERE rolname = '$APP_ROLE'"
  su_psql -c "SELECT 'not yet $APP_ROLE: ' || count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m') AND pg_get_userbyid(c.relowner) <> '$APP_ROLE'"

  say "3. $APP_ROLE password and login"
  set_password "$APP_ROLE" "$APP_PW_FILE"
  PGPASSWORD="$(cat "$APP_PW_FILE")" docker exec -e PGPASSWORD "$PG" psql -v ON_ERROR_STOP=1 -qAtX \
    "host=$(pg_ip) user=$APP_ROLE dbname=$DB connect_timeout=5" \
    -c "SELECT 'logged in as ' || current_user" \
    -c "BEGIN" -c "SET LOCAL ROLE wayve_app" -c "SELECT 'switched to ' || current_user" -c "ROLLBACK" \
    || die "$APP_ROLE cannot log in or switch to wayve_app; nothing else changed"

  say "4. The app on $APP_ROLE"
  set_database_url "$APP_ROLE" "$APP_PW_FILE"
  recreate_app
  sleep 5
  echo "app connections: $(app_clients | tr '\n' ' ')"
  app_clients | grep -v "^$APP_ROLE " | grep -q . \
    && echo "note: other network clients above are not the app containers just recreated"

  say "5. Superuser password"
  if [ -s "$SU_PW_FILE.new" ]; then
    set_password "$SU" "$SU_PW_FILE.new"
    mv "$SU_PW_FILE.new" "$SU_PW_FILE"
  fi
  echo "superuser password is in $SU_PW_FILE"

  say "6. pg_hba.conf: passwords everywhere, $APP_ROLE only over the network"
  install_hba "$HBA_SRC" || { rollback_hba; die "pg_hba.prod.conf did not parse; previous file restored"; }
  su_psql -c "SELECT line_number || ' ' || type || ' ' || array_to_string(database, ',') || ' ' ||
                     array_to_string(user_name, ',') || ' ' || coalesce(address, '') || ' ' || auth_method
                FROM pg_hba_file_rules ORDER BY line_number"

  if checks; then
    say "Done. Rollback: sudo scripts/secure-db.sh rollback-hba (auth only) or rollback (everything)."
  else
    rollback_hba
    die "a check failed; the previous pg_hba.conf is back (the app stays on $APP_ROLE)"
  fi
}

cmd_rollback() {
  [ -s "$ENV_BACKUP" ] || die "no backup at $ENV_BACKUP"
  rollback_hba
  say "Superuser back to its previous password, app back on the superuser"
  local old
  old="$(python3 -c '
import sys, urllib.parse
for line in open(sys.argv[1]):
    if line.startswith("DATABASE_URL="):
        print(urllib.parse.unquote(urllib.parse.urlsplit(line.split("=", 1)[1].strip()).password or "")); break
' "$ENV_BACKUP")"
  [ -n "$old" ] || die "no password in $ENV_BACKUP"
  local tmp; tmp="$(mktemp)"; printf '%s' "$old" > "$tmp"
  set_password "$SU" "$tmp"; rm -f "$tmp"
  cp -p "$ENV_BACKUP" "$ENV_FILE"
  su_psql -c "GRANT CONNECT, TEMPORARY ON DATABASE \"$DB\" TO PUBLIC" \
          -c "GRANT CONNECT, TEMPORARY ON DATABASE postgres TO PUBLIC"
  recreate_app
  # The superuser password file no longer matches; keep it aside for the record.
  [ -s "$SU_PW_FILE" ] && mv "$SU_PW_FILE" "$SU_PW_FILE.rolled-back"
  say "Rolled back. $APP_ROLE still exists and owns the app objects (harmless; the superuser keeps every right)."
}

cmd_status() {
  echo "pg_hba rules:"
  su_psql -c "SELECT '  ' || line_number || ' ' || type || ' ' || array_to_string(database, ',') || ' ' ||
                     array_to_string(user_name, ',') || ' ' || coalesce(address, '') || ' ' || auth_method
                FROM pg_hba_file_rules ORDER BY line_number"
  echo "roles:"
  su_psql -c "SELECT '  ' || rolname || ' super=' || rolsuper || ' bypassrls=' || rolbypassrls || ' login=' || rolcanlogin
                FROM pg_roles WHERE rolname NOT LIKE 'pg\_%' ORDER BY 1"
  echo "app database CONNECT: $(su_psql -c "SELECT datacl FROM pg_database WHERE datname = current_database()")"
  echo "app connections: $(app_clients | tr '\n' ' ')"
  echo "DATABASE_URL user: $(grep -m1 '^DATABASE_URL=' "$ENV_FILE" | sed -E 's#^[^/]*//([^:@]*).*#\1#')"
  for f in "$API_ENV_FILE" "$WORKER_ENV_FILE"; do
    if [ -s "$f" ]; then echo "$(basename "$f"): $(grep -m1 -o '^[A-Z_]*=[a-z]*://[^:@]*' "$f")"
    else echo "$(basename "$f"): absent"; fi
  done
}

# --- Role split (apply-roles) -------------------------------------------------

roles_split() { [ "$(su_psql -c "SELECT 1 FROM pg_roles WHERE rolname = '$OWNER_ROLE'")" = 1 ]; }

fix_ownership() {
  if roles_split; then
    su_psql < "$ROLE_MIGRATION" >/dev/null && echo "app objects belong to $OWNER_ROLE"
    # Re-apply the per-table grants, so new tables get only what that file grants.
    if [ -f "$GRANTS_MIGRATION" ]; then
      su_psql < "$GRANTS_MIGRATION" >/dev/null && echo "per-table grants re-applied"
    fi
  else
    su_psql < "$MIGRATION" >/dev/null && echo "app objects belong to $APP_ROLE"
  fi
}

# psql over the docker network as $1, password from file $2, SQL on stdin.
tcp_sql() { # role, password file
  PGPASSWORD="$(cat "$2")" docker exec -i -e PGPASSWORD "$PG" psql -v ON_ERROR_STOP=1 -qAtX \
    "host=$(pg_ip) user=$1 dbname=$DB connect_timeout=5"
}

# Writes backend/.env.production.api (the migrate URL, API container only) and
# backend/.env.production.worker (the workers' DATABASE_URL), on DATABASE_URL's
# host and database, with backend/.env.production's owner and mode 600.
write_role_env_files() {
  ENV_SRC="$ENV_FILE" API_OUT="$API_ENV_FILE" WORKER_OUT="$WORKER_ENV_FILE" \
  MROLE="$MIGRATOR_ROLE" MPW="$MIGRATOR_PW_FILE" WROLE="$WORKER_ROLE" WPW="$WORKER_PW_FILE" \
  python3 -c '
import os, urllib.parse
e = os.environ
url = next(l.split("=", 1)[1].strip() for l in open(e["ENV_SRC"]) if l.startswith("DATABASE_URL="))
u = urllib.parse.urlsplit(url)
host = u.hostname + (f":{u.port}" if u.port else "")
def make(role, pwfile):
    pw = open(pwfile).read().strip()
    netloc = f"{urllib.parse.quote(role)}:{urllib.parse.quote(pw, safe=str())}@{host}"
    return urllib.parse.urlunsplit((u.scheme, netloc, u.path, u.query, u.fragment))
st = os.stat(e["ENV_SRC"])
for path, line in ((e["API_OUT"], "DATABASE_MIGRATE_URL=" + make(e["MROLE"], e["MPW"])),
                   (e["WORKER_OUT"], "DATABASE_URL=" + make(e["WROLE"], e["WPW"]))):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("# Written by scripts/secure-db.sh apply-roles; do not edit.\n" + line + "\n")
    os.chown(path, st.st_uid, st.st_gid)
    os.chmod(path, 0o600)
'
}

# Exit status of SQL (stdin) run over the network as $1 with password file $2.
tcp_ok() { tcp_sql "$1" "$2" >/dev/null 2>&1; }

role_checks() {
  local ok=1 out
  say "Role checks"
  checks || ok=0
  if printf 'BEGIN; CREATE TABLE _secure_db_probe (); ROLLBACK;\n' | tcp_ok "$APP_ROLE" "$APP_PW_FILE"; then
    echo "FAIL  $APP_ROLE can create tables"; ok=0
  else echo "ok    $APP_ROLE can't create tables"; fi
  if printf 'BEGIN; TRUNCATE audit_logs; ROLLBACK;\n' | tcp_ok "$APP_ROLE" "$APP_PW_FILE"; then
    echo "FAIL  $APP_ROLE can truncate audit_logs"; ok=0
  else echo "ok    $APP_ROLE can't truncate tables"; fi
  if printf 'BEGIN; CREATE TABLE _secure_db_probe (); ROLLBACK;\n' | tcp_ok "$WORKER_ROLE" "$WORKER_PW_FILE"; then
    echo "FAIL  $WORKER_ROLE can create tables"; ok=0
  else echo "ok    $WORKER_ROLE can't create tables"; fi
  out="$(printf "BEGIN; CREATE TABLE _secure_db_probe (); SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = '_secure_db_probe'; ROLLBACK;\n" \
    | tcp_sql "$MIGRATOR_ROLE" "$MIGRATOR_PW_FILE" 2>&1 || true)"
  if [ "$out" = "$OWNER_ROLE" ]; then echo "ok    $MIGRATOR_ROLE creates objects owned by $OWNER_ROLE"
  else echo "FAIL  $MIGRATOR_ROLE: $out"; ok=0; fi
  out="$(su_psql -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                      WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
                        AND pg_get_userbyid(c.relowner) <> '$OWNER_ROLE'
                        AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                                         AND d.objid = c.oid AND d.deptype = 'e')")"
  if [ "$out" = 0 ]; then echo "ok    every app table and sequence belongs to $OWNER_ROLE"
  else echo "FAIL  $out app objects not owned by $OWNER_ROLE"; ok=0; fi
  out="$(app_clients | tr '\n' ' ')"
  case "$out" in
    *"$APP_ROLE "*"$WORKER_ROLE "*) echo "ok    app connections: $out" ;;
    *) echo "FAIL  expected $APP_ROLE and $WORKER_ROLE connections, got: $out"; ok=0 ;;
  esac
  out="$(docker logs --since 10m hadal_backend_prod 2>&1 | grep -c 'schema compatibility check failed' || true)"
  if [ "$out" = 0 ]; then echo "ok    backend schema checks ran clean"
  else echo "FAIL  $out backend schema checks failed (docker logs hadal_backend_prod)"; ok=0; fi
  [ "$ok" = 1 ]
}

cmd_apply_roles() {
  [ -f "$ROLE_MIGRATION" ] && [ -f "$HBA_SRC" ] || die "run from an up-to-date checkout (missing $ROLE_MIGRATION)"
  [ -s "$APP_PW_FILE" ] && [ -s "$SU_PW_FILE" ] || die "run 'secure-db.sh apply' first"
  grep -q "^DATABASE_URL=postgres[a-z]*://$APP_ROLE:" "$ENV_FILE" || die "DATABASE_URL is not $APP_ROLE; run 'secure-db.sh apply' first"

  say "1. Passwords for $WORKER_ROLE and $MIGRATOR_ROLE in $SECRETS"
  umask 077
  [ -s "$WORKER_PW_FILE" ] || openssl rand -hex 32 > "$WORKER_PW_FILE"
  [ -s "$MIGRATOR_PW_FILE" ] || openssl rand -hex 32 > "$MIGRATOR_PW_FILE"
  chmod 600 "$SECRETS"/*

  say "2. Migration: roles, ownership to $OWNER_ROLE, row-only grants"
  su_psql < "$ROLE_MIGRATION" >/dev/null
  set_password "$WORKER_ROLE" "$WORKER_PW_FILE"
  set_password "$MIGRATOR_ROLE" "$MIGRATOR_PW_FILE"
  su_psql -c "SELECT '  ' || rolname || ' super=' || rolsuper || ' bypassrls=' || rolbypassrls || ' login=' || rolcanlogin
                FROM pg_roles WHERE rolname IN ('$OWNER_ROLE', '$MIGRATOR_ROLE', '$APP_ROLE', '$WORKER_ROLE') ORDER BY 1"

  say "3. pg_hba.conf: $WORKER_ROLE and $MIGRATOR_ROLE over the network"
  install_hba "$HBA_SRC" || die "pg_hba.prod.conf did not parse; the app is unchanged"
  echo "SELECT 1;" | tcp_ok "$WORKER_ROLE" "$WORKER_PW_FILE" || die "$WORKER_ROLE cannot log in; the app is unchanged"
  [ "$(echo "SELECT current_user;" | tcp_sql "$MIGRATOR_ROLE" "$MIGRATOR_PW_FILE")" = "$OWNER_ROLE" ] \
    || die "$MIGRATOR_ROLE does not act as $OWNER_ROLE; the app is unchanged"

  say "4. backend/.env.production.api and .worker"
  write_role_env_files
  ls -l "$API_ENV_FILE" "$WORKER_ENV_FILE"

  say "5. The app on its own logins"
  recreate_app
  sleep 5

  if role_checks; then
    say "Done. Undo: sudo scripts/secure-db.sh rollback-roles"
  else
    die "a check failed; the app is still up. Undo with: sudo scripts/secure-db.sh rollback-roles"
  fi
}

cmd_rollback_roles() {
  roles_split || die "$OWNER_ROLE does not exist; nothing to roll back"
  say "Ownership back to $APP_ROLE, the app back on one login"
  su_psql <<SQL
REASSIGN OWNED BY $OWNER_ROLE TO $APP_ROLE;
GRANT USAGE, CREATE ON SCHEMA public TO $APP_ROLE;
SQL
  local f
  for f in "$API_ENV_FILE" "$WORKER_ENV_FILE"; do
    if [ -e "$f" ]; then mv "$f" "$f.rolled-back"; fi
  done
  recreate_app
  say "Rolled back. The roles still exist, unused; apply-roles redoes the split."
}

# <name> -> <name>_admin; only lower-case letters and digits, so it is safe in SQL.
admin_role() {
  [[ "${1:-}" =~ ^[a-z][a-z0-9]{1,30}$ ]] || die "usage: add-admin|remove-admin <name> (lower-case letters and digits)"
  printf '%s_admin' "$1"
}

cmd_add_admin() {
  local role tmp
  role="$(admin_role "$1")"
  roles_split || die "run 'secure-db.sh apply-roles' first"
  su_psql <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$role') THEN
    CREATE ROLE $role LOGIN;
  END IF;
END \$\$;
ALTER ROLE $role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT
  CONNECTION LIMIT 3;
GRANT $OWNER_ROLE TO $role;
GRANT CONNECT ON DATABASE "$DB" TO $role;
ALTER ROLE $role SET pgaudit.log = 'all';
SQL
  tmp="$(mktemp)"
  openssl rand -base64 32 | tr -d '\n/+=' > "$tmp"
  set_password "$role" "$tmp"
  say "$role is ready"
  echo "Password (shown once, not stored; hand it to the person directly):"
  echo "  $(cat "$tmp")"
  rm -f "$tmp"
  cat <<EOF
They connect on the box, over the socket only:
  docker exec -it $PG psql -U $role -d $DB
and run  SET ROLE $OWNER_ROLE;  before they can read or change anything.
Every statement they run is logged (pgaudit, db_server_logs).
EOF
}

cmd_remove_admin() {
  local role
  role="$(admin_role "$1")"
  su_psql <<SQL
REASSIGN OWNED BY $role TO $OWNER_ROLE;
DROP OWNED BY $role;
DROP ROLE IF EXISTS $role;
SQL
  echo "$role removed"
}

case "${1:-}" in
  apply) cmd_apply ;;
  rollback-hba) rollback_hba ;;
  rollback) cmd_rollback ;;
  status) cmd_status ;;
  fix-ownership) fix_ownership ;;
  apply-roles) cmd_apply_roles ;;
  rollback-roles) cmd_rollback_roles ;;
  add-admin) shift; cmd_add_admin "${1:-}" ;;
  remove-admin) shift; cmd_remove_admin "${1:-}" ;;
  psql) shift
        tty=-i; [ -t 0 ] && tty=-it
        PGPASSWORD="$(su_password)" exec docker exec "$tty" -e PGPASSWORD "$PG" psql -U "$SU" -d "$DB" "$@" ;;
  pg_dump) shift; PGPASSWORD="$(su_password)" exec docker exec -i -e PGPASSWORD "$PG" pg_dump -U "$SU" -d "$DB" "$@" ;;
  *) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
