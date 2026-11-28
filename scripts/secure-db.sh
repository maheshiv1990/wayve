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
#   sudo scripts/secure-db.sh fix-ownership  # after a hand migration: objects -> wayve_backend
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
}

case "${1:-}" in
  apply) cmd_apply ;;
  rollback-hba) rollback_hba ;;
  rollback) cmd_rollback ;;
  status) cmd_status ;;
  fix-ownership) su_psql < "$MIGRATION" >/dev/null && echo "app objects belong to $APP_ROLE" ;;
  psql) shift; PGPASSWORD="$(su_password)" exec docker exec -it -e PGPASSWORD "$PG" psql -U "$SU" -d "$DB" "$@" ;;
  pg_dump) shift; PGPASSWORD="$(su_password)" exec docker exec -i -e PGPASSWORD "$PG" pg_dump -U "$SU" -d "$DB" "$@" ;;
  *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
