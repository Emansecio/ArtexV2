#!/usr/bin/env bash
# =============================================================================
# ARTEX admin password reset script
#
# The login username is fixed as ARTEX; the password is stored as a bcrypt hash in
# the auth.password_hash key of the settings table. The same transaction increments
# auth.password_version. This script uses pgcrypto to generate the bcrypt hash
# in-database, compatible with the backend (x/crypto/bcrypt). The running process
# reads that version only at startup, so ARTEX must be restarted after a reset.
#
# Connection info priority: args > --dsn/$ARTEX_PG_DSN > --config/$ARTEX_CONFIG/config.json database.*
#
# Usage examples:
#   ./reset-password.sh                          # auto-reads config.json/env, prompts for the new password
#   ./reset-password.sh -p 'New-Passphrase!'     # new password given directly (at least 12 characters)
#   ./reset-password.sh --dsn postgres://u:p@h:5432/artex
#   ./reset-password.sh -H 127.0.0.1 -P 5432 -U artex -W pass -d artex
#
# Security: new password via env var + psql \getenv (never in argv), auto-escaped
# with :'var' (anti-SQL-injection); DB password via PGPASSWORD, also not in argv.
# =============================================================================
set -euo pipefail

PASS_KEY="auth.password_hash"
VERSION_KEY="auth.password_version"
BCRYPT_COST=10

DSN=""
HOST="" PORT="" USER="" DBPASS="" DBNAME="" SSLMODE=""
CONFIG=""
NEWPASS=""
ASSUME_YES=0

die() { echo "error: $*" >&2; exit 1; }
info() { echo "· $*" >&2; }

usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# ---- Argument parsing -------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dsn)            DSN="${2:-}"; shift 2 ;;
    -H|--host)        HOST="${2:-}"; shift 2 ;;
    -P|--port)        PORT="${2:-}"; shift 2 ;;
    -U|--user)        USER="${2:-}"; shift 2 ;;
    -W|--db-password) DBPASS="${2:-}"; shift 2 ;;
    -d|--dbname)      DBNAME="${2:-}"; shift 2 ;;
    --sslmode)        SSLMODE="${2:-}"; shift 2 ;;
    --config)         CONFIG="${2:-}"; shift 2 ;;
    -p|--new-password) NEWPASS="${2:-}"; shift 2 ;;
    -y|--yes)         ASSUME_YES=1; shift ;;
    -h|--help)        usage ;;
    *) die "unknown argument: $1 (see -h for usage)" ;;
  esac
done

# ---- Read database.* from config.json (only when no explicit connection is given) -----
read_config_json() {
  local path="$1"
  [[ -f "$path" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$path" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1])).get("database", {})
except Exception:
    sys.exit(1)
if d.get("dsn"):
    print("DSN\t" + d["dsn"]); sys.exit(0)
for k in ("host","port","user","password","dbname","sslmode"):
    if d.get(k) is not None:
        print(k.upper() + "\t" + str(d[k]))
PY
  else
    local k v k_upper
    for k in dsn host port user password dbname sslmode; do
      v=$(grep -oE "\"$k\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+)" "$path" 2>/dev/null \
            | head -1 | sed -E "s/^\"$k\"[[:space:]]*:[[:space:]]*//; s/^\"//; s/\"$//") || true
      if [[ -n "$v" ]]; then
        k_upper=$(printf '%s' "$k" | tr '[:lower:]' '[:upper:]')
        printf '%s\t%s\n' "$k_upper" "$v"
      fi
    done
  fi
}

apply_config_fields() {
  local key val
  while IFS=$'\t' read -r key val; do
    [[ -z "$key" ]] && continue
    case "$key" in
      DSN)      [[ -z "$DSN" ]] && DSN="$val" ;;
      HOST)     [[ -z "$HOST" ]] && HOST="$val" ;;
      PORT)     [[ -z "$PORT" ]] && PORT="$val" ;;
      USER)     [[ -z "$USER" ]] && USER="$val" ;;
      PASSWORD) [[ -z "$DBPASS" ]] && DBPASS="$val" ;;
      DBNAME)   [[ -z "$DBNAME" ]] && DBNAME="$val" ;;
      SSLMODE)  [[ -z "$SSLMODE" ]] && SSLMODE="$val" ;;
    esac
  done
}

# ---- Collect the new password -------------------------------------------------
if [[ -z "$NEWPASS" ]]; then
  read -r -s -p "Enter new password (username is fixed as ARTEX): " NEWPASS; echo >&2
  [[ -n "$NEWPASS" ]] || die "password cannot be empty"
  read -r -s -p "Enter again to confirm: " NEWPASS2; echo >&2
  [[ "$NEWPASS" == "$NEWPASS2" ]] || die "the two entries do not match"
fi
[[ -n "$NEWPASS" ]] || die "password cannot be empty"
NEWPASS_CHARS=$(printf '%s' "$NEWPASS" | LC_ALL=C tr -d '\200-\277' | wc -c)
(( NEWPASS_CHARS >= 12 )) || die "password must be at least 12 characters"

export ARTEX_RESET_NEWPASS="$NEWPASS"

SQL=$(cat <<SQL
\\set ON_ERROR_STOP on
\\getenv newpw ARTEX_RESET_NEWPASS
CREATE EXTENSION IF NOT EXISTS pgcrypto;
BEGIN;
INSERT INTO settings(key, value)
VALUES ('$PASS_KEY', crypt(:'newpw', gen_salt('bf', $BCRYPT_COST)))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
INSERT INTO settings(key, value)
VALUES ('$VERSION_KEY', '1')
ON CONFLICT (key) DO UPDATE
SET value = (settings.value::bigint + 1)::text, updated_at = now();
COMMIT;
SQL
)

redact_dsn() {
  local raw="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$raw" <<'PY'
import re, sys, urllib.parse
dsn = sys.argv[1]
u = urllib.parse.urlsplit(dsn)
if u.scheme in ("postgres", "postgresql") and u.netloc:
    netloc = u.netloc
    if "@" in netloc:
        userinfo, hostpart = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, _ = userinfo.split(":", 1)
            netloc = f"{user}:****@{hostpart}"
    query = u.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [(k, "****" if k.lower() == "password" else v) for k, v in pairs]
        query = urllib.parse.urlencode(redacted_pairs)
    print(urllib.parse.urlunsplit((u.scheme, netloc, u.path, query, u.fragment)))
else:
    print(re.sub(r"(?i)\b(password)\s*=\s*(?:'[^']*'|\"[^\"]*\"|\S*)", r"\1=****", dsn))
PY
  else
    printf '%s\n' "$raw" | sed -E \
      -e 's#(postgres(ql)?://[^/@:]+):[^@]*@#\1:****@#g' \
      -e 's#([?&][Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]=)[^&]*#\1****#g' \
      -e "s#([[:space:]]|^)([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd][[:space:]]*=[[:space:]]*)('[^']*'|\"[^\"]*\"|[^[:space:]]*)#\\1\\2****#g"
  fi
}

# ---- Execute ------------------------------------------------------------------
if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
  [[ -n "${ARTEX_PG_DSN:-}" ]] && DSN="$ARTEX_PG_DSN"
fi
if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
  cfg="${CONFIG:-${ARTEX_CONFIG:-config.json}}"
  if [[ -f "$cfg" ]]; then
    info "reading database config from $cfg"
    apply_config_fields < <(read_config_json "$cfg")
  fi
fi

command -v psql >/dev/null 2>&1 || die "psql not found on this machine (install postgresql client tools first)"

declare -a PSQL_ARGS=()
if [[ -n "$DSN" ]]; then
  PSQL_ARGS=("$DSN")
  target="$(redact_dsn "$DSN")"
else
  [[ -n "$USER"   ]] || die "missing database user (-U) or a valid config.json/DSN"
  [[ -n "$DBNAME" ]] || die "missing database name (-d) or a valid config.json/DSN"
  HOST="${HOST:-127.0.0.1}"; PORT="${PORT:-5432}"; SSLMODE="${SSLMODE:-disable}"
  PSQL_ARGS=(-h "$HOST" -p "$PORT" -U "$USER" -d "$DBNAME")
  [[ -n "$SSLMODE" ]] && export PGSSLMODE="$SSLMODE"
  [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
  target="$USER@$HOST:$PORT/$DBNAME"
fi

info "target database: $target"
if [[ "$ASSUME_YES" -ne 1 ]]; then
  read -r -p "Reset the ARTEX password in this database? [y/N] " ans
  [[ "$ans" == "y" || "$ans" == "Y" ]] || die "cancelled"
fi

if ! printf '%s\n' "$SQL" | psql "${PSQL_ARGS[@]}" -v ON_ERROR_STOP=1 -q >/dev/null; then
  die "write failed. If it reports a pgcrypto permission/missing error, use a role allowed to create extensions, or run CREATE EXTENSION pgcrypto manually first."
fi

unset ARTEX_RESET_NEWPASS
echo "✓ ARTEX admin password has been reset. Restart ARTEX, then log in with username ARTEX and the new password. Sessions from before the restart stop working."
