#!/bin/bash
set -eu

: "${OIDC_CLIENT_SECRET:?OIDC_CLIENT_SECRET is required}"
: "${GLYPH_ADMIN_EMAIL:?GLYPH_ADMIN_EMAIL is required}"
: "${GLYPH_ADMIN_PASSWORD:?GLYPH_ADMIN_PASSWORD is required}"

shopt -u patsub_replacement 2>/dev/null || true
mkdir -p /opt/keycloak/data/import

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

content="$(< /opt/keycloak/conf/glyph-realm.template.json)"
oidc_escaped="$(json_escape "$OIDC_CLIENT_SECRET")"
email_escaped="$(json_escape "$GLYPH_ADMIN_EMAIL")"
pass_escaped="$(json_escape "$GLYPH_ADMIN_PASSWORD")"

content="${content//__OIDC_CLIENT_SECRET__/$oidc_escaped}"
content="${content//__GLYPH_ADMIN_EMAIL__/$email_escaped}"
content="${content//__GLYPH_ADMIN_PASSWORD__/$pass_escaped}"
printf '%s\n' "$content" > /opt/keycloak/data/import/glyph-realm.json

chmod 600 /opt/keycloak/data/import/glyph-realm.json
/opt/keycloak/bin/kc.sh start-dev --http-port=8080 --import-realm &
keycloak_pid=$!
trap 'kill "$keycloak_pid" 2>/dev/null || true; wait "$keycloak_pid" 2>/dev/null || true' INT TERM

for attempt in $(seq 1 240); do
  if ! kill -0 "$keycloak_pid" 2>/dev/null; then
    wait "$keycloak_pid"
    exit $?
  fi
  if (echo > /dev/tcp/127.0.0.1/9000) >/dev/null 2>&1; then
    rm -f /opt/keycloak/data/import/glyph-realm.json
    break
  fi
  sleep 1
done

wait "$keycloak_pid"
