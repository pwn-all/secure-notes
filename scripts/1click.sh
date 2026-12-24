#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"

DOMAIN="${1:-}"
EMAIL="${2:-}"

if [[ -z "${DOMAIN}" || -z "${EMAIL}" ]]; then
  echo "Usage: $0 <domain> <email>"
  exit 1
fi

if [[ ! "${DOMAIN}" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ || "${DOMAIN}" == *..* || ${#DOMAIN} -gt 253 ]]; then
  echo "Invalid certificate hostname."
  exit 1
fi
if [[ -L "${ENV_FILE}" ]]; then
  echo "Refusing to replace a symlink used as ENV_FILE."
  exit 1
fi

LETSENCRYPT_DIR="${LETSENCRYPT_DIR:-/etc/letsencrypt/live}"
CERT_PATH="${LETSENCRYPT_DIR}/${DOMAIN}/fullchain.pem"
KEY_PATH="${LETSENCRYPT_DIR}/${DOMAIN}/privkey.pem"

# Unexpired, for this domain, with its own key, and not a Let's Encrypt test certificate unless that is what was asked for.
usable_certificate() {
  local public
  openssl x509 -noout -checkend 0 -in "${CERT_PATH}" >/dev/null 2>&1 || return 1
  [[ "$(openssl x509 -noout -checkhost "${DOMAIN}" -in "${CERT_PATH}")" == *"does match"* ]] || return 1
  public="$(openssl pkey -pubout -in "${KEY_PATH}" 2>/dev/null)" || return 1
  [[ "$(openssl x509 -noout -pubkey -in "${CERT_PATH}")" == "$public" ]] || return 1
  [[ "${LETSENCRYPT_STAGING:-0}" == "1" || "$(openssl x509 -noout -issuer -in "${CERT_PATH}")" != *STAGING* ]]
}

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required but was not found in PATH."
  exit 1
fi

# ---------------------------------------------------------------------------
# Obtain certificate if there is no usable one
# ---------------------------------------------------------------------------
if usable_certificate; then
  echo "Certificate already exists:"
else
  # certbot always writes to <config dir>/live/<domain>.
  if [[ "${LETSENCRYPT_DIR}" != */live ]]; then
    echo "No usable certificate in ${LETSENCRYPT_DIR}/${DOMAIN}, and certbot can only create one in a directory named live."
    exit 1
  fi

  if ! command -v certbot >/dev/null 2>&1; then
    echo "certbot is required but was not found in PATH."
    exit 1
  fi

  if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root (or via sudo) to bind :80 and write ${LETSENCRYPT_DIR%/live}."
    exit 1
  fi

  cmd=(
    certbot certonly
    --standalone
    --preferred-challenges http
    --non-interactive
    --agree-tos
    --keep-until-expiring
    --config-dir "${LETSENCRYPT_DIR%/live}"
    --cert-name "${DOMAIN}"
    --email "${EMAIL}"
    -d "${DOMAIN}"
  )

  [[ "${LETSENCRYPT_STAGING:-0}" == "1" ]] && cmd+=(--staging)
  # certbot would keep an unexpired test certificate.
  [[ -e "${CERT_PATH}" ]] && cmd+=(--force-renewal)

  "${cmd[@]}"

  if ! usable_certificate; then
    echo "certbot finished without a usable certificate at ${CERT_PATH}; ${ENV_FILE} was not changed."
    exit 1
  fi
  echo "Certificate ready:"
fi
echo "  cert: ${CERT_PATH}"
echo "  key : ${KEY_PATH}"

# ---------------------------------------------------------------------------
# Write TLS paths into .env
# ---------------------------------------------------------------------------
if [[ ! -f "${ENV_FILE}" ]]; then
  cp "${REPO_ROOT}/.env.example" "${ENV_FILE}"
fi

# The server's reading of .env: spaces and "export" may surround a name, and its first line counts.
is_assignment() {
  [[ "$1" =~ ^[[:space:]]*(export[[:space:]]+)?"$2"[[:space:]]*= ]]
}

env_value() {
  local key="$1" line value
  while IFS= read -r line || [[ -n "$line" ]]; do
    is_assignment "$line" "$key" || continue
    value="${line#*=}"
    value="${value#"${value%%[![:space:]]*}"}"
    case "$value" in
      \"*) value="${value#\"}"; value="${value%%\"*}" ;;
      \'*) value="${value#\'}"; value="${value%%\'*}" ;;
      \#*) value="" ;;
      *) value="${value%%[[:space:]]*}" ;;
    esac
    printf '%s' "$value"
    return
  done < "${ENV_FILE}"
}

set_env_var() {
  local key="$1" val="$2" line found=0 temporary
  temporary="$(mktemp "${ENV_FILE}.XXXXXX")"
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$found" == 0 ]] && is_assignment "$line" "$key"; then
      printf '%s=%s\n' "$key" "$val"
      found=1
    else
      printf '%s\n' "$line"
    fi
  done < "${ENV_FILE}" > "$temporary"
  if [[ "$found" == 0 ]]; then printf '%s=%s\n' "$key" "$val" >> "$temporary"; fi
  chmod 600 "$temporary"
  mv "$temporary" "${ENV_FILE}"
}

set_env_var "TLS_CERT_PATH" "${CERT_PATH}"
set_env_var "TLS_KEY_PATH"  "${KEY_PATH}"
# Keep a public port the operator added to the same host.
public_host="$(env_value PUBLIC_HOST)"
[[ "${public_host,,}" =~ ^"${DOMAIN,,}":[0-9]+$ ]] || set_env_var "PUBLIC_HOST" "${DOMAIN}"

# Without a stored key every restart makes a new one, which returning browsers refuse.
stored_key="${SIGNING_KEY:-}$(env_value SIGNING_KEY)"
if [[ -z "${stored_key//[[:space:]]/}" ]]; then
  signing_key="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')" || signing_key=""
  if [[ ! "$signing_key" =~ ^[A-Za-z0-9_-]{43}$ ]]; then
    echo "Could not generate a signing key; set SIGNING_KEY in ${ENV_FILE} before starting the server."
    exit 1
  fi
  set_env_var "SIGNING_KEY" "$signing_key"
  echo "A new signing key was stored in ${ENV_FILE}. Back it up privately and never share it."
fi

echo ".env updated → ${ENV_FILE}"
if [[ "${EUID}" == 0 ]]; then
  echo "The .env file remains root-owned with mode 0600."
  echo "Configure a dedicated service to load it and read the TLS key; an ordinary user cannot use these files directly."
fi
echo "Configure certificate renewal and a successful TLS reload before exposing the service publicly."
