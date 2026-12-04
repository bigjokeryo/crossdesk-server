#!/bin/bash
set -e

# environment variables for crossdesk-server
CROSSDESK_SERVER_PORT=${CROSSDESK_SERVER_PORT:-9090}
# Optional admin dashboard environment variables:
#   ADMIN_USERNAME and ADMIN_PASSWORD
# If both are set, crossdesk-server enables /admin on the HTTPS port. The
# values are inherited by the server process below.
# Optional server-wide connection authorization code:
#   CROSSDESK_AUTH_CODE_ENABLED (1/true/on) and CROSSDESK_AUTH_CODE
# Both are inherited by the server process; enabling with an empty/invalid
# code aborts startup. Clients must send a matching "server_auth_code" field.
# Optional TLS material by path:
#   CROSSDESK_TLS_CERT_PATH and CROSSDESK_TLS_KEY_PATH
# When set, the server serves exactly those files and the self-signed fallback
# below only fills them in if they are absent. Leave them unset to keep the
# historical /var/lib/crossdesk/certs/api.crossdesk.cn_* names.
# Optional slide captcha sidecar:
#   CROSSDESK_CAPTCHA_ADDR (host:port, empty disables the gate)

is_uint() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

# check environment variables
if [ -z "$EXTERNAL_IP" ]; then
  echo "Error: EXTERNAL_IP must be set."
  echo "Set EXTERNAL_IP in .env before starting the Compose stack."
  exit 1
fi

for port_name in CROSSDESK_SERVER_PORT; do
  port_value="${!port_name}"
  if ! is_uint "$port_value" || [ "$port_value" -lt 1 ] || [ "$port_value" -gt 65535 ]; then
    echo "Error: $port_name must be an integer between 1 and 65535."
    exit 1
  fi
done

# check and generate certificates if needed
CERT_DIR="/var/lib/crossdesk/certs"
DB_DIR="/var/lib/crossdesk/db"
LOG_DIR="/var/log/crossdesk"
CROSSDESK_TLS_CERT_PATH=${CROSSDESK_TLS_CERT_PATH:-"$CERT_DIR/api.crossdesk.cn_bundle.crt"}
CROSSDESK_TLS_KEY_PATH=${CROSSDESK_TLS_KEY_PATH:-"$CERT_DIR/api.crossdesk.cn.key"}
CERT_KEY="$CROSSDESK_TLS_KEY_PATH"
CERT_BUNDLE="$CROSSDESK_TLS_CERT_PATH"
CERT_ROOT="$CERT_DIR/api.crossdesk.cn_root.crt"

mkdir -p "$CERT_DIR" "$DB_DIR" "$LOG_DIR"
# Coturn drops to nobody:nogroup (65534:65534 in the pinned Debian image).
# Its daily files share the server's retention policy through this mount.
if [ -L "$LOG_DIR/coturn" ]; then
  echo "Error: Coturn log directory must not be a symbolic link."
  exit 1
fi
mkdir -p "$LOG_DIR/coturn"
chown 65534:65534 "$LOG_DIR/coturn"
chmod 750 "$LOG_DIR/coturn"

# A Lucky-managed directory is mounted read-only, so only attempt generation
# when the configured paths actually live outside it (i.e. the fallback case).
if [ ! -f "$CERT_KEY" ] || [ ! -f "$CERT_BUNDLE" ]; then
  GENERATE_DIR="$(dirname "$CERT_BUNDLE")"
  if [ ! -w "$GENERATE_DIR" ]; then
    echo "Error: TLS certificate or key missing under a read-only mount."
    echo "  cert: $CERT_BUNDLE"
    echo "  key:  $CERT_KEY"
    echo "Point CROSSDESK_TLS_CERT_PATH/CROSSDESK_TLS_KEY_PATH at the files the"
    echo "ACME client publishes, or leave them unset to self-generate."
    exit 1
  fi
  echo "Certificate files not found, generating certificates..."
  # generate_certs.sh writes the historical api.crossdesk.cn_* names, so only
  # use it when the configured bundle keeps that basename.
  bash /docker/generate_certs.sh "$EXTERNAL_IP" "$GENERATE_DIR"

  if [ ! -f "$CERT_KEY" ] || [ ! -f "$CERT_BUNDLE" ]; then
    if [ "$CERT_BUNDLE" = "$CERT_DIR/api.crossdesk.cn_bundle.crt" ] && \
       [ -f "$CERT_ROOT" ]; then
      :
    else
      echo "Error: Failed to generate certificate files"
      exit 1
    fi
  fi

  echo "Certificates generated successfully"
else
  echo "Certificate files found, skipping generation"
fi

# start crossdesk-server as main foreground process
echo "Starting crossdesk-server..."
echo "Server port: $CROSSDESK_SERVER_PORT"
echo "TLS certificate: $CERT_BUNDLE"
echo "TLS private key: $CERT_KEY"
echo "Captcha endpoint: ${CROSSDESK_CAPTCHA_ADDR:-disabled}"

exec ./crossdesk-server/crossdesk_server ${CROSSDESK_SERVER_PORT}
