#!/bin/sh
set -eu

LISTEN_ADDR="${LISTEN_ADDR:-127.0.0.1}"
LISTEN_PORT="${LISTEN_PORT:-6432}"
DB_HOST="${DB_HOST:-127.0.0.1}"
DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-}"
POOL_MODE="${POOL_MODE:-transaction}"
DEFAULT_POOL_SIZE="${DEFAULT_POOL_SIZE:-12}"
RESERVE_POOL_SIZE="${RESERVE_POOL_SIZE:-0}"
MAX_CLIENT_CONN="${MAX_CLIENT_CONN:-400}"
MAX_PREPARED_STATEMENTS="${MAX_PREPARED_STATEMENTS:-200}"
SERVER_CONNECT_TIMEOUT="${SERVER_CONNECT_TIMEOUT:-35}"
QUERY_WAIT_TIMEOUT="${QUERY_WAIT_TIMEOUT:-35}"

# Security invariant: passwordless IAM pass-through (`auth_type = any`) to local
# `alloydb-auth-proxy --auto-iam-authn` is ONLY permitted on pod loopback!
if [ "${LISTEN_ADDR}" != "127.0.0.1" ]; then
  echo "FATAL: golden-sidecars/pgbouncer refuses to start when LISTEN_ADDR (${LISTEN_ADDR}) != 127.0.0.1" >&2
  exit 1
fi

USER_CLAUSE=""
if [ -n "${DB_USER}" ]; then
  USER_CLAUSE=" user=${DB_USER}"
fi

cat > /tmp/pgbouncer.ini <<EOF
[databases]
* = host=${DB_HOST} port=${DB_PORT}${USER_CLAUSE}


[pgbouncer]
listen_addr = ${LISTEN_ADDR}
listen_port = ${LISTEN_PORT}
unix_socket_dir =
auth_type = any
pool_mode = ${POOL_MODE}
default_pool_size = ${DEFAULT_POOL_SIZE}
reserve_pool_size = ${RESERVE_POOL_SIZE}
max_client_conn = ${MAX_CLIENT_CONN}
max_prepared_statements = ${MAX_PREPARED_STATEMENTS}
server_connect_timeout = ${SERVER_CONNECT_TIMEOUT}
query_wait_timeout = ${QUERY_WAIT_TIMEOUT}
server_idle_timeout = 60
ignore_startup_parameters = extra_float_digits,options,search_path
log_connections = 0
log_disconnections = 0
EOF

# Cloud Run Gen2 startupProbes dial the container interface IP (not 127.0.0.1).
# Serve a shallow /startup HTTP health endpoint on :9091 while keeping :6432
# (`auth_type = any`) strictly bound to 127.0.0.1 loopback.
mkdir -p /tmp/pgb_health
printf 'ok\n' > /tmp/pgb_health/startup
httpd -p 0.0.0.0:9091 -h /tmp/pgb_health

exec pgbouncer /tmp/pgbouncer.ini

