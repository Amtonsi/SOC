#!/bin/sh
set -eu
# The platform and Zabbix have independent non-superuser roles.
for account in soc zabbix; do
  pass="$(cat "/run/keys/$account")"
  case "$pass" in *[!a-zA-Z0-9_@%!-]*|'') echo "Invalid service secret" >&2; exit 2;; esac
  # Stdin keeps passwords out of command arguments.
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<SQL
SET log_statement = 'none';
CREATE ROLE $account LOGIN PASSWORD '$pass';
CREATE DATABASE $account OWNER $account;
REVOKE ALL ON DATABASE $account FROM PUBLIC;
GRANT CONNECT ON DATABASE $account TO $account;
SQL
done
