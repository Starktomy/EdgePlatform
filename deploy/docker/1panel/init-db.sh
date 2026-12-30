#!/usr/bin/env bash
# One-time database setup for the MariaDB container managed by 1Panel.
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ $# == 1 && $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || {
  echo "Usage: bash init-db.sh MARIADB_CONTAINER" >&2; exit 2;
}
[[ -S db-socket/mysqld.sock && -s state/create-db.sql ]] || {
  echo "Check the database socket and the initial SQL from prepare.py." >&2; exit 1;
}
source_dir=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/run/mysqld"}}{{.Source}}{{end}}{{end}}' "$1")
[[ -n $source_dir && $source_dir -ef db-socket ]] || {
  echo "This container does not share the expected socket directory." >&2; exit 1;
}
docker exec -i "$1" sh -ec '
  if [ -n "$MARIADB_ROOT_PASSWORD_FILE" ]; then
    MYSQL_PWD=$(cat "$MARIADB_ROOT_PASSWORD_FILE")
  else
    MYSQL_PWD=${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:?Missing MariaDB root password. Use the 1Panel database client instead.}}
  fi
  export MYSQL_PWD
  exec mariadb --protocol=socket --socket=/run/mysqld/mysqld.sock -uroot --skip-print-query-on-error
' < state/create-db.sql
rm -- state/create-db.sql
echo "Created edgeplatform and its separate local service and migration accounts."
