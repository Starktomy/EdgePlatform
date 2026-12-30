#!/usr/bin/env bash
# One-time database setup for the MariaDB container managed by 1Panel.
set -euo pipefail
dir=$(dirname -- "$0")
[[ ! -L $dir && -d $dir ]] || { echo "Invalid working directory." >&2; exit 1; }
cd -- "$dir"
[[ $(stat -c '%u:%a' .) == 0:700 ]] || { echo "Working directory must be root-owned and mode 0700." >&2; exit 1; }
[[ $# == 1 && $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || {
  echo "Usage: bash init-db.sh MARIADB_CONTAINER" >&2; exit 2;
}
[[ -s state/create-db.sql && ! -L state/create-db.sql ]] || {
  echo "No pending database initialization. Check prepare.py output." >&2; exit 1;
}
if [[ -f state/db-target.json ]]; then
  target_network=$(sed -n 's/.*"network"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' state/db-target.json)
  target_host=$(sed -n 's/.*"host"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' state/db-target.json | tr '[:upper:]' '[:lower:]')
  [[ -n $target_network && -n $target_host ]] || { echo "Invalid state/db-target.json." >&2; exit 1; }
  net_info=$(docker inspect --type container --format '{{range $net, $info := .NetworkSettings.Networks}}{{$net}}|{{$info.IPAddress}}|{{$info.GlobalIPv6Address}}|{{range $info.Aliases}}{{.}},{{end}}|{{range $info.DNSNames}}{{.}},{{end}}{{println}}{{end}}' "$1")
  line=$(printf '%s\n' "$net_info" | awk -F'|' -v net="$target_network" '$1 == net { print; exit }')
  [[ -n $line ]] || { echo "The container is not on EDGE_DB_NETWORK." >&2; exit 1; }
  matched=0
  for candidate in "$1" $(printf '%s\n' "$line" | tr '|,' '  '); do
    [[ -n $candidate && ${candidate,,} == "$target_host" ]] && matched=1 && break
  done
  (( matched == 1 )) || {
    echo "EDGE_DB_HOST does not identify this container. Verify the target and apply the SQL on the database host." >&2; exit 1;
  }
else
  source_dir=$(docker inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/run/mysqld"}}{{.Source}}{{end}}{{end}}' "$1")
  [[ -S db-socket/mysqld.sock && -n $source_dir && $source_dir -ef db-socket ]] || {
    echo "This container does not share the expected socket directory." >&2; exit 1;
  }
fi
docker exec -i "$1" sh -ec '
  umask 077
  cfg=$(mktemp /tmp/edge-init-db.XXXXXX)
  trap '\''rm -f -- "$cfg"'\'' EXIT INT TERM HUP
  if [ -n "${MARIADB_ROOT_PASSWORD_FILE:-}" ]; then
    pw=$(cat "$MARIADB_ROOT_PASSWORD_FILE")
  else
    pw=${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:?Missing MariaDB root password. Use the 1Panel database client instead.}}
  fi
  escaped=$(printf "%s" "$pw" | sed '\''s/\\/\\\\/g; s/"/\\"/g'\'')
  printf "[client]\npassword=\"%s\"\n" "$escaped" > "$cfg"
  mariadb --defaults-file="$cfg" --protocol=socket --socket=/run/mysqld/mysqld.sock -uroot --skip-print-query-on-error
' < state/create-db.sql
rm -- state/create-db.sql
echo "Created the configured database and separate service and migration accounts."
