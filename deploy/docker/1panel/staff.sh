#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 2 ]]; then
  echo "Usage: bash staff.sh ROLE EMAIL" >&2
  exit 2
fi
[[ -t 0 ]] || { echo "请在交互式终端运行，以隐藏输入密码。" >&2; exit 2; }
IFS= read -rsp "员工初始密码（至少 12 个字符，至多 72 个 UTF-8 字节）> " pass
printf '\n'
IFS= read -rsp "确认密码 > " check
printf '\n'
[[ -n $pass && $pass == "$check" ]] || { echo "密码为空或不一致" >&2; exit 2; }
printf '%s' "$pass" | docker exec -i edgeplatform-api /bin/sh -ec '
  umask 077
  file=$(mktemp /tmp/edge-staff.XXXXXX)
  trap '\''rm -f -- "$file"'\'' EXIT INT TERM HUP
  cat > "$file"
  edge-api create-staff --config /etc/edge-api/server.json --role "$1" --email "$2" --password-file "$file"
' sh "$1" "$2"
unset pass check
echo "员工账号已创建。"
if [[ $1 == superadmin ]]; then
  echo "如尚未设置邮件，在控制机执行下方命令并按提示打开管理站。"
  printf 'docker exec -it edgeplatform-api edge-api smtp-setup --config /etc/edge-api/server.json --email %q\n' "$2"
fi
