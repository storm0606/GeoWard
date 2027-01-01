#!/bin/bash
# 仅本机回环预览，密码哈希保存在私有目录，禁止应用任何内核规则。
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mkdir -p .build/preview .build/preview/geo
if [ ! -f .build/preview/draft.json ]; then cp examples/policy.json .build/preview/draft.json; fi
test -x .build/geoward || go build -trimpath -o .build/geoward ./cmd/geoward
password=$(.build/geoward admin --file .build/preview/admin.json --action init)
if [ -n "$password" ]; then printf "初始管理员账号：admin\n初始管理员密码：%s\n" "$password"; unset password; fi
entry=$(.build/geoward entry --file .build/preview/entry --action init)
args=(serve --entry-file .build/preview/entry --listen 127.0.0.1:8787 --draft .build/preview/draft.json --admin-file .build/preview/admin.json --geo-dir .build/preview/geo)
if [ -f .build/data/ipv4_source.txt ] && [ -f .build/data/ipv6_source.txt ]; then
 args+=(--geo-source .build/data/ipv4_source.txt --geo-source6 .build/data/ipv6_source.txt --geo-format ip2region)
fi
if [ "${1:-}" = "--demo" ]; then
 args+=(--stats-dir "$(bash tools/demo-web-stats.sh)")
fi
printf '本地安全入口：http://127.0.0.1:8787/%s/\n' "$entry"
printf '管理员：%s\n' "$(.build/geoward admin --file .build/preview/admin.json --action username)"
exec .build/geoward "${args[@]}"
