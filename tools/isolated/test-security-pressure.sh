#!/bin/bash
set -euo pipefail
trap "" PIPE
[[ -f /.dockerenv ]]
mkdir -p /tmp/gw-c; tar xzf /packages/geoward-0.1.12-dev-linux-amd64.tar.gz -C /tmp/gw-c
chmod 755 /tmp/gw-c
if [[ "${1:-web}" = waf ]]; then
 limit=77
 runuser -u nobody -- /tmp/gw-c/bin/geoward-waf --listen=127.0.0.1:18787 --upstream=http://127.0.0.1:18791 --mode=block --body-limit=1048576 --concurrency=4 >/tmp/geoward-lab.log 2>&1 &
else
 limit=45
 mkdir /tmp/gw-state
chown nobody:nogroup /tmp/gw-state
chmod 700 /tmp/gw-state
printf '%s' 'Long-Synthetic-Password-Only' | runuser -u nobody -- /tmp/gw-c/bin/geoward admin --file /tmp/gw-state/admin.json --action init --username fixture --password-stdin
runuser -u nobody -- /tmp/gw-c/bin/geoward entry --file /tmp/gw-state/entry --action init >/dev/null
runuser -u nobody -- /tmp/gw-c/bin/geoward serve --listen=127.0.0.1:18787 --draft=/tmp/gw-state/draft.json --admin-file=/tmp/gw-state/admin.json --entry-file=/tmp/gw-state/entry >/tmp/geoward-lab.log 2>&1 &
fi
runner=$!
cleanup(){ kill "$runner" 2>/dev/null || true; wait "$runner" 2>/dev/null || true; }
trap cleanup EXIT
for i in {1..40}; do if (exec 3<>/dev/tcp/127.0.0.1/18787) 2>/dev/null; then break;fi;sleep .1;done
pid=$(cat /proc/"$runner"/task/"$runner"/children); pid=${pid%% *}
[[ "$pid" =~ ^[0-9]+$ ]]
# 本隔离容器保持96个极小慢连接，仅验证上限，不向外网发送任何请求。
fds=()
for i in {1..96}; do
 if { exec {fd}<>/dev/tcp/127.0.0.1/18787; } 2>/dev/null; then
  fds+=("$fd")
  printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Fixture: ' >&"$fd" 2>/dev/null || true
 fi
done
sleep .25
count=$(ls /proc/"$pid"/fd | wc -l)
printf 'held client sockets=%s, server descriptors=%s\n' "${#fds[@]}" "$count"
cat /sys/fs/cgroup/memory.events
for fd in "${fds[@]}"; do eval "exec $fd>&-";done
[[ "$count" -le "$limit" ]] || { echo 'FAIL: server has no bounded accepted connection limit'; exit 1; }
