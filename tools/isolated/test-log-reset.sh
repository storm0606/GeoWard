#!/bin/bash
set -euo pipefail
[[ -f /.dockerenv && "${GEOWARD_LOG_RESET_TEST:-}" = 1 ]]
for i in {1..40}; do systemctl show -p SystemState >/dev/null 2>&1 && break; sleep .25; done
systemctl is-system-running --wait >/dev/null || true
for g in geoward-stats geoward-api-data; do groupadd -f "$g"; done
for u in geoward-ui geoward-log; do id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home "$u"; done
usermod -aG geoward-api-data,geoward-stats geoward-log
install -d -m2750 -o geoward-log -g geoward-api-data /var/lib/geoward-log
install -d -m2750 -o geoward-log -g geoward-stats /var/lib/geoward-stats
mkdir -p /var/lib/geoward /var/lib/geoward-access /etc/geoward /etc/geoward-panel /etc/geoward-web /var/lib/geoward-acme /var/lib/geoward-acme-webroot
install -m755 /work/geoward-amd64 /usr/local/bin/geoward
cp /work/units/* /etc/systemd/system/
systemctl daemon-reload
systemctl start geoward-control.socket geoward-ssh-probe.socket
# 不使用任何真实日志或政策。
runuser -u geoward-log -- geoward snapshot --api-readable --db /var/lib/geoward-log/events.db --out-dir /var/lib/geoward-stats
runuser -u geoward-log -- geoward web-snapshot --api-readable --db /var/lib/geoward-log/web.db --out-dir /var/lib/geoward-stats
log=/var/lib/geoward-log/fixture.log
old=$(date -u -d '2 minutes ago' +%Y-%m-%dT%H:%M:%SZ)
printf '{"time_iso8601":"%s","remote_addr":"192.0.2.1","request_method":"GET","request_uri":"/.env","status":404}\n' "$old" > "$log"
chown geoward-log:geoward-api-data "$log"; chmod 640 "$log"
runuser -u geoward-log -- geoward web-collect --api-readable --db /var/lib/geoward-log/web.db --source fixture --log "$log" --format nginx --from-start
db=/var/lib/geoward-log/events.db
wdb=/var/lib/geoward-log/web.db
runuser -u geoward-log -- sqlite3 "$db" "INSERT INTO checkpoint VALUES(1,'fixture'); WITH RECURSIVE x(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM x WHERE n<80000) INSERT INTO totals SELECT (strftime('%s','now')/60*60)-60-(n%40000)*60,CASE WHEN n<=40000 THEN 'geo' ELSE 'block' END,1 FROM x; WITH RECURSIVE x(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM x WHERE n<20000) INSERT INTO detail(ts,src,dst,sport,iface,proto,port,reason) SELECT strftime('%s','now')-120,'192.0.2.1','192.0.2.2',10000,'eth0','TCP',22,'geo' FROM x;"
runuser -u geoward-log -- sqlite3 "$wdb" "WITH RECURSIVE x(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM x WHERE n<40000) INSERT OR REPLACE INTO web_total SELECT (strftime('%s','now')/60*60)-60-n*60,'enhanced','observed','',1 FROM x;"
raw=$(sha256sum "$log")
cursor=$(sqlite3 "$wdb" "select offset from web_cursor where source='fixture';")
control(){ runuser -u geoward-ui -- curl -sS --max-time 10 --unix-socket /run/geoward-control/control.sock -H 'Content-Type: application/json' -d "$1" http://localhost/v1/control; }
control '{"action":"logs-reset-status","params":{}}' > /tmp/reset-status.json
grep -q '"ok":true' /tmp/reset-status.json
grep -q '"available":true' /tmp/reset-status.json
grep -q '"state":"idle"' /tmp/reset-status.json
control '{"action":"logs-reset","params":{}}' | grep -q '"ok":false'
test "$(sqlite3 "$db" 'select count(*) from totals;')" = 80000
control '{"action":"logs-reset","params":{"confirm":"CLEAR_DETECTION_RECORDS"}}' | grep -q '"ok":true'
for i in {1..80};do
 status=$(control '{"action":"logs-reset-status","params":{}}')
 state=$(sed -n 's/.*"state":"\([^"]*\)".*/\1/p' <<<"$status")
 if [[ "$state" = complete ]];then break;fi
 if [[ "$state" = failed ]];then journalctl -u geoward-log-reset --no-pager -n 15;exit 1;fi
 sleep .25
done
test "$state" = complete
test "$(sqlite3 "$db" 'select count(*) from totals;')" = 0
test "$(sqlite3 "$db" 'select count(*) from detail;')" = 0
test "$(sqlite3 "$db" 'select cursor from checkpoint;')" = fixture
test "$(sqlite3 "$wdb" 'select count(*) from web_total;')" = 0
test "$(sqlite3 "$wdb" 'select count(*) from web_detail;')" = 0
test "$(sqlite3 "$wdb" 'select offset from web_cursor where source="fixture";')" = "$cursor"
test "$(sha256sum "$log")" = "$raw"
for day in 1 7 30; do
 [[ $(sqlite3 :memory: "select json_extract(readfile('/var/lib/geoward-stats/$day.json'),'$.sampled');") == 0 ]]
 [[ $(sqlite3 :memory: "select json_array_length(json_extract(readfile('/var/lib/geoward-stats/$day.json'),'$.recent'));") == 0 ]]
 [[ $(sqlite3 :memory: "select json_array_length(json_extract(readfile('/var/lib/geoward-stats/web-$day.json'),'$.totals'));") == 0 ]]
 [[ $(sqlite3 :memory: "select json_array_length(json_extract(readfile('/var/lib/geoward-stats/web-$day.json'),'$.details'));") == 0 ]]
 grep -q '"reset_at":' /var/lib/geoward-stats/$day.json
 grep -q '"reset_at":' /var/lib/geoward-stats/web-$day.json
done
systemctl show geoward-log-reset.service -p User -p MemoryMax -p Result -p ExecMainStatus -p MemoryPeak
echo "512 MiB isolated systemd: 80000 network buckets + 40000 Web buckets cleared, snapshots zero, cursors/raw retained, explicit authorization/status correct"
# 同一个真实 unit 能再次启动；oneshot 被回收后持久完成标记仍可读。
previous=$(cat /var/lib/geoward-log/reset.completed)
systemctl start geoward-log-reset.service
test "$(cat /var/lib/geoward-log/reset.completed)" != "$previous"
control '{"action":"logs-reset-status","params":{}}' | grep -q '"state":"complete"'
