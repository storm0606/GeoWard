#!/bin/bash
set -euo pipefail
umask 077
# 独立容器，不改变宿主或对外开放任何网络。
test -f /.dockerenv
# 等待实际 systemd 私有总线就绪，避免初始化时 tmpfiles 清理。
for i in {1..40}; do systemctl show -p SystemState >/dev/null 2>&1 && break; sleep .25; done
systemctl is-system-running --wait || true
mkdir -p /opt/geoward-package-fixture
new_package=/packages/geoward-0.1.12-dev-linux-amd64.tar.gz
initial_package=${GEOWARD_UPGRADE_FROM:-$new_package}
tar -xzf "$initial_package" -C /opt/geoward-package-fixture
cd /opt/geoward-package-fixture
nft add table inet unrelated_fixture
# 模拟已存在的 1Panel/代理服务：两者均独立于界卫。
systemd-run --unit=fixture-proxy /bin/sleep infinity >/dev/null
systemd-run --unit=fixture-panel /bin/sleep infinity >/dev/null
transcript=$(mktemp /tmp/geoward-transcript.XXXXXX)
coproc GW_PTY { script -qefc 'bash install.sh --with-waf' /dev/null; }
pty_pid=$GW_PTY_PID
exec {pty_out}<&"${GW_PTY[0]}" {pty_in}>&"${GW_PTY[1]}"
expect() {
 local needle="$1" ch buffer='' LC_ALL=C
 while IFS= read -r -N 1 -t 45 -u "$pty_out" ch; do
   buffer+="$ch"
   if [[ "$buffer" = *"$needle"* ]]; then printf '%s' "$buffer" >>"$transcript"; return 0; fi
 done
 printf '%s' "$buffer" >>"$transcript"; echo "未发现终端提示：$needle"; return 1
}
send(){ printf '%s\n' "$1" >&"$pty_in"; }
initial='Fixture-Only-Long-Password'
expect '管理员用户名'; send 'storm-lab'
expect '管理员密码'; send "$initial"
expect '再次输入密码'; send "$initial"
exec {pty_in}>&-
cat <&"$pty_out" >>"$transcript"
exec {pty_out}>&-
wait "$pty_pid"
key=$(tr -d '\r' <"$transcript" | sed -n 's/^本机业务接入 API Key（仅此次显示，请妥善保管）：//p')
[[ "$key" =~ ^[0-9a-f]{64}$ ]]
! grep -Fq "$initial" "$transcript"
rm -f "$transcript"
# 确认真实 systemd service 运行及不主动写入策略。
for u in geoward-web.service geoward-api.socket geoward-control.socket geoward-ssh-probe.socket geoward-collect.timer geoward-snapshot.timer geoward-panel-renew.timer; do systemctl is-active "$u"; done
nft list table inet unrelated_fixture >/dev/null
! nft list table inet geoward >/dev/null 2>&1
test "$(systemctl show -p MainPID --value geoward-web.service)" -gt 0
entry=$(cat /var/lib/geoward-ui/entry)
curl -fsS "http://127.0.0.1:8787/$entry/" >/tmp/login.html
grep -q '管理员登录' /tmp/login.html
base="http://127.0.0.1:8787/$entry"
curl -fsS -c /tmp/gw-cookie -H 'Origin: http://127.0.0.1:8787' -H 'X-GeoWard-Request: 1' -H 'Content-Type: application/json' --data '{"username":"storm-lab","password":"Fixture-Only-Long-Password"}' "$base/api/login" >/tmp/login.json
curl -fsS -b /tmp/gw-cookie -H 'X-GeoWard-Request: 1' "$base/api/interfaces" >/tmp/interfaces.json
grep -q 'eth0' /tmp/interfaces.json
curl -fsS -b /tmp/gw-cookie -H 'Origin: http://127.0.0.1:8787' -H 'X-GeoWard-Request: 1' -H 'Content-Type: application/json' --data '{"action":"status"}' "$base/api/control" >/tmp/control.json
grep -q '"ok":true' /tmp/control.json
# 真实独立 SSH helper socket 激活（容器中暂无外部 SSH 会话，预期列表为空）。
curl -fsS --unix-socket /run/geoward-control/control.sock -H 'Content-Type: application/json' --data '{"action":"ssh-peers"}' http://localhost/v1/control >/tmp/ssh-peers.json
grep -q '"ips":\[\]' /tmp/ssh-peers.json
# 连续触发真实 socket 实例、回滚 timer；验证没有间歇启动失败。
for i in {1..5}; do
 curl -fsS --unix-socket /run/geoward-control/control.sock -H 'Content-Type: application/json' --data '{"action":"ssh-peers"}' http://localhost/v1/control | grep -q '"ips":\[\]'
 systemctl start geoward-rollback.service
done
! systemctl is-failed --quiet geoward-rollback.service
test "$(stat -c '%a:%U:%G' /run/geoward-ssh-probe/peers.sock)" = '600:root:root'
! runuser -u geoward-ui -- test -r /run/geoward-ssh-probe/peers.sock
# 真实 Web UID 导入合成地域数据，重用 socket 查询。
printf '192.0.2.0|192.0.2.255|中国|天津市|天津市|fixture\n' >/tmp/geo-source.txt
curl -fsS -b /tmp/gw-cookie -H 'Origin: http://127.0.0.1:8787' -H 'X-GeoWard-Request: 1' -H 'Content-Type: application/octet-stream' --data-binary @/tmp/geo-source.txt "$base/api/geo/source?format=ip2region&family=ipv4" >/tmp/geo-source.json
grep -q 'ipv4' /tmp/geo-source.json
curl -fsS -b /tmp/gw-cookie -H 'Origin: http://127.0.0.1:8787' -H 'X-GeoWard-Request: 1' -H 'Content-Type: application/json' --data '{"Country":"中国","Province":"天津市","City":"天津市"}' "$base/api/regions" >/tmp/region.json
grep -q '192.0.2.0/24' /tmp/region.json
for i in {1..20}; do
 curl -fsS -b /tmp/gw-cookie -H 'Origin: http://127.0.0.1:8787' -H 'X-GeoWard-Request: 1' -H 'Content-Type: application/json' --data '{"ips":["192.0.2.1"]}' "$base/api/geo/lookup" >/tmp/web-lookup.json
 grep -q '天津市' /tmp/web-lookup.json && break; sleep .2
done
grep -q '天津市' /tmp/web-lookup.json
# 真实 socket 激活 + 业务权限 UID，禁止裸 TCP；Key 不进入 argv。
useradd --system --no-create-home --shell /usr/sbin/nologin gw-fixture-client
usermod -aG geoward-clients gw-fixture-client
secret=$(mktemp)
printf 'header = "Authorization: Bearer %s"\n' "$key" >"$secret"
chown gw-fixture-client "$secret"; chmod 600 "$secret"
runuser -u gw-fixture-client -- curl -fsS --max-time 5 --unix-socket /run/geoward-api/api.sock --config "$secret" http://geoward.local/api/v1/status >/tmp/api.json
grep -q '"api_version"' /tmp/api.json
# 初装可读取空明细库，但概览仍显示未成功采集，不能伪造零攻击。
runuser -u gw-fixture-client -- curl -fsS --max-time 5 --unix-socket /run/geoward-api/api.sock --config "$secret" 'http://geoward.local/api/v1/web/events?days=1' >/tmp/web-empty.json
grep -q '"items":\[\]' /tmp/web-empty.json
runuser -u gw-fixture-client -- curl -fsS --max-time 5 --unix-socket /run/geoward-api/api.sock --config "$secret" 'http://geoward.local/api/v1/overview?days=1' >/tmp/web-overview.json
grep -Eq '"web":\{[^}]*"available":false' /tmp/web-overview.json

for i in {1..20}; do
 runuser -u gw-fixture-client -- curl -fsS --max-time 5 --unix-socket /run/geoward-api/api.sock --config "$secret" http://geoward.local/api/v1/ip/192.0.2.1 >/tmp/api-lookup.json
 grep -q '天津市' /tmp/api-lookup.json && break; sleep .2
done
grep -q '天津市' /tmp/api-lookup.json
[[ "$(runuser -u gw-fixture-client -- curl -sS -o /dev/null -w '%{http_code}' --unix-socket /run/geoward-api/api.sock http://geoward.local/api/v1/status)" == 401 ]]
! runuser -u gw-fixture-client -- test -r /etc/geoward-api/key.sha256
! runuser -u gw-fixture-client -- test -r /etc/geoward-ui/admin.json
systemctl is-active geoward-api.service geoward-control.service fixture-proxy.service fixture-panel.service
systemctl show geoward-web.service geoward-api.service geoward-control.service -p ActiveState -p User -p MemoryCurrent -p MemoryMax -p MainPID
nft list table inet unrelated_fixture >/dev/null
! nft list table inet geoward >/dev/null 2>&1
# 公网快捷命令的 8787 真实监听验收：只在无外网隔离容器，采用本地测试证书及回环白名单。
mkdir -m 700 /root/fixture-panel-tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
 -subj '/CN=panel.example.test' -addext 'subjectAltName=DNS:panel.example.test' -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=digitalSignature' -addext 'extendedKeyUsage=serverAuth' \
 -keyout /root/fixture-panel-tls/key.pem -out /root/fixture-panel-tls/cert.pem >/dev/null 2>&1
chmod 600 /root/fixture-panel-tls/*.pem
public=(geowardctl panel-public --host panel.example.test --cert-path /root/fixture-panel-tls/cert.pem --key-path /root/fixture-panel-tls/key.pem)
# 旧版没有 panel-public 快捷命令，使用同一事务的既有手动配置命令。
if [[ "$initial_package" != "$new_package" ]]; then public=(geowardctl panel-configure --mode manual --host panel.example.test --port 8787 --cert-path /root/fixture-panel-tls/cert.pem --key-path /root/fixture-panel-tls/key.pem); fi
# 无已确认策略时严禁切换，回环入口仍可用。
if "${public[@]}"; then echo "未确认地域却开放公网"; exit 1; fi
if [[ "$initial_package" == "$new_package" ]] && geowardctl panel-public --mode local; then echo "公网命令接受明文模式"; exit 1; fi
curl -fsS "http://127.0.0.1:8787/$entry/" >/dev/null
cat >/root/fixture-panel-policy.json <<'POLICY'
{"mode":"allow","host_wide":true,"interfaces":["eth0"],"regions":["127.0.0.1/32"],"trusted":["127.0.0.1/32"],"blocked":[],"tcp":[],"udp":[],"log_rate":1}
POLICY
# 本机隔离 root CLI 明确确认：不得在真实宿主机使用此合成地址。
geoward apply --config /root/fixture-panel-policy.json --timeout 60s >/tmp/gw-panel-apply.json
token=$(sed -n 's/.*"token": "\([^"]*\)".*/\1/p' /tmp/gw-panel-apply.json)
[[ "$token" =~ ^[a-f0-9]{32}$ ]]
geoward confirm --token "$token"
"${public[@]}" >/tmp/gw-panel-public.json
grep -q '"listen": "0.0.0.0:8787"' /tmp/gw-panel-public.json
tls=(curl --noproxy '*' --cacert /root/fixture-panel-tls/cert.pem --resolve panel.example.test:8787:127.0.0.1 -sS --max-time 5 -o /dev/null -w '%{http_code}')
url="https://panel.example.test:8787/$entry/"
[[ "$("${tls[@]}" "$url")" == 200 ]]
[[ "$("${tls[@]}" "https://panel.example.test:8787/$entry/api/session")" == 401 ]]
[[ "$("${tls[@]}" -H 'Host: wrong.example.test' "$url")" == 404 ]]
[[ "$("${tls[@]}" --interface 127.0.0.2 -H 'X-Real-IP: 127.0.0.1' "$url")" == 404 ]]
[[ "$(curl --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:8787/$entry/")" == 400 ]]
# 通过用户实际 SSH 菜单升级，现有公网 TLS、已确认策略、秘密和 Unix API 均保持。
if [[ "$initial_package" != "$new_package" ]]; then
  sha256sum /etc/geoward-ui/admin.json /var/lib/geoward-ui/entry /etc/geoward-api/key.sha256 /etc/geoward/panel.env /var/lib/geoward-geo/current.json >/tmp/gw-upgrade-before.sha
  nft -s list table inet geoward >/tmp/gw-upgrade-rule.before
  nft -s list table inet unrelated_fixture >/tmp/gw-upgrade-unrelated.before
  systemctl show fixture-proxy.service fixture-panel.service -p MainPID >/tmp/gw-upgrade-pids.before
  digest=$(sha256sum "$new_package" | cut -d' ' -f1)
  printf '6\n%s\n%s\n0\n' "$new_package" "$digest" | geowardctl >/tmp/gw-upgrade-menu.log
  grep -q '安装完成（0.1.12-dev）' /tmp/gw-upgrade-menu.log
  [[ "$(geoward version)" == 0.1.12-dev ]]
  sha256sum -c --quiet /tmp/gw-upgrade-before.sha
  nft -s list table inet geoward | cmp /tmp/gw-upgrade-rule.before -
  nft -s list table inet unrelated_fixture | cmp /tmp/gw-upgrade-unrelated.before -
  systemctl show fixture-proxy.service fixture-panel.service -p MainPID | cmp /tmp/gw-upgrade-pids.before -
  [[ "$(runuser -u gw-fixture-client -- curl -sS -o /dev/null -w '%{http_code}' --unix-socket /run/geoward-api/api.sock --config "$secret" http://geoward.local/api/v1/status)" == 200 ]]
  [[ "$(systemctl is-active geoward-waf.service || true)" == inactive ]]
  # 新版本必须在 noexec /tmp 上仍能升级，不能依赖降低宿主安全设置。
  mount -o remount,noexec /tmp
  findmnt -T /tmp -no OPTIONS | grep -q noexec
  printf '6\n%s\n%s\n0\n' "$new_package" "$digest" | geowardctl >/tmp/gw-upgrade-noexec.log
  grep -q '安装完成（0.1.12-dev）' /tmp/gw-upgrade-noexec.log
  sha256sum -c --quiet /tmp/gw-upgrade-before.sha
  nft -s list table inet geoward | cmp /tmp/gw-upgrade-rule.before -
  systemctl show fixture-proxy.service fixture-panel.service -p MainPID | cmp /tmp/gw-upgrade-pids.before -
  [[ "$(runuser -u gw-fixture-client -- curl -sS -o /dev/null -w '%{http_code}' --unix-socket /run/geoward-api/api.sock --config "$secret" http://geoward.local/api/v1/status)" == 200 ]]
  echo 'SSH MENU UPGRADE + NOEXEC TMP + CREDENTIALS + TLS + ACTIVE POLICY + API PASS'
fi
rm -f "$secret"; unset key
systemctl restart geoward-web.service
for i in {1..20}; do [[ "$("${tls[@]}" "$url" 2>/dev/null)" == 200 ]] && break; sleep .25; done
[[ "$("${tls[@]}" "$url")" == 200 ]]
# 地域策略撤销时公开监听即使仍存在也必须拒绝 HTTP 管理访问。
geoward disable --timeout 60s >/tmp/gw-panel-disable.json
token=$(sed -n 's/.*"token": "\([^"]*\)".*/\1/p' /tmp/gw-panel-disable.json)
[[ "$token" =~ ^[a-f0-9]{32}$ ]]; geoward confirm --token "$token"
sleep 2
[[ "$("${tls[@]}" "$url")" == 404 ]]
geowardctl panel-configure --mode local --port 8787 >/dev/null
curl -fsS "http://127.0.0.1:8787/$entry/" >/dev/null
nft list table inet unrelated_fixture >/dev/null
! nft list table inet geoward >/dev/null 2>&1
systemctl is-active fixture-proxy.service fixture-panel.service
echo 'PUBLIC 8787 HTTPS + REGION GATE + RESTART + CLOSED STATE + LOCAL RECOVERY PASS'
echo 'REAL SYSTEMD + WEB + API + CONTROL PASS'
