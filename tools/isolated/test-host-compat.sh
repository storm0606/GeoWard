#!/bin/bash
# 真实 UFW + iptables-nft + OpenSSH 验收。必须先构建 Dockerfile.compat 测试镜像。
# 禁止 host network、宿主挂载或真实凭据，所有日志/SSH 账号/密钥均随容器销毁。
set -euo pipefail
cd "$(dirname "$0")/../.."
test "$(docker info --format '{{.Name}}')" = docker-desktop
mkdir -p .build
suffix=$(date +%s)-$$; build=$(mktemp -d "$PWD/.build/host-compat-XXXXXXXX")
n=geoward-host-compat-net-$suffix; s=geoward-host-compat-target-$suffix; a=geoward-host-compat-allowed-$suffix; x=geoward-host-compat-denied-$suffix; c=geoward-host-compat-ssh-$suffix
cleanup(){ docker rm -f "$s" "$a" "$x" "$c" >/dev/null 2>&1 || true; docker network rm "$n" >/dev/null 2>&1 || true; rm -rf -- "$build"; }
trap cleanup EXIT
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$build/geoward" ./cmd/geoward
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$build/nettest" ./tools/nettest
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$build/control.test" ./internal/control
cp deploy/systemd/geoward-{control.service,control.socket,panel-renew.service,panel-renew.timer,web.service,rollback.timer,rollback.service,ssh-probe.socket,ssh-probe@.service} "$build/"
docker network create --internal "$n" >/dev/null
docker run -d --name "$s" --network "$n" --cap-add NET_ADMIN --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH --memory 512m --memory-swap 512m --mount "type=bind,src=$build,dst=/work,readonly" geoward-compat-test:local /work/nettest >/dev/null
docker run -d --name "$c" --network "$n" --memory 96m geoward-compat-test:local sleep 300 >/dev/null
for t in "$a" "$x"; do docker run -d --name "$t" --network "$n" --memory 64m --mount "type=bind,src=$build,dst=/work,readonly" geoward-linux-test:local /work/nettest >/dev/null; done
ip(){ docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
si=$(ip "$s"); ai=$(ip "$a"); ci=$(ip "$c"); xi=$(ip "$x")
# 实际 systemd 单元语法校验；Docker cgroup 模式不能运行真实 systemd，能力锁定由下方 setpriv 单独实测。
docker exec "$s" sh -ec 'ln -s /work/geoward /usr/local/bin/geoward; cp /work/geoward-*.service /work/geoward-*.socket /work/geoward-*.timer /etc/systemd/system/; systemd-analyze verify /etc/systemd/system/geoward-control.service /etc/systemd/system/geoward-control.socket /etc/systemd/system/geoward-panel-renew.service /etc/systemd/system/geoward-panel-renew.timer /etc/systemd/system/geoward-ssh-probe.socket /etc/systemd/system/geoward-ssh-probe@.service'
# UFW 在独立容器里不应改宿主 sysctl；只执行其真实 IPv4 nft 后端的规则加载。
docker exec "$s" sh -ec 'sed -i "s/^IPV6=.*/IPV6=no/" /etc/default/ufw; : > /etc/ufw/sysctl.conf; iptables --version; ufw default deny incoming; ufw allow 42421/tcp; ufw allow 36001/udp; ufw allow 8080/tcp; ufw --force enable; ufw status'
docker exec "$s" iptables -t nat -A PREROUTING -p udp --dport 36000:38000 -j REDIRECT --to-ports 36001
test "$(docker exec "$a" /work/nettest "$si:36999")" = ping
test "$(docker exec "$x" wget -T2 -qO- "http://$si:8080")" = ok
# 临时测试专用 SSH 密钥，不读取用户主机任何已有密钥。
docker exec "$c" ssh-keygen -q -t ed25519 -N '' -f /tmp/key
docker exec "$c" cat /tmp/key.pub | docker exec -i "$s" sh -ec 'umask 077; mkdir -p /root/.ssh /run/sshd; cat > /root/.ssh/authorized_keys; passwd -d root >/dev/null'
cat <<CONF | docker exec -i "$s" sh -ec 'cat >/tmp/sshd_config'
Port 42421
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
UsePAM no
PidFile /run/geoward-compat-sshd.pid
CONF
docker exec -d "$s" /usr/sbin/sshd -D -e -f /tmp/sshd_config
sleep 1
sshcmd(){ docker exec "$c" ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/known_hosts -o ConnectTimeout=3 -p 42421 -i /tmp/key "root@$si" "$@"; }
sshcmd 'echo SSH-OK'
# 保留真实已登录 SSH 会话，再应用策略新连接；正式 CLI 仍需要独立确认。
docker exec -d "$c" ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/known_hosts -o ConnectTimeout=3 -p 42421 -i /tmp/key "root@$si" 'sleep 120'
sleep 1
printf '{"mode":"allow","interfaces":["eth0"],"regions":["%s/32"],"trusted":["%s/32"],"blocked":[],"tcp":["all"],"udp":["all"],"proxy_udp":["36000-38000"],"log_rate":3}\n' "$ai" "$ci" >"$build/policy.json"
docker exec "$s" /work/geoward render --config /work/policy.json >"$build/policy.nft"
before=$(docker exec "$s" iptables-save)
docker exec -i "$s" nft -c -f - <"$build/policy.nft"; docker exec -i "$s" nft -f - <"$build/policy.nft"
test "$(docker exec "$a" /work/nettest "$si:36000")" = ping
test "$(docker exec "$a" /work/nettest "$si:38000")" = ping
if docker exec "$x" /work/nettest "$si:36999"; then echo 'UFW 中非地域跳跃访问绕过界卫';exit 1;fi
if docker exec "$x" wget -T2 -qO- "http://$si:8080"; then echo 'UFW 中非地域访问绕过界卫';exit 1;fi
test "$(docker exec "$s" /work/nettest "$xi:36001")" = ping
[[ "$before" = "$(docker exec "$s" iptables-save)" ]]
# 以真实独立 Unix socket 复刻 systemd Accept=yes 的单次服务调用；两个进程使用准确 capability 边界。
cat <<'PYPROBE' | docker exec -i "$s" sh -ec 'cat >/tmp/ssh-probe.py'
import os, socket, subprocess
os.mkdir('/run/geoward-ssh-probe', 0o700)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.bind('/run/geoward-ssh-probe/peers.sock'); os.chmod('/run/geoward-ssh-probe/peers.sock',0o600); s.listen(4)
while True:
    c,_=s.accept()
    subprocess.run(['setpriv','--no-new-privs','--bounding-set=-all,+sys_ptrace,+dac_read_search','/work/geoward','ssh-peers-helper'],stdout=c.fileno(),timeout=20,check=False)
    c.close()
PYPROBE
docker exec -d "$s" python3 /tmp/ssh-probe.py
for _ in {1..10};do if docker exec "$s" test -S /run/geoward-ssh-probe/peers.sock;then break;fi;sleep 0.2;done
docker exec "$s" test -S /run/geoward-ssh-probe/peers.sock
# 普通 UID 对 root-only 套接字应直接得到权限拒绝。
docker exec -i "$s" setpriv --reuid=65534 --regid=65534 --clear-groups python3 - <<'PYDENY'
import socket
s=socket.socket(socket.AF_UNIX)
try:
    s.connect('/run/geoward-ssh-probe/peers.sock')
except PermissionError:
    raise SystemExit(0)
raise SystemExit(1)
PYDENY
# 控制代理本身仍无 CAP_SYS_PTRACE；仅 helper 可读取真实 SSH 进程信息。
docker exec -e "GEOWARD_COMPAT_SSH_SOURCE=$ci" "$s" setpriv --no-new-privs --bounding-set=-all,+net_admin,+net_bind_service,+chown,+dac_override,+fowner,+setuid,+setgid /work/control.test -test.run '^TestRealSSHCompatibility$' -test.v >"$build/ssh.log" 2>&1 &
probe=$!
for _ in {1..30};do if docker exec "$s" test -e /tmp/geoward-ssh-first-ready; then break;fi; if ! kill -0 "$probe" 2>/dev/null; then cat "$build/ssh.log"; wait "$probe"; exit 1;fi;sleep 0.3;done
docker exec "$s" test -e /tmp/geoward-ssh-first-ready
docker exec -d "$c" ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/known_hosts -o ConnectTimeout=3 -p 42421 -i /tmp/key "root@$si" 'sleep 100'
if ! wait "$probe";then cat "$build/ssh.log";exit 1;fi;cat "$build/ssh.log"
# UFW 拒绝仍优先有效，界卫不会绕掉已有访问限制。
docker exec "$s" ufw insert 1 deny from "$ai" to any port 8080 proto tcp
if docker exec "$a" wget -T2 -qO- "http://$si:8080";then echo '界卫绕过 UFW 拒绝';exit 1;fi
docker exec "$s" nft delete table inet geoward
test "$(docker exec "$x" /work/nettest "$si:36999")" = ping
docker exec "$s" ufw status | grep -q 'Status: active'
echo 'systemd 单元静态校验、UFW + iptables-nft、真实跳跃及 SSH 双会话、出站回包、既有 UFW 规则不变：通过'
