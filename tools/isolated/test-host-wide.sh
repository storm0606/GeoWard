#!/bin/bash
# 仅在本机 Docker Desktop 的临时内部网络验证：整机全协议、本地/发布端口、真实 NAT 和回包。
set -euo pipefail
cd "$(dirname "$0")/../.."
test "$(docker info --format '{{.Name}}')" = docker-desktop
mkdir -p .build
suffix=$(date +%s)-$$
build=$(mktemp -d "$PWD/.build/compat-XXXXXXXX")
n=geoward-compat-net-$suffix; s=geoward-compat-gateway-$suffix; a=geoward-compat-allowed-$suffix; b=geoward-compat-trusted-$suffix; d=geoward-compat-backend-$suffix; x=geoward-compat-denied-$suffix
cleanup(){ docker rm -f "$s" "$a" "$b" "$d" "$x" >/dev/null 2>&1 || true; docker network rm "$n" >/dev/null 2>&1 || true; rm -rf -- "$build"; }
trap cleanup EXIT
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$build/geoward" ./cmd/geoward
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$build/nettest" ./tools/nettest
image=${GEOWARD_COMPAT_IMAGE:-geoward-linux-test:local}
docker network create --internal "$n" >/dev/null
for t in "$s" "$a" "$b" "$d" "$x"; do
 if [[ "$t" = "$s" ]]; then
  docker run -d --name "$t" --network "$n" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 --memory 128m --memory-swap 128m --mount "type=bind,src=$build,dst=/work,readonly" "$image" /work/nettest >/dev/null
 else
  docker run -d --name "$t" --network "$n" --memory 128m --memory-swap 128m --mount "type=bind,src=$build,dst=/work,readonly" geoward-linux-test:local /work/nettest >/dev/null
 fi
done
ip(){ docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
si=$(ip "$s"); ai=$(ip "$a"); bi=$(ip "$b"); di=$(ip "$d"); xi=$(ip "$x")
# 使用真实 nft NAT 模拟 Hysteria2 UDP 跳跃 REDIRECT 以及 1Panel / Docker 公网端口 DNAT。
cat <<RULES | docker exec -i "$s" nft -f -
table ip legacy_nat {
 chain prerouting { type nat hook prerouting priority dstnat; policy accept;
   udp dport 36000-38000 redirect to :36001
   tcp dport 18080 dnat to $di:8080
 }
 chain postrouting { type nat hook postrouting priority srcnat; policy accept;
   ip daddr $di tcp dport 8080 snat to $si
 }
}
table inet legacy_filter {
 chain input { type filter hook input priority filter; policy drop;
   ct state established,related accept
   meta l4proto icmp accept
   tcp dport 8080 accept
   udp dport 36001 accept
 }
 chain forward { type filter hook forward priority filter; policy drop;
   ct state established,related accept
   ip daddr $di tcp dport 8080 accept
 }
}
RULES
# 先验证既有 NAT 在没有界卫时正常。
for port in 36000 36999 38000; do test "$(docker exec "$a" /work/nettest "$si:$port")" = ping; done
test "$(docker exec "$x" wget -T2 -qO- "http://$si:18080")" = ok
printf '{"mode":"allow","interfaces":["eth0"],"regions":["%s/32"],"trusted":["%s/32"],"blocked":[],"host_wide":true,"tcp":[],"udp":[],"proxy_udp":["36000-38000"],"log_rate":3}\n' "$ai" "$bi" >"$build/policy.json"
docker exec "$s" /work/geoward render --config /work/policy.json >"$build/policy.nft"
before=$(docker exec "$s" nft -s list table ip legacy_nat; docker exec "$s" nft -s list table inet legacy_filter)
docker exec -i "$s" nft -c -f - <"$build/policy.nft"
docker exec -i "$s" nft -f - <"$build/policy.nft"
# 原始 UDP 跳跃端口在 DNAT 后经 conntrack 原始目标端口被识别；同一个 SSH 保险 IP 不能绕过代理地域判定。
# 注意换源端口启动的新进程，不会复用此前 conntrack。
for port in 36000 36999 38000; do
 test "$(docker exec "$a" /work/nettest "$si:$port")" = ping
 if docker exec "$b" /work/nettest "$si:$port"; then echo '可信 IP 绕过代理入站'; exit 1; fi
 if docker exec "$x" /work/nettest "$si:$port"; then echo '非地域 IP 绕过跳跃入站'; exit 1; fi
done
docker exec "$a" ping -c1 -W1 "$si" >/dev/null
if docker exec "$x" ping -c1 -W1 "$si" >/dev/null; then echo '非地域 ICMP 被放行'; exit 1; fi
test "$(docker exec "$b" wget -T2 -qO- "http://$si:8080")" = ok
test "$(docker exec "$a" wget -T2 -qO- "http://$si:18080")" = ok
if docker exec "$x" wget -T2 -qO- "http://$si:18080"; then echo '非地域 IP 绕过 Docker 类 DNAT'; exit 1; fi
# 非地域源的真实出站连接回包正常。
test "$(docker exec "$s" /work/nettest "$xi:36001")" = ping
[[ "$before" = "$(docker exec "$s" nft -s list table ip legacy_nat; docker exec "$s" nft -s list table inet legacy_filter)" ]]
# 从白名单切换到白名单外观察；所有先前被界卫拒绝的真实新连接应通过。
sed 's/"mode":"allow"/"mode":"observe","observe_basis":"allow"/' "$build/policy.json" > "$build/observe.json"
docker exec "$s" /work/geoward render --config /work/observe.json > "$build/observe.nft"
{ printf 'delete table inet geoward\n'; cat "$build/observe.nft"; } | docker exec -i "$s" nft -c -f -
{ printf 'delete table inet geoward\n'; cat "$build/observe.nft"; } | docker exec -i "$s" nft -f -
for port in 36000 36999 38000; do
 test "$(docker exec "$x" /work/nettest "$si:$port")" = ping
 test "$(docker exec "$b" /work/nettest "$si:$port")" = ping
done
docker exec "$x" ping -c1 -W1 "$si" >/dev/null
test "$(docker exec "$x" wget -T2 -qO- "http://$si:18080")" = ok
test "$(docker exec "$x" wget -T2 -qO- "http://$si:8080")" = ok
docker exec "$s" nft -s list table inet geoward | grep -q 'observe_geo'
[[ "$before" = "$(docker exec "$s" nft -s list table ip legacy_nat; docker exec "$s" nft -s list table inet legacy_filter)" ]]
# 既有 firewall 的拒绝仍有效：界卫仅 return，不是跨表强制放行。
docker exec "$s" nft insert rule inet legacy_filter input ip saddr "$ai" tcp dport 8080 drop
if docker exec "$a" wget -T2 -qO- "http://$si:8080"; then echo '界卫绕过原有防火墙拒绝'; exit 1; fi
docker exec "$s" nft delete table inet geoward
docker exec "$s" nft list table ip legacy_nat >/dev/null
docker exec "$s" nft list table inet legacy_filter >/dev/null
test "$(docker exec "$x" /work/nettest "$si:36999")" = ping
echo '整机观察通过非地域真实流量、ICMP 允许/拒绝、真实 UDP REDIRECT 跳跃首/中/尾端口、管理保险例外隔离、TCP DNAT/SNAT 转发、外连回包、既有 nft 拒绝及撤销保留旧表：全部通过'
