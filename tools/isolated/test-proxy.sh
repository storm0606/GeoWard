#!/bin/bash
# 仅本机 Docker 内部网络。模拟代理入站端口及转发后的真实 UDP 回包。
set -euo pipefail
cd "$(dirname "$0")/../.."
test "$(docker info --format '{{.Name}}')" = docker-desktop
n=geoward-proxy-test-net-$(date +%s)-$$
s=geoward-proxy-test-target-$(date +%s)-$$
a=geoward-proxy-test-allowed-$(date +%s)-$$
b=geoward-proxy-test-denied-$(date +%s)-$$
cleanup(){ docker rm -f "$s" "$a" "$b" >/dev/null 2>&1 || true; docker network rm "$n" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker network create --internal "$n" >/dev/null
docker run -d --name "$s" --network "$n" --cap-add NET_ADMIN --memory 512m --memory-swap 512m --mount "type=bind,src=$PWD/.build,dst=/work,readonly" geoward-linux-test:local /work/nettest >/dev/null
docker run -d --name "$a" --network "$n" --memory 64m --mount "type=bind,src=$PWD/.build,dst=/work,readonly" alpine:3.24 sleep 120 >/dev/null
docker run -d --name "$b" --network "$n" --memory 64m --mount "type=bind,src=$PWD/.build,dst=/work,readonly" alpine:3.24 /work/nettest >/dev/null
ip(){ docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
si=$(ip "$s");ai=$(ip "$a");bi=$(ip "$b")
docker exec "$s" nft add table inet unrelated
# B 是 SSH 保险地址，但不能绕过代理专用端口；36001 模拟跳跃范围中的 UDP 端口。
printf '{"mode":"allow","interfaces":["eth0"],"regions":["%s/32"],"trusted":["%s/32"],"blocked":[],"tcp":["all"],"udp":["all"],"proxy_udp":["36000-38000"],"log_rate":2}\n' "$ai" "$bi" >.build/proxy-test.json
.build/geoward render --config .build/proxy-test.json >.build/proxy-test.nft
docker exec -i "$s" nft -c -f - <.build/proxy-test.nft
docker exec -i "$s" nft -f - <.build/proxy-test.nft
test "$(docker exec "$a" /work/nettest "$si:36001")" = ping
if docker exec "$b" /work/nettest "$si:36001";then echo "可信 SSH IP 绕过了代理地域规则";exit 1;fi
test "$(docker exec "$b" wget -T2 -qO- "http://$si:8080")" = ok
# 非天津来源 B 不再是可信保险地址。目标主动出站访问 B，真实 UDP 回包仍应正常。
printf '{"mode":"allow","interfaces":["eth0"],"regions":["%s/32"],"trusted":["198.51.100.7/32"],"blocked":[],"tcp":["all"],"udp":["all"],"proxy_udp":["36000-38000"],"log_rate":2}\n' "$ai" >.build/proxy-test.json
{ echo 'delete table inet geoward'; .build/geoward render --config .build/proxy-test.json; } >.build/proxy-test.nft
docker exec -i "$s" nft -c -f - <.build/proxy-test.nft
docker exec -i "$s" nft -f - <.build/proxy-test.nft
test "$(docker exec "$s" /work/nettest "$bi:36001")" = ping
if docker exec "$b" /work/nettest "$si:36001";then echo "非地域代理入站被放行";exit 1;fi
docker exec "$s" nft list table inet unrelated >/dev/null
echo "代理地域允许/拒绝、SSH保险例外隔离、真实出站UDP回包、无关表不变：全部通过"
