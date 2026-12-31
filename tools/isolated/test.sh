#!/bin/bash
# 在本地 Docker Desktop 专用测试网络执行；不连接生产或 host 网络。
set -euo pipefail
cd "$(dirname "$0")/../.."
test "$(docker info --format '{{.Name}}')" = docker-desktop
mkdir -p .build
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o .build/geoward-linux-amd64 ./cmd/geoward
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o .build/nettest ./tools/nettest
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o .build/firewall-linux.test ./internal/firewall
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o .build/store-linux.test ./internal/store
go build -trimpath -o .build/geoward ./cmd/geoward
docker build -t geoward-linux-test:local tools/isolated
docker run --rm --network none --cap-add NET_ADMIN --memory 512m --memory-swap 512m --mount "type=bind,src=$PWD/.build,dst=/work,readonly" -e GEOWARD_ISOLATED_NETNS_TEST=1 geoward-linux-test:local /work/firewall-linux.test -test.v -test.run TestRealNFTIsolated
docker run --rm --network none --memory 512m --memory-swap 512m --mount "type=bind,src=$PWD/.build,dst=/work,readonly" geoward-linux-test:local /work/store-linux.test -test.v
n=geoward-test-net-$(date +%s)-$$
s=geoward-test-target-$(date +%s)-$$
c=geoward-test-client-$(date +%s)-$$
cleanup(){ docker rm -f "$s" "$c" >/dev/null 2>&1 || true; docker network rm "$n" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker network create --internal "$n" >/dev/null
docker run -d --name "$s" --network "$n" --cap-add NET_ADMIN --memory 512m --memory-swap 512m --mount "type=bind,src=$PWD/.build,dst=/work,readonly" geoward-linux-test:local /work/nettest >/dev/null
docker run -d --name "$c" --network "$n" --memory 64m --mount "type=bind,src=$PWD/.build,dst=/work,readonly" alpine:3.24 sleep 120 >/dev/null
si=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$s")
ci=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$c")
test "$(docker exec "$c" wget -T 2 -qO- "http://$si:8080")" = ok
test "$(docker exec "$c" /work/nettest "$si:36001")" = ping
docker exec "$s" nft add table inet unrelated
for m in observe deny allow; do
  printf '{"mode":"%s","interfaces":["eth0"],"regions":["%s/32"],"trusted":["198.51.100.7/32"],"blocked":[],"tcp":["8080"],"udp":["36000-38000"],"log_rate":2}\n' "$m" "$ci" > ".build/$m-test.json"
  .build/geoward render -config ".build/$m-test.json" > ".build/$m-test.nft"
  if [ "$m" != observe ]; then { echo 'delete table inet geoward'; cat ".build/$m-test.nft"; } > ".build/$m-transaction.nft"; file=".build/$m-transaction.nft"; else file=".build/$m-test.nft"; fi
  docker exec -i "$s" nft -c -f - < "$file"
  docker exec -i "$s" nft -f - < "$file"
  if [ "$m" = deny ]; then
    if docker exec "$c" wget -T 2 -qO- "http://$si:8080"; then echo "TCP DENY FAILED"; exit 1; fi
    if docker exec "$c" /work/nettest "$si:36001"; then echo "UDP DENY FAILED"; exit 1; fi
  else
    test "$(docker exec "$c" wget -T 2 -qO- "http://$si:8080")" = ok
    test "$(docker exec "$c" /work/nettest "$si:36001")" = ping
  fi
  docker exec "$s" nft list table inet unrelated >/dev/null
  echo "$m TCP/UDP PASS"
done
