#!/usr/bin/env bash
# 在一次性 Linux 容器中测试在线引导。curl 仅替换为本机官方发行包，不访问网络。
set -euo pipefail
[[ -f /.dockerenv && "${GEOWARD_INSTALL_TEST:-}" = 1 ]]
entry=/project/install.sh
mkdir -p /run/systemd/system /run/lock /tmp/gw-bootstrap-fixtures
cat >/usr/local/bin/systemctl <<'STUB'
#!/bin/sh
case "$1" in is-active) exit 1;; list-units|list-unit-files) exit 0;; esac
printf '%s\n' "$*" >>/tmp/systemctl.log
STUB
chmod +x /usr/local/bin/systemctl
cat >/tmp/gw-bootstrap-fixtures/curl <<'STUB'
#!/bin/sh
set -eu
# 测试替身也要求 HTTPS 跳转限制、固定官方 URL 与准确的架构名称。
[ "$1" = --disable ]
out=; url=; https=0; redirect=0
while [ "$#" -gt 0 ]; do
 case "$1" in
 --output) out=$2; shift;;
 --proto) [ "$2" = '=https' ]; https=1; shift;;
 --proto-redir) [ "$2" = '=https' ]; redirect=1; shift;;
 https://github.com/storm0606/GeoWard/releases/download/v0.1.12-dev/geoward-0.1.12-dev-linux-*.tar.gz) url=$1;;
 esac
 shift
done
[ -n "$out" ] && [ -n "$url" ] && [ "$https" = 1 ] && [ "$redirect" = 1 ]
printf '%s\n' "$url" >>/tmp/gw-download.log
case "${GEOWARD_TEST_DOWNLOAD:-ok}" in fail) exit 22;; esac
cp "/packages/${url##*/}" "$out"
if [ "${GEOWARD_TEST_DOWNLOAD:-ok}" = corrupt ]; then printf '\ncorrupt\n' >>"$out"; fi
STUB
chmod +x /tmp/gw-bootstrap-fixtures/curl
export PATH="/tmp/gw-bootstrap-fixtures:$PATH"
cleaned() { if compgen -G '/tmp/geoward-bootstrap.*' >/dev/null; then echo '临时目录未清理'; exit 1; fi; }
# 真实 x86 Linux --check 实际调用原包内安装器和静态二进制，无系统修改。
sh "$entry" --check >/tmp/gw-check.log
grep -q '包校验通过: 0.1.12-dev amd64' /tmp/gw-check.log
[[ ! -e /etc/geoward/installed ]]; cleaned
# 非法下载或损坏包均拒绝，且清理临时目录。
for mode in fail corrupt; do
 if GEOWARD_TEST_DOWNLOAD="$mode" sh "$entry" --check >/tmp/gw-fail.log 2>&1; then echo "不应通过：$mode"; exit 1; fi
 cleaned
 if [[ "$mode" = corrupt ]]; then grep -q 'FAILED' /tmp/gw-fail.log; fi
 [[ ! -e /etc/geoward/installed ]]
done
# 在 x86 容器模拟 ARM 选择路径，仅检查引导解包及真实 arm64 包内容，不执行 ARM ELF。
cat >/tmp/gw-bootstrap-fixtures/uname <<'STUB'
#!/bin/sh
case "$1" in -m) echo "${GEOWARD_TEST_ARCH:-aarch64}";; -s) echo Linux;; *) exit 2;; esac
STUB
cat >/tmp/gw-bootstrap-fixtures/bash <<'STUB'
#!/bin/sh
set -eu
[ "$2" = --check ]
cd "$(dirname "$1")"
[ "$(cat ARCHITECTURE)" = arm64 ]
[ "$(cat VERSION)" = 0.1.12-dev ]
[ ! -e docs ] && [ ! -e README.md ] && [ -s LICENSE ] && [ -s THIRD_PARTY_NOTICES.md ]
sha256sum -c SHA256SUMS >/dev/null
echo 'ARM64 选包及包内校验通过（不执行 ARM 二进制）'
STUB
chmod +x /tmp/gw-bootstrap-fixtures/{uname,bash}
sh "$entry" --check | grep -q 'ARM64 选包及包内校验通过'; cleaned
before=$(wc -l </tmp/gw-download.log)
if GEOWARD_TEST_ARCH=riscv64 sh "$entry" --check >/tmp/gw-arch.log 2>&1; then exit 1; fi
[[ $(wc -l </tmp/gw-download.log) = "$before" ]]
rm /tmp/gw-bootstrap-fixtures/{uname,bash}
# 非 TTY 首装拒绝；真实 PTY 脚本安装保留原安装器的凭据交互和安全默认值。
if sh "$entry" --install-deps </dev/null >/tmp/gw-no-tty.log 2>&1; then exit 1; fi
grep -q '交互式 SSH 终端' /tmp/gw-no-tty.log
[[ ! -e /etc/geoward/installed && ! -e /etc/geoward-ui/admin.json ]]; cleaned
nft add table inet unrelated
transcript=$(mktemp /tmp/gw-bootstrap-transcript.XXXXXX)
coproc GW_PTY { script -qefc "sh $entry --install-deps" /dev/null; }
pty_pid=$GW_PTY_PID
exec {pty_out}<&"${GW_PTY[0]}" {pty_in}>&"${GW_PTY[1]}"
expect() {
 local needle="$1" ch buffer='' LC_ALL=C
 while IFS= read -r -N 1 -t 30 -u "$pty_out" ch; do
  buffer+="$ch"
  if [[ "$buffer" = *"$needle"* ]]; then printf '%s' "$buffer" >>"$transcript"; return 0; fi
 done
 printf '未发现终端提示：%s\n' "$needle" >&2; return 1
}
expect '管理员用户名'; printf '%s\n' 'bootstrap-fixture' >&"$pty_in"
expect '管理员密码'; printf '%s\n' 'Fixture-Only-Bootstrap-Password' >&"$pty_in"
expect '再次输入密码'; printf '%s\n' 'Fixture-Only-Bootstrap-Password' >&"$pty_in"
exec {pty_in}>&-
cat <&"$pty_out" >>"$transcript"; exec {pty_out}>&-; wait "$pty_pid"
if grep -Fq 'Fixture-Only-Bootstrap-Password' "$transcript"; then echo '密码回显'; exit 1; fi
[[ -f /etc/geoward/installed && -f /etc/geoward-api/key.sha256 ]]
[[ $(geoward version) = 0.1.12-dev ]]
[[ $(geoward admin --file /etc/geoward-ui/admin.json --action username) = bootstrap-fixture ]]
[[ $(stat -c '%a' /etc/geoward-ui/admin.json) = 640 ]]
grep -q '^LISTEN=127.0.0.1:8787$' /etc/geoward/panel.env
nft list table inet unrelated >/dev/null
if nft list table inet geoward >/dev/null 2>&1; then echo '首装不应启用地域表'; exit 1; fi
cleaned
rm -f "$transcript"
echo '在线引导：架构识别、固定 SHA256、故障拒绝、临时清理及 PTY 首装通过。'
