#!/usr/bin/env bash
# 一次性隔离 Linux 中回归依赖预检。APT 使用替身校验参数和失败路径。
set -euo pipefail
[[ -f /.dockerenv && "${GEOWARD_INSTALL_TEST:-}" = 1 ]]
source /project/deploy/bin/dependencies.sh
mkdir -p /tmp/gw-dep-fixture /run/systemd/system /run/lock /tmp/gw-dep-pkg
printf '#!/bin/sh\nexit 1\n' >/tmp/gw-dep-fixture/systemctl
chmod +x /tmp/gw-dep-fixture/systemctl
cat >/tmp/gw-dep-fixture/buster <<'OS'
ID=debian
VERSION_ID="10"
VERSION_CODENAME=buster
OS
if gw_read_os /tmp/gw-dep-fixture/buster; then echo '旧系统应拒绝'; exit 1; fi
cat >/tmp/gw-dep-fixture/bookworm <<'OS'
ID=debian
VERSION_ID="12"
VERSION_CODENAME=bookworm
OS
gw_read_os /tmp/gw-dep-fixture/bookworm
gw_sqlite_compatible
cat >/tmp/gw-dep-fixture/sqlite3 <<'STUB'
#!/bin/sh
echo '3.27.2 (fixture)'
STUB
chmod +x /tmp/gw-dep-fixture/sqlite3
if PATH="/tmp/gw-dep-fixture:$PATH" gw_sqlite_compatible; then echo '不应接受旧 SQLite'; exit 1; fi
rm /tmp/gw-dep-fixture/sqlite3
cat >/tmp/gw-dep-fixture/apt-get <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
sourcefile=; parts=; lists=; archives=; mode=; args="$*"
for opt in "$@"; do
 case "$opt" in
 Dir::Etc::sourcelist=*) sourcefile=${opt#*=};;
 Dir::Etc::sourceparts=*) parts=${opt#*=};;
 Dir::State::lists=*) lists=${opt#*=};;
 Dir::Cache::archives=*) archives=${opt#*=};;
 update|install) mode=$opt;;
 esac
done
[[ "$sourcefile" = /var/tmp/geoward-apt.*/sources.list && "$parts" = /var/tmp/geoward-apt.*/empty && "$lists" = /var/tmp/geoward-apt.*/lists && "$archives" = /var/tmp/geoward-apt.*/archives ]]
[[ -z $(ls -A "$parts") && "$args" = *'APT::Get::AllowUnauthenticated=false'* && "$args" = *'Acquire::Check-Valid-Until=true'* ]]
grep -Eq '^deb \[arch=amd64 signed-by=/usr/share/keyrings/debian-archive-keyring.gpg\] https://deb.debian.org/debian bookworm main$' "$sourcefile"
! grep -q 'xanmod\|docker' "$sourcefile" || exit 1
printf '%s\n' "$mode" >>/tmp/dep-apt-calls
if [[ "$mode" = update && "${GW_APT_FAILURE:-}" = 1 ]]; then exit 100; fi
if [[ "$mode" = install ]]; then [[ "$args" = *'--no-remove'* && "$args" = *'--no-install-recommends sqlite3'* || "$args" = *'--no-install-recommends --no-remove sqlite3'* ]]; fi
STUB
chmod +x /tmp/gw-dep-fixture/apt-get
# Real test container's system source files are preserved; mock verifies use of only scoped sources.
before=$(find /etc/apt -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)
PATH="/tmp/gw-dep-fixture:$PATH" gw_install_apt_dependencies amd64 sqlite3
[[ $(cat /tmp/dep-apt-calls) = $'update\ninstall' ]]
: >/tmp/dep-apt-calls
if GW_APT_FAILURE=1 PATH="/tmp/gw-dep-fixture:$PATH" gw_install_apt_dependencies amd64 sqlite3; then echo 'APT 失败应中止'; exit 1; fi
[[ $(cat /tmp/dep-apt-calls) = update ]]
[[ "$before" = "$(find /etc/apt -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)" ]]
[[ -z $(find /var/tmp -maxdepth 1 -name 'geoward-apt.*') ]]
# 在完整发行包入口用旧系统标识复现：在密码/apt/服务创建前拒绝。
archive=/packages/geoward-0.1.12-dev-linux-amd64.tar.gz
tar xzf "$archive" -C /tmp/gw-dep-pkg
mv /etc/os-release /etc/os-release.geoward-test-original
trap 'mv -f /etc/os-release.geoward-test-original /etc/os-release' EXIT
cp /tmp/gw-dep-fixture/buster /etc/os-release
: >/tmp/dep-apt-calls
if PATH="/tmp/gw-dep-fixture:$PATH" bash /tmp/gw-dep-pkg/install.sh --install-deps </dev/null >/tmp/dep-old-os.log 2>&1; then exit 1; fi
grep -q '不支持已停止常规安全维护' /tmp/dep-old-os.log
[[ ! -s /tmp/dep-apt-calls && ! -e /etc/geoward/installed && ! -e /etc/geoward-ui/admin.json ]]
echo '依赖预检/官方独立源/错误即停止/旧系统早期拒绝通过。'
