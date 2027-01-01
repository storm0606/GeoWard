#!/usr/bin/env bash
# 兼容性及依赖安装。只由已校验的发行包安装器调用。
# 不修改宿主机 APT 源、偏好或现有防火墙服务配置。
gw_read_os() {
 local file=${1:-/etc/os-release}
 [[ -r "$file" ]] || { echo '无法读取 /etc/os-release，请核实发行版。' >&2; return 1; }
 # 仅提取字段，不执行 os-release 中的文本。
 gw_os_id=$(awk -F= '$1=="ID" {gsub(/^["\047]|["\047]$/,"",$2); print $2; exit}' "$file")
 gw_os_codename=$(awk -F= '$1=="VERSION_CODENAME" {gsub(/^["\047]|["\047]$/,"",$2); print $2; exit}' "$file")
 gw_os_version=$(awk -F= '$1=="VERSION_ID" {gsub(/^["\047]|["\047]$/,"",$2); print $2; exit}' "$file")
 case "$gw_os_id:$gw_os_version:$gw_os_codename" in
  debian:10:*|debian:11:*|debian:*:buster|debian:*:bullseye|debian:*:stretch|debian:*:jessie|ubuntu:20.04:*|ubuntu:18.04:*|ubuntu:16.04:*)
   printf '不支持已停止常规安全维护或缺少必要组件的系统：%s %s (%s)。请迁移到 Debian 12/13 或 Ubuntu 24.04 LTS；不会修改系统或安装依赖。\n' "$gw_os_id" "$gw_os_version" "$gw_os_codename" >&2
   return 1;;
 esac
}

gw_sqlite_compatible() {
 command -v sqlite3 >/dev/null 2>&1 || return 1
 local help json
 help=$(sqlite3 -batch -bail -init /dev/null :memory: '.filectrl --help' 2>&1 || true)
 [[ "$help" == *persist_wal* ]] || return 1
 json=$(sqlite3 -batch -bail -init /dev/null -json :memory: "SELECT json_valid(json_object('check',1)) AS ok;" 2>/dev/null) || return 1
 [[ "$json" == *'"ok":1'* ]]
}

# 在子 shell 内创建独立源文件、空 sourceparts 及独立 lists/cache，退出自动删除。
# 仅支持已列明的正式发行版，绝不猜测衍生系统的上游或发行代号。
gw_install_apt_dependencies() (
 set -euo pipefail
 local arch=$1; shift
 local suite="$gw_os_codename" mirror security keyring aptdir dep components=main
 case "$arch" in amd64|arm64) ;; *) echo '不支持自动安装此架构的依赖。' >&2; exit 1;; esac
 for dep in "$@"; do case "$dep" in nftables|sqlite3|certbot) ;; *) echo '拒绝安装非界卫依赖。' >&2; exit 1;; esac; done
 case "$gw_os_id:$gw_os_version:$suite" in
  debian:12:bookworm|debian:13:trixie)
   mirror=https://deb.debian.org/debian; security=https://deb.debian.org/debian-security
   keyring=/usr/share/keyrings/debian-archive-keyring.gpg;;
  ubuntu:22.04:jammy|ubuntu:24.04:noble|ubuntu:26.04:resolute)
   if [[ "$arch" = arm64 ]]; then mirror=https://ports.ubuntu.com/ubuntu-ports; security=$mirror
   else mirror=https://archive.ubuntu.com/ubuntu; security=https://security.ubuntu.com/ubuntu; fi
   keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
   if [[ " $* " == *' certbot '* ]]; then components="main universe"; fi;;
  *) echo '此发行版未列入自动安装依赖范围，请使用发行版官方源手动安装兼容的 nftables、sqlite3。' >&2; exit 1;;
 esac
 command -v apt-get >/dev/null || { echo '缺少 apt-get，请手动安装依赖。' >&2; exit 1; }
 [[ -r "$keyring" ]] || { echo "系统官方 APT 密钥环不存在：$keyring；请先修复系统包管理器。" >&2; exit 1; }
 # 不触碰已经运行的 nftables 服务（尤其 ExecStop 可清空全局 ruleset）。
 if [[ " $* " == *' nftables '* ]] && command -v systemctl >/dev/null && systemctl is-active --quiet nftables.service; then
  echo 'nftables 服务正在运行但工具缺失，请先由管理员修复，界卫不会重启该服务。' >&2; exit 1
 fi
 aptdir=$(mktemp -d /var/tmp/geoward-apt.XXXXXXXX)
 trap 'rm -rf -- "$aptdir"' EXIT
 # _apt 用户需要可读目录和索引；均不含凭据。
 chmod 0755 "$aptdir"
 mkdir -m 0755 "$aptdir/empty" "$aptdir/lists" "$aptdir/archives"
 cat >"$aptdir/sources.list" <<SOURCES
deb [arch=$arch signed-by=$keyring] $mirror $suite $components
deb [arch=$arch signed-by=$keyring] $mirror $suite-updates $components
deb [arch=$arch signed-by=$keyring] $security $suite-security $components
SOURCES
 chmod 0644 "$aptdir/sources.list"
 local -a opts=(
  -o "Dir::Etc::sourcelist=$aptdir/sources.list" -o "Dir::Etc::sourceparts=$aptdir/empty"
  -o "Dir::State::lists=$aptdir/lists" -o "Dir::Cache::archives=$aptdir/archives"
  -o "Dir::Cache::pkgcache=$aptdir/pkgcache.bin" -o "Dir::Cache::srcpkgcache=$aptdir/srcpkgcache.bin"
  -o Acquire::Languages=none -o Acquire::Retries=2 -o APT::Update::Error-Mode=any
  -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false
  -o Acquire::Check-Valid-Until=true -o Acquire::https::Verify-Peer=true -o Acquire::https::Verify-Host=true
  -o APT::Get::AllowUnauthenticated=false
 )
 printf '仅使用 %s 官方签名软件源安装必要依赖：%s（原有软件源保持不变）\n' "$suite" "$*"
 apt-get "${opts[@]}" update || { echo '官方软件源更新失败，未安装依赖。' >&2; exit 1; }
 # 只安装目标组件及必需依赖；不全量升级、不移除其他软件、不自动重启服务。
 DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get "${opts[@]}" install -y --no-install-recommends --no-remove "$@" || { echo '官方依赖安装失败。' >&2; exit 1; }
)
