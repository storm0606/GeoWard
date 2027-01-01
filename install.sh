#!/bin/sh
# 界卫在线一键部署引导脚本。只下载此脚本固定的官方发行包，不编译源码。
set -eu
umask 077

version=0.1.12-dev
repo=https://github.com/storm0606/GeoWard
check_only=false

usage() {
    cat <<'HELP'
界卫 GeoWard 在线安装（Linux amd64/arm64）
用法：sh install.sh [--install-deps] [--with-waf] [--check]
  --install-deps  明确允许 apt 安装缺失的 nftables / sqlite3
  --with-waf      安装可选增强 WAF（不自动启动）
  --check         下载、校验及检查安装包，不修改系统，无需 root
  --help          显示帮助
首次安装需要真实 SSH 终端设置管理员账号和密码；默认不启用地域规则。
HELP
}

for opt in "$@"; do
    case "$opt" in
        --install-deps|--with-waf) ;;
        --check) check_only=true ;;
        --help|-h) usage; exit 0 ;;
        *) printf '未知参数：%s\n' "$opt" >&2; exit 2 ;;
    esac
done

[ "$(uname -s)" = Linux ] || { echo '仅支持 Linux 服务器。' >&2; exit 1; }
case "$(uname -m)" in
    x86_64|amd64)
        arch=amd64
        expected=3a4b0e9a818bce5946d7b218c59c4b2dd7476780f294e5fe61c72d4b7305a490
        ;;
    aarch64|arm64)
        arch=arm64
        expected=1d9bb4d06e95588bb887f8abf432ae6c0185aa7277be45dec3bec2c5b901142a
        ;;
    *) echo '不支持该架构；仅提供 amd64 和 arm64。' >&2; exit 1 ;;
esac

if [ "$check_only" = false ]; then
    [ "$(id -u)" = 0 ] || { echo '安装需 root 权限，请使用 sudo sh install.sh --install-deps。' >&2; exit 1; }
    [ -d /run/systemd/system ] || { echo '需要 systemd 的 Linux 主机。' >&2; exit 1; }
fi
for cmd in curl sha256sum tar mktemp bash; do
    command -v "$cmd" >/dev/null 2>&1 || { printf '缺少系统工具：%s，请先通过发行版安装。\n' "$cmd" >&2; exit 1; }
done

# 独立私有临时目录，下载失败、签名摘要不匹配或中断时不执行安装器。
workdir=$(mktemp -d /tmp/geoward-bootstrap.XXXXXXXX)
trap 'rm -rf -- "$workdir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
archive=geoward-$version-linux-$arch.tar.gz
url=$repo/releases/download/v$version/$archive
printf '界卫 %s：下载 Linux %s 安装包…\n' "$version" "$arch"
# 禁用用户 curlrc，强制 HTTPS 及 HTTPS 重定向，设定下载大小和超时。
curl --disable --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --connect-timeout 15 \
    --max-time 300 --retry 2 --max-filesize 33554432 \
    --output "$workdir/$archive" "$url"
(cd "$workdir" && printf '%s  %s\n' "$expected" "$archive" | sha256sum -c -)
mkdir "$workdir/package"
tar -xzf "$workdir/$archive" -C "$workdir/package"
# 仅在固定 SHA256 校验后的私有目录执行原有安装器，继续使用其第二层包内校验。
[ "$(cat "$workdir/package/VERSION")" = "$version" ]
[ "$(cat "$workdir/package/ARCHITECTURE")" = "$arch" ]
# 将入口保持为脚本文件，原部署器从 /dev/tty 读取密码，不走下载管道。
bash "$workdir/package/install.sh" "$@"
