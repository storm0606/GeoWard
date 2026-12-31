#!/usr/bin/env bash
# 构建可离线上传的一键部署包（仅构建，不安装）
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022
mkdir -p .build/packages
# 两个架构实际链接的模块必须与已审查许可证清单一致。
actual_modules=$(mktemp "$PWD/.build/packages/.license-modules.XXXXXX")
trap 'rm -f "$actual_modules"' EXIT
for target_arch in amd64 arm64; do
 (cd enhanced; CGO_ENABLED=0 GOOS=linux GOARCH="$target_arch" go list -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Version}}{{end}}{{end}}' .) >>"$actual_modules"
done
LC_ALL=C sort -u "$actual_modules" | sed '/^$/d' >"$actual_modules.sorted"
if ! diff -u licenses/modules.txt "$actual_modules.sorted"; then
 rm -f "$actual_modules.sorted"
 echo '第三方许可证清单已过期，请先复核依赖和许可证。' >&2
 exit 1
fi
rm -f "$actual_modules.sorted"
while read -r module module_version; do
 test -s "licenses/modules/$module@$module_version/LICENSE" || { echo "缺少许可证：$module $module_version" >&2; exit 1; }
done < licenses/modules.txt
for arch in amd64 arm64; do
 stage=$(mktemp -d "$PWD/.build/packages/.stage-$arch.XXXXXX")
 mkdir -p "$stage/bin" "$stage/systemd"
 CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$stage/bin/geoward" ./cmd/geoward
 (cd enhanced; CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$stage/bin/geoward-waf" .)
 cp deploy/bin/geowardctl "$stage/bin/geowardctl"
 cp deploy/bin/admin-prompt.sh deploy/bin/dependencies.sh "$stage/bin/"
 cp deploy/install.sh "$stage/install.sh"
 cp deploy/systemd/geoward-* "$stage/systemd/"
 # 开发/使用文档只在 GitHub 浏览。安装包只附运行所需文件和再分发许可证。
 cp LICENSE NOTICE THIRD_PARTY_NOTICES.md "$stage/"
 cp -R licenses "$stage/licenses"
 printf '%s\n' "$arch" >"$stage/ARCHITECTURE"
 # 与代码版本同源，运行 Mac 构建来读取实际版本。
 go build -trimpath -o .build/geoward ./cmd/geoward
 version=$(.build/geoward version)
 printf '%s\n' "$version" >"$stage/VERSION"
 python3 - "$stage" <<'PY'
import hashlib,pathlib,sys
r=pathlib.Path(sys.argv[1])
allowed={'bin','systemd','licenses','ARCHITECTURE','VERSION','install.sh','LICENSE','NOTICE','THIRD_PARTY_NOTICES.md'}
actual={p.name for p in r.iterdir()}
if actual != allowed:
 raise SystemExit(f'unexpected package entries: {sorted(actual ^ allowed)}')
with (r/'SHA256SUMS').open('w') as f:
 for p in sorted(r.rglob('*')):
  if not p.is_file() or p.name=='SHA256SUMS':continue
  if p.is_symlink():raise SystemExit('symlink not permitted')
  f.write(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(r).as_posix()+'\n')
PY
 archive="$PWD/.build/packages/geoward-$version-linux-$arch.tar.gz"
 COPYFILE_DISABLE=1 tar --format ustar -czf "$archive" -C "$stage" .
 (cd "$(dirname "$archive")"; shasum -a 256 "$(basename "$archive")" >"$(basename "$archive").sha256")
 rm -r -- "$stage"
 echo "$archive"
done
