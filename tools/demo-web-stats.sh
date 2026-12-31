#!/bin/bash
# 生成仅用于本地 UI 的合成测试数据，无真实用户地址或线上记录。
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
dir=$(mktemp -d "$PWD/.build/preview-demo.XXXXXX")
python3 - "$dir" <<'PY'
import datetime,json,sys,pathlib
p=pathlib.Path(sys.argv[1]);now=datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=1)
with (p/'light.jsonl').open('w') as f:
 for i in range(90):
  path=['/health','/index.html','/.env','/phpmyadmin','/.git/config'][i%5]
  d={'time_iso8601':(now-datetime.timedelta(minutes=i*5)).isoformat(),'remote_addr':f'192.0.2.{1+i%13}','request_method':'GET','request_uri':path,'host':'demo.invalid','status':'200' if i%5<2 else '404'}
  f.write(json.dumps(d)+'\n')
with (p/'enhanced.jsonl').open('w') as f:
 for i in range(18):
  d={'at':(now-datetime.timedelta(minutes=i*7)).isoformat(),'ip':f'198.51.100.{i%4+1}','method':'GET','path':'/demo/search','host':'demo.invalid','status':403 if i%2 else 200,'mode':'enhanced','outcome':'blocked' if i%2 else 'observed','findings':[{'id':'demo','category':'xss' if i%3 else 'sql-injection','level':'high'}],'rule_ids':[941100 if i%3 else 942100]}
  f.write(json.dumps(d)+'\n')
PY
.build/geoward web-collect --db "$dir/web.db" --source demo-light --log "$dir/light.jsonl" --format nginx --from-start >/dev/null
.build/geoward web-collect --db "$dir/web.db" --source demo-enhanced --log "$dir/enhanced.jsonl" --format geoward-waf --from-start >/dev/null
.build/geoward web-snapshot --db "$dir/web.db" --out-dir "$dir"
python3 - "$dir" <<'PY'
import json,pathlib,sys
for p in pathlib.Path(sys.argv[1]).glob('web-*.json'):
 d=json.loads(p.read_text());d['note']='【合成演示数据，非真实攻击或生产状态】 '+d['note'];p.write_text(json.dumps(d,ensure_ascii=False))
PY
printf '%s\n' "$dir"
