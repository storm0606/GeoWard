
const $=id=>document.getElementById(id),split=(id,sep)=>$(id).value.split(sep).map(x=>x.trim()).filter(Boolean);
const navNames={overview:'安全总览',geo:'地域防护',ports:'端口与协议',network:'网络威胁事件',web:'Web 攻击分析',settings:'系统设置'};
const categoryNames={'sensitive-file':'敏感文件探测','scanner':'扫描探测','path-traversal':'路径遍历','xss':'XSS 线索','sql-injection':'SQL 注入线索','command-injection':'命令注入线索','request-abuse':'认证失败/异常访问','protocol-anomaly':'协议异常','web-attack':'Web 攻击'};
const outcomeNames={passed:'未命中规则',observed:'日志线索',blocked:'界卫实际拦截',upstream_error:'源站错误',rejected:'请求限制'};
function outcomeText(x){return x.mode==='enhanced'&&x.outcome==='observed'?'观察命中／已转发':(outcomeNames[x.outcome]||x.outcome)}
let days='1',webMode='all',netData=null,webData=null,statsRequest=0;
const num=v=>typeof v==='number'?v.toLocaleString('zh-CN'):'—';
function page(id){document.querySelectorAll('.page').forEach(p=>p.classList.toggle('active',p.id===id));document.querySelectorAll('[data-page]').forEach(b=>{if(b.dataset.page===id)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});$('currentPage').textContent=navNames[id]}
document.querySelectorAll('[data-page]').forEach(b=>b.onclick=()=>page(b.dataset.page));
function config(){return {mode:$('mode').value,interfaces:split('interfaces',','),regions:split('regions',/\r?\n/),trusted:split('trusted',/\r?\n/),blocked:split('blocked',/\r?\n/),tcp:split('tcp',','),udp:split('udp',','),proxy_tcp:split('proxy_tcp',','),proxy_udp:split('proxy_udp',','),log_rate:Number($('log_rate').value)}}
function fill(c){for(const k of ['mode','log_rate'])$(k).value=c[k];for(const k of ['interfaces','tcp','udp','proxy_tcp','proxy_udp'])$(k).value=(c[k]||[]).join(',');for(const k of ['regions','trusted','blocked'])$(k).value=(c[k]||[]).join('\n')}
async function api(url,method='GET',data){const r=await fetch(new URL(url.replace(/^\//,''),location.href),{method,credentials:'same-origin',headers:{'X-GeoWard-Request':'1','Content-Type':'application/json'},...(data?{body:JSON.stringify(data)}:{})});if(r.status===401){location.replace(location.pathname)}if(!r.ok){let e=Error((await r.text()).trim());e.status=r.status;throw e}return r.json()}
function message(s){$('status').textContent=s;$('toast').textContent=s}
async function run(fn){try{message('处理中…');await fn();message('完成（规则未经生产确认）')}catch(e){message(e.message);if(e.status===401)location.replace(location.pathname)}}
function empty(el,txt){el.replaceChildren();let d=document.createElement('div');d.className='empty';d.textContent=txt;el.append(d)}
function bars(id,rows){const el=$(id);if(!rows.length){empty(el,'暂无采样数据');return}el.replaceChildren();const max=Math.max(1,...rows.map(x=>x.count));rows.slice(0,12).forEach(x=>{const row=document.createElement('div');row.className='bar-row';const label=document.createElement('span');label.textContent=x.label;const bar=document.createElement('progress');bar.className='bar'+(x.count===max?' is-leading':'');bar.max=max;bar.value=x.count;bar.setAttribute('aria-label',x.label);const n=document.createElement('span');n.className='count';n.textContent=num(x.count);row.append(label,bar,n);el.append(row)})}
function table(id,head,rows){const el=$(id);if(!rows.length){empty(el,'暂无记录');return}el.replaceChildren();const t=document.createElement('table'),th=document.createElement('thead'),tr=document.createElement('tr');const numeric=new Set(['源端口','目标端口','状态','线索数','拦截数']);head.forEach(v=>{const c=document.createElement('th');c.textContent=v;c.scope='col';if(numeric.has(v))c.className='is-number';tr.append(c)});th.append(tr);t.append(th);const body=document.createElement('tbody');rows.forEach(line=>{const r=document.createElement('tr');line.forEach((v,i)=>{const td=document.createElement('td');td.textContent=v==null?'—':String(v);if(numeric.has(head[i]))td.className='is-number';if(head[i]==='结果'&&v==='界卫实际拦截')td.classList.add('outcome-blocked');r.append(td)});body.append(r)});t.append(body);el.append(t)}
function groupedCategories(rows){const grouped=new Map();for(const x of rows){const key=x.category;grouped.set(key,(grouped.get(key)||0)+x.count)}return Array.from(grouped,([category,count])=>({label:categoryNames[category]||category,count})).sort((a,b)=>b.count-a.count)}
function fmt(t){if(!t)return '—';const x=new Date(typeof t==='number'?t*1000:t);return isNaN(x)?'—':x.toLocaleString('zh-CN',{hour12:false})}
function render(){const n=netData,w=webData;
 $('netTotal').textContent=num(n?.sampled);
 $('stateText').textContent=w?.note?.startsWith('【合成演示数据')?'演示数据 · 非生产状态':'生产状态未核验';$('toast').dataset.demo=w?.note?.startsWith('【合成演示数据')?'true':'false';
 let totals=w?.totals||[];let sum=(k)=>totals.filter(x=>!k||x.outcome===k).reduce((s,x)=>s+x.count,0);
 $('webTotal').textContent=w?num(sum()):'—';$('webObserved').textContent=w?num(sum('observed')):'—';$('webBlocked').textContent=w?num(sum('blocked')):'—';
 $('lightState').textContent=totals.some(x=>x.mode==='light')?'有采样数据':'未获取数据';$('enhancedState').textContent=totals.some(x=>x.mode==='enhanced')?'有采样数据':'未获取数据';
 let cat=(w?.categories||[]);bars('overviewBars',groupedCategories(cat));
 $('coverage').textContent=w?'Web 快照：'+fmt(w.generated)+'；'+(w.note||''):(n?'网络快照：'+fmt(n.generated||n.at):'数据尚未载入。');
 bars('netBars',(n?.ports||[]).map(x=>({label:x.proto+':'+x.port,count:x.count})));bars('netReasons',(n?.reasons||[]).map(x=>({label:x.reason,count:x.count})));
 table('networkTable',['发生时间','来源 IP','源端口','目标端口','协议','接口','类别'],(n?.recent||[]).map(x=>[fmt(x.ts||x.at),x.src||x.source,x.sport,x.port,x.proto||x.protocol,x.iface,x.reason]));
 let subset=x=>webMode==='all'||x.mode===webMode;
 bars('webBars',groupedCategories(cat.filter(subset)));
 table('ipTable',['来源 IP','模式','线索数','拦截数'],(w?.ip_top||[]).filter(subset).slice(0,100).map(x=>[x.ip,x.mode,num(x.count),num(x.blocked)]));
 table('webTable',['发生时间','来源 IP','模式','请求','状态','结果','命中类别 / 规则'],(w?.details||[]).filter(subset).slice(0,100).map(x=>[fmt(x.at),x.ip,x.mode,(x.method||'')+' '+(x.path||''),x.status,outcomeText(x),(x.findings||[]).map(f=>categoryNames[f.category]||f.category).join('、')+' '+(x.rule_ids||[]).join(',')]));
 $('webCoverage').textContent=w?'快照：'+fmt(w.generated)+'；'+(w.note||''):'Web 采集与增强模式尚无可用统计快照。'
}
async function refresh(){
 const request=++statsRequest;
 const results=await Promise.allSettled([api('/api/stats?days='+days),api('/api/web-stats?days='+days)]);
 if(request!==statsRequest)return;
 netData=results[0].status==='fulfilled'?results[0].value:null;
 webData=results[1].status==='fulfilled'?results[1].value:null;
 render();
}
document.querySelectorAll('[data-days]').forEach(b=>b.onclick=()=>{
 if(days!==b.dataset.days){
  days=b.dataset.days;
  document.querySelectorAll('[data-days]').forEach(x=>x.classList.toggle('selected',x.dataset.days===days));
  netData=null;
  webData=null;
  render();
 }
 refresh();
});
document.querySelectorAll('[data-webmode]').forEach(b=>b.onclick=()=>{webMode=b.dataset.webmode;document.querySelectorAll('[data-webmode]').forEach(x=>x.classList.toggle('selected',x.dataset.webmode===webMode));render()});
async function loadAdmin(){const user=await api('/api/session');$('adminName').value=user.username;$('dbipCredit').hidden=user.geo_format!=='dbip';try{fill(await api('/api/draft'))}catch(e){if(e.status!==404)throw e}$('entryCurrent').value=(await api('/api/entry')).path;await refresh()}
$('connect').onclick=()=>run(async()=>{await api('/api/logout','POST',{});location.replace(location.pathname)});
$('refreshAdmin').onclick=()=>run(loadAdmin);
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
run(loadAdmin);
$('generate').onclick=()=>run(async()=>{const r=await api('/api/regions','POST',{Country:$('country').value,Province:$('province').value,City:$('city').value});$('regions').value=r.prefixes.join('\n')});
document.querySelectorAll('[data-preview]').forEach(b=>b.onclick=()=>run(async()=>{$('rules').textContent=(await api('/api/preview','POST',config())).rules;page('ports')}));
document.querySelectorAll('[data-save]').forEach(b=>b.onclick=()=>run(async()=>{$('rules').textContent=(await api('/api/draft','PUT',config())).rules;page('ports')}));

async function changeEntry(random){
 if(!window.confirm(random?'随机重置安全入口？旧入口立即失效。':'确认修改安全入口？旧入口立即失效。'))return;
 await run(async()=>{const value=$('entryValue').value.trim();const result=await api('/api/entry','POST',random?{random:true}:{value});if(!/^\/[A-Za-z0-9]{10,64}\/$/.test(result.path))throw Error('无效入口响应');location.replace(result.path)});
}
$('entrySave').onclick=()=>changeEntry(false);$('entryRandom').onclick=()=>changeEntry(true);
