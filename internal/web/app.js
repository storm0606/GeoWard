
const $=id=>document.getElementById(id),split=(id,sep)=>$(id).value.split(sep).map(x=>x.trim()).filter(Boolean);
const navNames={overview:'安全总览',geo:'地域防护',ports:'端口与协议',network:'网络威胁事件',web:'Web 攻击分析',settings:'系统设置'};
const categoryNames={'sensitive-file':'敏感文件探测','scanner':'扫描探测','path-traversal':'路径遍历','xss':'XSS 线索','sql-injection':'SQL 注入线索','command-injection':'命令注入线索','request-abuse':'认证失败/异常访问','protocol-anomaly':'协议异常','web-attack':'Web 攻击'};
const outcomeNames={passed:'未命中规则',observed:'日志线索',blocked:'界卫实际拦截',upstream_error:'源站错误',rejected:'请求限制'};
function outcomeText(x){return x.mode==='enhanced'&&x.outcome==='observed'?'观察命中／已转发':(outcomeNames[x.outcome]||x.outcome)}
let logsResetBusy=false,logsResetTimer=null,logsResetPrevious=null,logsResetPolls=0;
let days='1',webMode='all',netData=null,webData=null,statsRequest=0;
let ruleBusy=false;
let draftInterfaces=[],interfaceEdited=false,controlState=null,ipLocations={},geoPoll=null,pendingToken='',panelCurrent='local';
const num=v=>typeof v==='number'?v.toLocaleString('zh-CN'):'—';
function page(id){document.querySelectorAll('.page').forEach(p=>p.classList.toggle('active',p.id===id));document.querySelectorAll('[data-page]').forEach(b=>{if(b.dataset.page===id)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});$('currentPage').textContent=navNames[id]}
document.querySelectorAll('[data-page]').forEach(b=>b.onclick=()=>page(b.dataset.page));
document.querySelectorAll('[data-goto]').forEach(b=>b.onclick=()=>page(b.dataset.goto));
function config(){const hostWide=$('host_wide').checked;return {host_wide:!!hostWide,mode:$('mode').value,...($('mode').value==='observe'?{observe_basis:$('observeBasis').value||'deny'}:{}),interfaces:Array.from($('interfaces').selectedOptions||[],o=>o.value),regions:split('regions',/\r?\n/),trusted:split('trusted',/\r?\n/),blocked:split('blocked',/\r?\n/),tcp:hostWide?[]:split('tcp',','),udp:hostWide?[]:split('udp',','),proxy_tcp:split('proxy_tcp',','),proxy_udp:split('proxy_udp',','),log_rate:Number($('log_rate').value)}}
function hostWideFields(){$('tcp').disabled=$('udp').disabled=!!$('host_wide').checked}
$('host_wide').onchange=hostWideFields;
function updateObserveFields(){$('observeBasisBox').hidden=$('mode').value!=='observe';updateDraftModeNote()}
$('mode').onchange=()=>{if($('mode').value==='observe'&&['allow','deny'].includes(controlState?.mode))$('observeBasis').value=controlState.mode;updateObserveFields()};
function fill(c){$('host_wide').checked=!!c.host_wide;hostWideFields();for(const k of ['mode','log_rate'])$(k).value=c[k];$('observeBasis').value=c.observe_basis||'deny';updateObserveFields();draftInterfaces=c.interfaces||[];interfaceEdited=true;for(const k of ['tcp','udp','proxy_tcp','proxy_udp'])$(k).value=(c[k]||[]).join(',');for(const k of ['regions','trusted','blocked'])$(k).value=(c[k]||[]).join('\n')}
async function api(url,method='GET',data){const r=await fetch(new URL(url.replace(/^\//,''),location.href),{method,credentials:'same-origin',headers:{'X-GeoWard-Request':'1','Content-Type':'application/json'},...(data?{body:JSON.stringify(data)}:{})});if(r.status===401){location.replace(location.pathname)}if(!r.ok){let e=Error((await r.text()).trim());e.status=r.status;throw e}return r.json()}
function message(s){$('status').textContent=s;$('toast').textContent=s}
async function run(fn){try{message('处理中…');const result=await fn();message(typeof result==='string'?result:'完成')}catch(e){message(e.message);if(e.status===401)location.replace(location.pathname)}}
function empty(el,txt){el.replaceChildren();let d=document.createElement('div');d.className='empty';d.textContent=txt;el.append(d)}
function bars(id,rows){const el=$(id);if(!rows.length){empty(el,'暂无采样数据');return}el.replaceChildren();const max=Math.max(1,...rows.map(x=>x.count));rows.slice(0,12).forEach(x=>{const row=document.createElement('div');row.className='bar-row';const label=document.createElement('span');label.textContent=x.label;const bar=document.createElement('progress');bar.className='bar'+(x.count===max?' is-leading':'');bar.max=max;bar.value=x.count;bar.setAttribute('aria-label',x.label);const n=document.createElement('span');n.className='count';n.textContent=num(x.count);row.append(label,bar,n);el.append(row)})}
function table(id,head,rows){const el=$(id);if(!rows.length){empty(el,'暂无记录');return}el.replaceChildren();const t=document.createElement('table'),th=document.createElement('thead'),tr=document.createElement('tr');const numeric=new Set(['源端口','目标端口','状态','线索数','拦截数']);head.forEach(v=>{const c=document.createElement('th');c.textContent=v;c.scope='col';if(numeric.has(v))c.className='is-number';tr.append(c)});th.append(tr);t.append(th);const body=document.createElement('tbody');rows.forEach(line=>{const r=document.createElement('tr');line.forEach((v,i)=>{const td=document.createElement('td');td.textContent=v==null?'—':String(v);if(numeric.has(head[i]))td.className='is-number';if(head[i]==='结果'&&v==='界卫实际拦截')td.classList.add('outcome-blocked');r.append(td)});body.append(r)});t.append(body);el.append(t)}
function groupedCategories(rows){const grouped=new Map();for(const x of rows){const key=x.category;grouped.set(key,(grouped.get(key)||0)+x.count)}return Array.from(grouped,([category,count])=>({label:categoryNames[category]||category,count})).sort((a,b)=>b.count-a.count)}
function fmt(t){if(!t)return '—';const x=new Date(typeof t==='number'?t*1000:t);return isNaN(x)?'—':x.toLocaleString('zh-CN',{hour12:false})}
function render(){const n=netData,w=webData;
 $('lastLogsReset').textContent='上次清空：'+fmt(n?.reset_at||w?.reset_at);
 $('netTotal').textContent=num(n?.sampled);
 $('stateText').textContent=w?.note?.startsWith('【合成演示数据')?'演示数据 · 非生产状态':controlState?(controlState.pending?'规则待确认':controlState.mode==='observe'?'观察（不拦截）':controlState.mode==='unknown'?'模式未核实':controlState.active?'防护表已加载':'防护未启用'):'管理状态未读取';$('toast').dataset.demo=w?.note?.startsWith('【合成演示数据')?'true':'false';
 let totals=w?.totals||[];let sum=(k)=>totals.filter(x=>!k||x.outcome===k).reduce((s,x)=>s+x.count,0);
 $('webTotal').textContent=w?num(sum()):'—';$('webObserved').textContent=w?num(sum('observed')):'—';$('webBlocked').textContent=w?num(sum('blocked')):'—';
 $('lightState').textContent=totals.some(x=>x.mode==='light')?'有采样数据':'未获取数据';$('enhancedState').textContent=totals.some(x=>x.mode==='enhanced')?'有采样数据':'未获取数据';
 let cat=(w?.categories||[]);bars('overviewBars',groupedCategories(cat));
 $('coverage').textContent=w?'Web 快照：'+fmt(w.generated)+'；'+(w.note||''):(n?'网络快照：'+fmt(n.generated||n.at):'数据尚未载入。');
 bars('netBars',(n?.ports||[]).map(x=>({label:x.proto+(x.port>0?':'+x.port:''),count:x.count})));bars('netReasons',(n?.reasons||[]).map(x=>({label:x.reason,count:x.count})));
 table('networkTable',['发生时间','来源 IP','归属地','源端口','目标端口','协议','接口','类别'],(n?.recent||[]).map(x=>[fmt(x.ts||x.at),x.src||x.source,locationText(x.src||x.source),x.sport||'—',x.port||'—',x.proto||x.protocol,x.iface,x.reason]));
 let subset=x=>webMode==='all'||x.mode===webMode;
 bars('webBars',groupedCategories(cat.filter(subset)));
 table('ipTable',['来源 IP','归属地','模式','线索数','拦截数'],(w?.ip_top||[]).filter(subset).slice(0,100).map(x=>[x.ip,locationText(x.ip),x.mode,num(x.count),num(x.blocked)]));
 table('webTable',['发生时间','来源 IP','归属地','模式','请求','状态','结果','命中类别 / 规则'],(w?.details||[]).filter(subset).slice(0,100).map(x=>[fmt(x.at),x.ip,locationText(x.ip),x.mode,(x.method||'')+' '+(x.path||''),x.status,outcomeText(x),(x.findings||[]).map(f=>categoryNames[f.category]||f.category).join('、')+' '+(x.rule_ids||[]).join(',')]));
 $('webCoverage').textContent=w?'快照：'+fmt(w.generated)+'；'+(w.note||''):'Web 采集与增强模式尚无可用统计快照。'
}
async function refresh(){
 if(logsResetBusy)return;
 const request=++statsRequest;
 const results=await Promise.allSettled([api('/api/stats?days='+days),api('/api/web-stats?days='+days)]);
 if(request!==statsRequest)return;
 ipLocations={};
 netData=results[0].status==='fulfilled'?results[0].value:null;
 webData=results[1].status==='fulfilled'?results[1].value:null;
 render();lookupVisible(request);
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
async function loadAdmin(){const user=await api('/api/session');$('adminName').value=user.username;$('dbipCredit').hidden=user.geo_format!=='dbip';try{fill(await api('/api/draft'))}catch(e){if(e.status!==404)throw e}$('entryCurrent').value=(await api('/api/entry')).path;await Promise.allSettled([loadInterfaces(),loadGeo()]);await loadRule();await loadModules();await loadPanel();await loadLogsResetStatus();await refresh()}
$('connect').onclick=()=>run(async()=>{await api('/api/logout','POST',{});location.replace(location.pathname)});
$('refreshAdmin').onclick=()=>run(loadAdmin);
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
$('generate').onclick=()=>run(async()=>{const r=await api('/api/regions','POST',{Country:$('country').value,Province:$('province').value,City:$('city').value});$('regions').value=r.prefixes.join('\n');return '已生成 '+r.count+' 个地域网段，尚未应用'});
document.querySelectorAll('[data-preview]').forEach(b=>b.onclick=()=>run(async()=>{$('rules').textContent=(await api('/api/preview','POST',config())).rules;page('ports')}));
document.querySelectorAll('[data-save]').forEach(b=>b.onclick=()=>run(async()=>{$('rules').textContent=(await api('/api/draft','PUT',config())).rules;page('ports')}));

async function changeEntry(random){
 if(!window.confirm(random?'随机重置安全入口？旧入口立即失效。':'确认修改安全入口？旧入口立即失效。'))return;
 await run(async()=>{const value=$('entryValue').value.trim();const result=await api('/api/entry','POST',random?{random:true}:{value});if(!/^\/[A-Za-z0-9]{10,64}\/$/.test(result.path))throw Error('无效入口响应');location.replace(result.path)});
}
$('entrySave').onclick=()=>changeEntry(false);$('entryRandom').onclick=()=>changeEntry(true);

// 实际网卡由服务端发现，界面只允许选择存在的接口。
async function loadInterfaces(){
 try{
  const rows=await api('/api/interfaces'),el=$('interfaces');
  const previous=interfaceEdited?draftInterfaces:[];
  el.replaceChildren();
  for(const row of rows||[]){
   if(row.loopback)continue;
   const o=document.createElement('option');o.value=row.name;
   o.textContent=row.name+(row.recommended?' · 推荐公网出口':'')+(row.up?'':' · 未启用')+((row.addresses||[]).length?' · '+row.addresses.join('、'):'');
   o.selected=interfaceEdited?previous.includes(row.name):!!row.recommended;
   if(!row.up&&!o.selected)o.disabled=true;
   el.append(o);
  }
  $('interfacesNote').textContent=(rows||[]).some(x=>x.recommended)?'推荐接口依据服务器实际默认路由；确认保护范围后应用。':'未识别默认公网出口，请从实际网卡列表选择。';
 }catch(e){$('interfacesNote').textContent='读取失败：'+e.message;$('interfaces').replaceChildren()}
}
$('interfaces').onchange=()=>{interfaceEdited=true;draftInterfaces=Array.from($('interfaces').selectedOptions||[],o=>o.value)};
$('refreshInterfaces').onclick=()=>run(loadInterfaces);

// 地域库：固定官方源异步下载，手动文件流式上传；状态不把缺失当成零。
async function loadGeo(){
 try{
  const r=await api('/api/geo/source');const d=r.download||{};
  $('geoSourceState').textContent=d.running?'正在下载 / 校验':r.configured?'已配置':'未配置';
  const s=r.source||{};const files=(s.files||[]).map(f=>f.family+' · '+(f.rows||0).toLocaleString('zh-CN')+' 条 · '+(f.bytes/1048576).toFixed(1)+' MiB');
  $('geoSourceDetail').textContent=(r.configured?(s.origin||r.format||'本机配置')+' · '+(files.join('\n')||'启动时指定的数据源')+(s.updated_at?'\n导入时间：'+fmt(s.updated_at):''):'无可用数据库，请下载官方数据或上传。')+(d.error?'\n上次下载失败：'+d.error:'');
  $('dbipCredit').hidden=r.format!=='dbip';$('geoDownload').disabled=!!d.running;$('geoUpload').disabled=!!d.running;
  if(geoPoll!==null){clearTimeout(geoPoll);geoPoll=null}
  if(d.running)geoPoll=setTimeout(async()=>{await loadGeo();if(!$('geoDownload').disabled)await refresh()},2000);
 }catch(e){$('geoSourceState').textContent='不可用';$('geoSourceDetail').textContent=e.message}
}
$('geoRefresh').onclick=()=>run(loadGeo);
$('geoDownload').onclick=()=>run(async()=>{
 if(!window.confirm('从官方 ip2region 仓库下载 IPv4 与 IPv6 地域数据？下载和校验成功后才切换。'))return '已取消';
 await api('/api/geo/download','POST',{});await loadGeo();return '下载已启动，可继续浏览其他页面';
});
$('geoUpload').onclick=()=>run(async()=>{
 const file=$('geoFile').files[0];if(!file)throw Error('请先选择地域文件');
 const url=new URL('api/geo/source',location.href);url.searchParams.set('format',$('geoFormat').value);url.searchParams.set('family',$('geoFamily').value);
 $('geoUpload').disabled=true;
 try{const r=await fetch(url,{method:'POST',credentials:'same-origin',headers:{'X-GeoWard-Request':'1','Content-Type':'application/octet-stream'},body:file});if(!r.ok)throw Error((await r.text()).trim());await r.json();await loadGeo();await refresh();return '地域库已校验并生效'}finally{$('geoUpload').disabled=false}
});
const lookupNames={found:'',not_found:'无归属',not_configured:'未配置',index_building:'索引准备中',source_invalid:'源无效',source_unavailable:'暂不可用',source_ambiguous:'来源冲突'};
function locationLabel(entry){if(!entry)return '—';if(entry.location)return [entry.location.country,entry.location.province,entry.location.city].filter((x,i,a)=>x&&x!=='0'&&x!=='Reserved'&&a.indexOf(x)===i).join(' / ')||'未标注';return lookupNames[entry.status]||'—'}
function locationText(ip){return locationLabel(ipLocations[ip])}
async function lookupVisible(request,attempt=0){
 const ips=[...new Set([...(netData?.recent||[]).slice(0,100).map(x=>x.src||x.source),...(webData?.ip_top||[]).slice(0,100).map(x=>x.ip),...(webData?.details||[]).slice(0,100).map(x=>x.ip)].filter(Boolean))].slice(0,300);
 if(!ips.length)return;
 try{let result={};for(let i=0;i<ips.length;i+=100){if(request!==statsRequest)return;Object.assign(result,await api('/api/geo/lookup','POST',{ips:ips.slice(i,i+100)}))}if(request!==statsRequest)return;ipLocations=result;render();if(attempt<3&&Object.values(result).some(x=>x.status==='index_building'))setTimeout(()=>{if(request===statsRequest)lookupVisible(request,attempt+1)},1800)}catch(e){if(request===statsRequest)render()}
}
$('lookupButton').onclick=()=>run(async()=>{const ip=$('lookupIP').value.trim();if(!ip)throw Error('请输入 IP 地址');const r=await api('/api/geo/lookup','POST',{ips:[ip]});$('lookupResult').textContent=locationLabel(r[ip]);return '查询完成'});

// 所有特权操作统一走本机受限管理服务。根服务还会独立校验策略、权限和待确认窗口。
async function control(action,fields={}){const r=await api('/api/control','POST',{action,...fields});if(r.ok===false)throw Error(r.message||'操作失败');return r}
function logsResetFeedback(message,kind=''){$('logsResetFeedback').textContent=message;$('logsResetFeedback').dataset.kind=kind}
function scheduleLogsReset(){if(logsResetTimer!==null)clearTimeout(logsResetTimer);logsResetTimer=setTimeout(loadLogsResetStatus,1500)}
async function loadLogsResetStatus(){
 try{
  const s=(await control('logs-reset-status')).data||{};
  $('logsResetState').textContent=!s.available?'不可用':s.state==='running'?'清空中':s.state==='failed'?'失败':s.state==='complete'?'已完成':'就绪';
  if(!s.available){logsResetBusy=false;$('logsReset').disabled=true;if(logsResetPrevious!==null)logsResetFeedback('清空服务不可用，请通过 SSH 核对。','error');return}
  if(s.state==='running'||(s.state!=='failed'&&logsResetPrevious!==null&&String(s.run_id||'')===logsResetPrevious)){
   logsResetBusy=true;$('logsReset').disabled=true;
   ++statsRequest;netData=null;webData=null;ipLocations={};render();
   logsResetFeedback('正在清空并重建统计，请稍候。');
   if(++logsResetPolls<150)scheduleLogsReset();else{logsResetFeedback('清空耗时较长，请刷新查看运行状态。','error');}
   return;
  }
  const wasBusy=logsResetBusy;
  logsResetBusy=false;logsResetPrevious=null;logsResetPolls=0;$('logsReset').disabled=false;
  if(s.state==='failed')logsResetFeedback('清空未完成，请检查服务后重试；不会显示为成功。','error');
  else if(s.state==='complete'&&wasBusy)logsResetFeedback('已清空检测记录，新事件将重新开始统计。','success');
  if(wasBusy)await refresh();
 }catch(e){$('logsResetState').textContent='未读取';$('logsReset').disabled=true;logsResetFeedback('无法读取清空状态：'+e.message,'error');if(logsResetBusy&&++logsResetPolls<150)scheduleLogsReset();}
}
$('logsReset').onclick=async()=>{
 if(logsResetBusy)return;
 if(!window.confirm('确认清空所有界卫检测记录和统计？此操作不可撤销；原始系统及业务日志、防护配置不受影响。'))return;
 logsResetBusy=true;logsResetPolls=0;$('logsReset').disabled=true;logsResetFeedback('正在提交清空请求…');
 try{
  const r=await control('logs-reset',{params:{confirm:'CLEAR_DETECTION_RECORDS'}});
  logsResetPrevious=String(r.data?.previous_run_id||'');
  ++statsRequest;netData=null;webData=null;ipLocations={};render();scheduleLogsReset();
 }catch(e){logsResetBusy=false;logsResetFeedback(e.message,'error');await loadLogsResetStatus()}
};
const modeLabel={allow:'地域白名单（拦截）',deny:'地域黑名单（拦截）',observe:'观察（不拦截）',closed:'关闭',unknown:'未核实'};
function updateDraftModeNote(){
 const actual=controlState?.mode;
 $('draftModeNote').textContent=actual&&actual!=='unknown'&&actual!==$('mode').value?'草稿模式与实际规则不同；应用并确认后才生效。':'';
}
function updateRuleButtons(){
 const pending=!!controlState?.pending;
 document.querySelectorAll('[data-apply]').forEach(b=>b.disabled=ruleBusy||pending);
 $('disableRule').disabled=ruleBusy||pending;
 $('confirmRule').disabled=ruleBusy||!pending||!pendingToken;
 $('rollbackRule').disabled=ruleBusy||!pending;
}
function ruleFeedback(text,kind=''){document.querySelectorAll('[data-rule-feedback]').forEach(el=>{el.textContent=text;el.dataset.kind=kind})}
async function ruleAction(fn){
 if(ruleBusy)return;
 ruleBusy=true;updateRuleButtons();ruleFeedback('正在处理…');message('处理中…');
 try{
  const text=await fn();ruleFeedback(text||'完成','success');message(text||'完成');
 }catch(e){
  const text='未完成：'+e.message;ruleFeedback(text,'error');message(text);
  await loadRule();
 }finally{ruleBusy=false;updateRuleButtons()}
}
function updateRule(r){
 controlState=r;
 $('controlAvailability').textContent='管理服务已连接';
 const label=modeLabel[r.mode]||(r.active?'已加载，模式未核实':'未启用');
 $('protectionState').textContent=$('activeState').textContent=r.pending?'待确认 · '+label:label;
 $('actualMode').textContent='整机实际模式：'+label;
 $('panelGateMode').textContent='管理面板地域门禁：'+(modeLabel[r.panel_mode]||'未核实')+(r.mode==='observe'&&['allow','deny'].includes(r.panel_mode)?'（沿用已确认限制）':'');
 $('activeRules').textContent=r.status||'无生效规则';
 if(r.token)pendingToken=r.token;if(!r.pending){pendingToken='';$('sshVerified').checked=false}
 $('confirmTokenBox').hidden=!r.pending||!pendingToken;$('confirmToken').value=pendingToken;
 $('pendingState').textContent=r.pending?'待确认至 '+fmt(r.expires)+'。如无法连接，请等待独立自动回滚。':'无待确认操作';
 updateRuleButtons();updateDraftModeNote();
 $('ruleNotice').textContent=r.pending?'规则已临时生效，请先验证第二条独立 SSH 连接和业务，再确认。':'应用后必须在确认窗口内验证第二条独立 SSH 连接及业务，否则自动回滚。';
 render();
}
async function loadRule(){try{updateRule(await control('status'))}catch(e){$('controlAvailability').textContent='管理服务不可用';$('activeState').textContent='未读取';$('pendingState').textContent=e.message;$('protectionState').textContent='未读取';$('actualMode').textContent='整机实际模式：未核实';$('panelGateMode').textContent='管理面板地域门禁：未核实';controlState={...controlState,mode:'unknown',panel_mode:'unknown'};render()}}
async function applyRule(){
 if(ruleBusy)return;
 if(!window.confirm('应用将临时改变界卫网络规则。请保持真实 SSH 管理会话并将其来源纳入可信清单；随后验证第二条独立 SSH 连接。超时自动回滚。'))return;
 await ruleAction(async()=>{
  const p=config();if(!p.interfaces.length)throw Error('请先选择服务器实际网卡');
  await control('check',{policy:p});
  // 持久化用户明确拟应用的草稿，独立显示当前实际状态。刷新不再丢掉选择。
  await api('/api/draft','PUT',p);
  const res=await control('apply',{policy:p,ttl_seconds:Number($('confirmTTL').value)});
  if(res.token)pendingToken=res.token;updateRule({...res,pending:true});
  page('geo');await loadRule();return res.message||'规则已临时生效，等待确认';
 });
}
document.querySelectorAll('[data-apply]').forEach(b=>b.onclick=applyRule);
$('confirmRule').onclick=()=>ruleAction(async()=>{if(!$('sshVerified').checked)throw Error('请先通过第二条独立 SSH 连接验证业务');if(!pendingToken)throw Error('待确认令牌不可用，可在 SSH 终端确认');const res=await control('confirm',{token:pendingToken,ssh_verified:true});await loadRule();return res.message||'规则已确认'});
$('rollbackRule').onclick=()=>{if(window.confirm('撤销正在等待确认的规则？'))ruleAction(async()=>{await control('rollback');await loadRule();return '已撤销待确认变更；草稿仍保留'});};
$('disableRule').onclick=()=>{if(window.confirm('暂时停用界卫自己的地域防护？公网管理面板将关闭，不会修改其他防火墙表。'))ruleAction(async()=>{const res=await control('disable',{ttl_seconds:Number($('confirmTTL').value)});if(res.token)pendingToken=res.token;updateRule({...res,pending:true});await loadRule();return '待确认停用操作'});};
$('refreshRule').onclick=()=>run(loadRule);
$('addSSHPeers').onclick=()=>ruleAction(async()=>{const r=await control('ssh-peers');const ips=(r.data?.ips||[]);if(!ips.length)throw Error('当前未发现实际 SSH 连接，请建立 SSH 管理通道后重试');const entries=ips.map(ip=>ip.includes(':')?ip+'/128':ip+'/32');$('trusted').value=[...new Set([...split('trusted',/\r?\n/),...entries])].join('\n');$('sshPeersNote').textContent='已加入 '+entries.length+' 个实际 SSH 来源，尚未应用。';return '管理来源已加入草稿'});
function collectorButtons(row){const line=document.createElement('div');line.className='collector-row';const content=document.createElement('span');content.className='collector-label';content.textContent=row.name+(row.format?' · '+row.format:'')+' · '+(row.active?'运行中':row.enabled?'已启用':'已停止');line.append(content);const toolbar=document.createElement('div');toolbar.className='toolbar';for(const [label,action] of [['启动','collector-start'],['停止','collector-stop']]){const b=document.createElement('button');b.className='secondary';b.textContent=label;b.onclick=()=>run(async()=>{await control(action,{params:{name:row.name}});await loadModules();return '日志采集配置已更新'});toolbar.append(b)}line.append(toolbar);return line}
// WAF 表单在本地校验组合预算，服务端仍独立执行完整的安全校验。
const WAF_MIB=1048576,WAF_MAX_BUDGET=16*WAF_MIB;
let wafState=null,wafBusy=false;
function wafParams(){return {upstream:$('wafUpstream').value.trim(),mode:$('wafMode').value,body_limit:Number($('wafBody').value),concurrency:Number($('wafConcurrency').value),jpeg_upload_paths:$('wafJPEGPaths').value.trim(),trusted_proxy:$('wafProxy').checked,routed_away:$('wafAway').checked}}
function wafBudget(c){
 if(!Number.isInteger(c.body_limit)||c.body_limit<65536||c.body_limit>WAF_MAX_BUDGET||!Number.isInteger(c.concurrency)||c.concurrency<1||c.concurrency>32)return '请求体上限须为 64 KiB–16 MiB，并发须为 1–32 的整数。';
 if(c.body_limit*c.concurrency>WAF_MAX_BUDGET)return '请求体上限 × 并发超过 16 MiB；当前请求体最多允许 '+Math.floor(WAF_MAX_BUDGET/c.body_limit)+' 并发。';
 return '';
}
function showWAFBudget(){const c=wafParams(),error=wafBudget(c),el=$('wafBudget');el.dataset.kind=error?'error':'';el.textContent=error||'组合预算：'+Number((c.body_limit*c.concurrency/WAF_MIB).toFixed(2))+' / 16 MiB。';return error}
function wafFeedback(text,kind=''){const el=$('wafFeedback');el.textContent=text;el.dataset.kind=kind;}
function wafButtons(){const r=wafState;$('wafSave').disabled=wafBusy||!r?.waf_available;$('wafStart').disabled=wafBusy||!r?.waf_available||!r?.waf_configured||r?.waf_active;$('wafStop').disabled=wafBusy||!r?.waf_active;}
async function loadModules(){
 try{const r=(await control('modules-status')).data||{};wafState=r;$('wafStatus').textContent=r.waf_active?'运行中':r.waf_configured?'已配置':r.waf_available?'未配置':'未安装';
  $('wafNote').textContent=r.waf_available?'界卫不会修改现有业务路由。':'增强组件未安装。可通过 SSH 重新运行一键部署脚本并指定 --with-waf。';
  if(r.waf_mode)$('wafMode').value=r.waf_mode;
  const c=r.waf_config||{};if(c.upstream)$('wafUpstream').value=c.upstream;
  if(c.body_limit)$('wafBody').value=c.body_limit;
  if(c.concurrency)$('wafConcurrency').value=c.concurrency;
  $('wafJPEGPaths').value=c.jpeg_upload_paths||'';$('wafProxy').checked=!!c.trusted_proxy;$('wafAway').checked=false;showWAFBudget();
  const list=$('collectorList');list.replaceChildren();if(!(r.collectors||[]).length)list.textContent='未配置日志实例';else for(const row of r.collectors)list.append(collectorButtons(row));
  wafButtons();return true;
 }catch(e){wafState=null;wafButtons();$('wafStatus').textContent='未读取';$('collectorList').textContent=e.message;wafFeedback('读取配置失败：'+e.message,'error');return false;}
}
async function wafAction(action,params,success){
 if(wafBusy)return;
 wafBusy=true;wafButtons();wafFeedback('处理中…');
 try{await control(action,{params});const loaded=await loadModules();wafFeedback(loaded?success:success+'，但状态刷新失败，请手动刷新配置。',loaded?'success':'error');}
 catch(e){wafFeedback('操作失败：'+e.message,'error');}
 finally{wafBusy=false;wafButtons();}
}
$('wafBody').oninput=$('wafConcurrency').oninput=showWAFBudget;
$('refreshModules').onclick=()=>run(async()=>{if(!await loadModules())throw Error('读取配置失败，请查看模块提示');return '模块配置已刷新'});
$('wafSave').onclick=()=>{const params=wafParams(),error=showWAFBudget();if(params.jpeg_upload_paths){const paths=params.jpeg_upload_paths.split(',');if(paths.length>8||new Set(paths).size!==paths.length||paths.some(p=>p.length>200||!/^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(p))){wafFeedback('未保存：请填写最多 8 条不重复的规范 JPEG 上传路径，以逗号分隔。','error');return}}if(error){wafFeedback('未保存：'+error,'error');return}if(!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(params.upstream)||Number(params.upstream.split(':').at(-1))>65535){wafFeedback('未保存：请填写明确的本机 HTTP 源站端口。','error');return}return wafAction('waf-configure',params,'增强防护配置已保存。')};
$('wafStart').onclick=()=>wafAction('waf-start',{},'增强防护已启动。');
$('wafStop').onclick=()=>{if(!$('wafAway').checked){wafFeedback('请先将业务安全切回源站并确认。','error');return}return wafAction('waf-stop',{routed_away:true},'增强防护已停止。')};
$('collectorSave').onclick=()=>run(async()=>{await control('collector-configure',{params:{name:$('collectorName').value.trim(),log_path:$('collectorPath').value.trim(),format:$('collectorFormat').value}});await loadModules();return '日志实例配置已保存'});

function panelFields(){const mode=$('panelMode').value;$('panelPublicFields').hidden=mode==='local';$('panelManualFields').hidden=mode!=='manual';$('panelAutoFields').hidden=mode!=='auto'}
$('panelMode').onchange=panelFields;
async function loadPanel(){
 try{const r=(await control('panel-status')).data||{};panelCurrent=r.mode||'local';$('panelMode').value=panelCurrent;$('panelTLSState').textContent=panelCurrent==='local'?'仅本机 / SSH 隧道':panelCurrent==='auto'?'自动证书':'手动证书';
  for(const [key,id] of [['host','panelHost'],['port','panelPort'],['cert_path','panelCert'],['key_path','panelKey'],['email','panelEmail'],['webroot','panelWebroot']])if(r[key])$(id).value=r[key];
  $('certbotNote').textContent=r.auto_available?'Certbot 已可用。':'Certbot 未安装。可通过 SSH 执行 geowardctl install-certbot --yes。';
  $('panelRenew').hidden=panelCurrent!=='auto';$('panelTLSDetail').textContent=(r.listen?'监听：'+r.listen:'')+(r.expires?'\n证书有效期至：'+fmt(r.expires):'');panelFields();
 }catch(e){$('panelTLSState').textContent='未读取';$('panelTLSDetail').textContent=e.message;panelFields()}
}
$('panelSave').onclick=()=>run(async()=>{
 const mode=$('panelMode').value;if(mode!=='local'&&!$('panelHost').value.trim())throw Error('请填写实际面板域名');if(mode==='manual'&&(!$('panelCert').value.trim()||!$('panelKey').value.trim()))throw Error('请填写证书和私钥文件路径');if(mode==='auto'&&!$('panelTerms').checked)throw Error('请先阅读并同意证书订户协议');
 if(!window.confirm(mode==='local'?'恢复本机访问？需要通过 SSH 隧道重新登录。':'配置 HTTPS 需要重启管理面板，请先验证已确认的地域策略和 SSH 恢复通道。'))return '已取消';
 const params={mode};if(mode!=='local'){params.host=$('panelHost').value.trim();params.port=Number($('panelPort').value)}if(mode==='manual'){params.cert_path=$('panelCert').value.trim();params.key_path=$('panelKey').value.trim()}if(mode==='auto'){params.email=$('panelEmail').value.trim();params.webroot=$('panelWebroot').value.trim();params.accept_terms=$('panelTerms').checked}
 try{await control('panel-configure',{params});await loadPanel();return '证书配置已提交，若服务重启请使用新地址与原安全入口重新连接'}catch(e){if(e.name==='TypeError')throw Error('面板连接中断：请从 SSH 核实配置和服务状态，再使用新 HTTPS 地址访问。');throw e}
});
$('panelRenew').onclick=()=>run(async()=>{await control('panel-renew',{params:{}});await loadPanel();return '已检查证书续期'});
run(loadAdmin);
