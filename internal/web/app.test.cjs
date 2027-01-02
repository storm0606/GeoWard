const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {setImmediate: nextTurn} = require('node:timers/promises');
const test = require('node:test');
const vm = require('node:vm');

test('切换统计范围后只展示最新请求的结果', async () => {
  const element = () => ({
    dataset: {},
    value: '',
    append() {},
    replaceChildren() {},
    classList: {toggle() {}},
  });
  const buttons = ['1', '7', '30'].map(days => ({...element(), dataset: {days}}));
  const elements = new Map();
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
  };
  const requests = [];
  let brokerInflight=0, brokerMaximum=0;
  const response = data => ({ok: true, json: async () => data});
  const context = {
    document: {
      getElementById,
      createElement: element,
      querySelectorAll: selector => selector === '[data-days]' ? buttons : [],
    },
    window: {addEventListener() {}},
    location: new URL('http://127.0.0.1:8787/TestEntry1234/'),
    URL,
    fetch: async url => {
      if (url.pathname.endsWith('/api/session')) return response({username: 'test'});
      if (url.pathname.endsWith('/api/draft')) return {ok: false, status: 404, text: async () => ''};
      if (url.pathname.endsWith('/api/entry')) return response({path: '/TestEntry1234/'});
      if (url.pathname.endsWith('/api/interfaces')) return response([]);
      if (url.pathname.endsWith('/api/geo/source')) return response({configured:false,download:{running:false}});
      if (url.pathname.endsWith('/api/control')) {
        brokerInflight++;brokerMaximum=Math.max(brokerMaximum,brokerInflight);
        await nextTurn();brokerInflight--;
        return response({ok:true,data:{},active:false,pending:false});
      }
      return new Promise(resolve => requests.push({
        days: url.searchParams.get('days'),
        isWeb: url.pathname.endsWith('/api/web-stats'),
        resolve,
      }));
    },
  };
  const script = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
  vm.runInNewContext(script, context);
  const finish = async days => {
    const matching = requests.filter(r => r.days === days);
    assert.equal(matching.length, 2);
    for (const r of matching) {
      r.resolve(response(r.isWeb ? {totals: [{count: Number(days)}]} : {sampled: Number(days)}));
    }
    await nextTurn();
  };
  for(let i=0;i<20&&requests.filter(r=>r.days==='1').length<2;i++) await nextTurn();
  assert.equal(brokerMaximum,1,'管理代理只允许单操作，初始状态读取不得争抢');
  await finish('1');
  buttons[1].onclick();
  buttons[2].onclick();
  assert.equal(getElementById('netTotal').textContent, '—');
  await finish('30');
  await finish('7');
  assert.equal(getElementById('netTotal').textContent, '30');
  assert.equal(getElementById('webTotal').textContent, '30');
});

test('增强 WAF 保存就地反馈，组合超限不发请求，成功、后端失败与启动状态分离', async () => {
  const element=()=>({dataset:{},value:'',checked:false,append(){},replaceChildren(){},classList:{toggle(){}}});
  const elements=new Map();
  const getElementById=id=>{if(!elements.has(id))elements.set(id,element());return elements.get(id)};
  const $=getElementById;
  $('wafBody').value='1048576';$('wafConcurrency').value='4';$('wafMode').value='observe';
  let config=null,mode='ok',saves=0,starts=0,pending=null;
  const response=data=>({ok:true,json:async()=>data});
  const ctx={document:{getElementById,createElement:element,querySelectorAll:()=>[]},window:{addEventListener(){}},location:new URL('http://127.0.0.1:8787/TestEntry1234/'),URL,
    fetch:async(url,opts)=>{
      const endpoint=url.pathname.split('/api/')[1];
      if(endpoint==='session')return response({username:'test'});
      if(endpoint==='draft')return {ok:false,status:404,text:async()=>''};
      if(endpoint==='entry')return response({path:'/TestEntry1234/'});
      if(endpoint==='interfaces')return response([]);
      if(endpoint==='geo/source')return response({configured:false,download:{running:false}});
      if(endpoint==='control'){
        const {action,params}=JSON.parse(opts.body);
        if(action==='modules-status')return response({ok:true,data:{waf_available:true,waf_configured:!!config,waf_active:false,waf_config:config||{},collectors:[]}});
        if(action==='waf-configure'){saves++;if(mode==='reject')return response({ok:false,message:'服务账户配置检查失败'});if(mode==='pending')await new Promise(resolve=>{pending=resolve});config=params;return response({ok:true});}
        if(action==='waf-start')starts++;
        return response({ok:true,data:{}});
      }
      return response({});
    }};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'app.js'),'utf8'),ctx);
  for(let i=0;i<20&&$('wafStatus').textContent!=='未配置';i++)await nextTurn();
  assert.equal($('wafStatus').textContent,'未配置');
  assert.equal($('wafStart').disabled,true);
  $('wafUpstream').value='http://127.0.0.1:8080';$('wafBody').value='5242880';$('wafConcurrency').value='4';
  $('wafConcurrency').oninput();assert.match($('wafBudget').textContent,/最多允许 3 并发/);
  await $('wafSave').onclick();assert.equal(saves,0);assert.match($('wafFeedback').textContent,/未保存/);assert.equal($('wafFeedback').dataset.kind,'error');
  $('wafConcurrency').value='3';$('wafConcurrency').oninput();assert.match($('wafBudget').textContent,/15 \/ 16 MiB/);
  $('wafJPEGPaths').value='/api/*';await $('wafSave').onclick();assert.equal(saves,0);assert.match($('wafFeedback').textContent,/JPEG 上传路径/);
  $('wafJPEGPaths').value='/api/image,/api/photo';
  mode='pending';const saving=$('wafSave').onclick();assert.equal($('wafSave').disabled,true);assert.match($('wafFeedback').textContent,/处理中/);await $('wafSave').onclick();assert.equal(saves,1);pending();await saving;
  assert.equal(config.jpeg_upload_paths,'/api/image,/api/photo');assert.equal($('wafJPEGPaths').value,config.jpeg_upload_paths);assert.equal($('wafStatus').textContent,'已配置');assert.equal($('wafFeedback').dataset.kind,'success');assert.match($('wafFeedback').textContent,/已保存/);assert.equal(starts,0);assert.equal($('wafStart').disabled,false);
  mode='reject';await $('wafSave').onclick();assert.equal(saves,2);assert.match($('wafFeedback').textContent,/服务账户配置检查失败/);assert.equal($('wafFeedback').dataset.kind,'error');assert.equal($('wafSave').disabled,false);
});
