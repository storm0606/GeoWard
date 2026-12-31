const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {setImmediate: nextTurn} = require('node:timers/promises');
const test = require('node:test');
const vm = require('node:vm');

test('切换统计范围后只展示最新请求的结果', async () => {
  const element = () => ({
    dataset: {},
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
  await nextTurn();
  await finish('1');
  buttons[1].onclick();
  buttons[2].onclick();
  assert.equal(getElementById('netTotal').textContent, '—');
  await finish('30');
  await finish('7');
  assert.equal(getElementById('netTotal').textContent, '30');
  assert.equal(getElementById('webTotal').textContent, '30');
});
