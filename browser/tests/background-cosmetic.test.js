'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function load({ paused = [], response }) {
  const inserted = [];
  const native = [];
  let onMessage;
  const listener = () => ({ addListener() {} });
  const port = {
    onMessage: { addListener: (f) => (onMessage = f) },
    onDisconnect: { addListener() {} },
    postMessage(msg) {
      native.push(msg.request);
      const data = msg.request.cmd === 'cosmetic' ? response : { revision: 1, rules: [], total: 0 };
      queueMicrotask(() => onMessage({ id: msg.id, response: { type: 'ok', data } }));
    },
  };
  let runtimeListener;
  const chrome = {
    runtime: { connectNative: () => port, onMessage: { addListener: (f) => (runtimeListener = f) }, onInstalled: listener(), onStartup: listener(), getManifest: () => ({ version: '0' }) },
    storage: { local: { get: async () => ({ pausedSites: paused, revision: 1 }), set: async () => {} } },
    scripting: { insertCSS: async (d) => inserted.push(d), executeScript: async () => {} },
    webNavigation: { onCommitted: listener(), onBeforeNavigate: listener() },
    tabs: { onRemoved: listener(), update: async () => {} },
    alarms: { create() {}, onAlarm: listener() },
    declarativeNetRequest: { getDynamicRules: async () => [], updateDynamicRules: async () => {} },
  };
  const context = vm.createContext({ chrome, navigator: { userAgent: 'Chrome' }, console, setTimeout, clearTimeout, queueMicrotask, URL });
  for (const file of ['scriptlets.js', 'debounce.js', 'cosmetic-css.js', 'background.js']) {
    vm.runInContext(fs.readFileSync(`${__dirname}/../common/${file}`, 'utf8'), context, { filename: file });
  }
  const send = (msg, sender = { tab: { id: 9 }, frameId: 4, url: 'https://example.com/a' }) =>
    new Promise((resolve) => assert.equal(runtimeListener(msg, sender, resolve), true));
  return { inserted, cosmeticCalls: () => native.filter((r) => r.cmd === 'cosmetic'), send };
}

const style = { selector: '.box', declarations: 'display:block!important' };

test('real background inserts native styles as USER CSS for the sender frame', async () => {
  const b = load({ response: { selectors: [], styles: [style, { selector: '.bad', declarations: 'background:url(x)' }] } });
  await b.send({ type: 'cosmetic', complex: true });
  assert.equal(b.inserted.length, 1);
  assert.equal(b.inserted[0].css, '.box{display:block!important}');
  assert.equal(b.inserted[0].origin, 'USER');
  assert.deepEqual(JSON.parse(JSON.stringify(b.inserted[0].target)), { tabId: 9, frameIds: [4] });
});

test('cached first-request answers keep styles without another native call', async () => {
  const b = load({ response: { selectors: ['.ad'], styles: [style] } });
  await b.send({ type: 'cosmetic', complex: true });
  await b.send({ type: 'cosmetic', complex: true });
  assert.equal(b.cosmeticCalls().length, 1);
  assert.equal(b.inserted.length, 2);
  assert.equal(b.inserted[1].css, '.ad{display:none!important}\n.box{display:block!important}');
});

test('paused sites make no native cosmetic call and inject nothing', async () => {
  const b = load({ paused: ['example.com'], response: { selectors: ['.ad'], styles: [style] } });
  await b.send({ type: 'cosmetic', complex: true });
  assert.equal(b.cosmeticCalls().length, 0);
  assert.equal(b.inserted.length, 0);
});

test('only unsafe styles or empty results inject nothing', async () => {
  for (const response of [{ selectors: [], styles: [{ selector: '.x', declarations: 'color:red' }] }, { selectors: [], styles: [] }]) {
    const b = load({ response });
    await b.send({ type: 'cosmetic', complex: true });
    assert.equal(b.inserted.length, 0);
  }
});
