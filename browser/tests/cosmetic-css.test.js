'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(`${__dirname}/../common/cosmetic-css.js`, 'utf8'), context);
const css = (selectors = [], styles = []) => context.fuckAdsCosmeticCss(selectors, styles);

test('renders hiding and finite layout styles', () => {
  assert.equal(css(['.ad'], [{ selector: '.box', declarations: 'display: block !important; visibility: hidden' }]), '.ad{display:none!important}\n.box{display:block!important;visibility:hidden}');
});
test('rejects hostile declarations and selectors without dropping valid neighbors', () => {
  for (const declarations of ['background:url(https://evil)', '--x:none', 'display:n\\one', 'display:/*x*/none', 'display:none}body{display:none', '@import:x', 'opacity:0', '', 'display:var(--x)', 'display:none!important!important']) {
    assert.equal(css([], [{ selector: '.box', declarations }]), '', declarations);
  }
  for (const selector of ['a}body{', '@import x', '.a\\x', '.a/*x*/', '.a:style(display:none)', '.a:has-text(x)', '.a[', '.a\n']) {
    assert.equal(css([], [{ selector, declarations: 'display:none' }]), '', selector);
  }
  assert.equal(css([], [{selector:'.ok',declarations:'overflow:hidden'}, {selector:'.bad',declarations:'color:red'}]), '.ok{overflow:hidden}');
});
test('handles malformed native results and empty or disabled results safely', () => {
  assert.equal(css(null, null), '');
  assert.equal(css([], [null, {}, {selector: 1, declarations:'display:none'}]), '');
  assert.equal(css(), '');
});

test('background delivers styles-only native results as user-origin CSS and honors pauses', async () => {
  const insertions = [];
  let paused = false;
  let nativeCalls = 0;
  const backgroundContext = vm.createContext({
    api: { scripting: { insertCSS: async (details) => insertions.push(details) } },
    hostnameOf: () => 'example.com',
    isPaused: () => paused,
    getState: async () => ({ pausedSites: [] }),
    call: async () => { nativeCalls++; return {data: {selectors: [], styles: [{selector: '.box', declarations: 'display:block'}]}}; },
  });
  vm.runInContext(fs.readFileSync(`${__dirname}/../common/cosmetic-css.js`, 'utf8'), backgroundContext);
  const source = fs.readFileSync(`${__dirname}/../common/background.js`, 'utf8');
  const start = source.indexOf('const cosmeticCache');
  const end = source.indexOf('// Messages from content scripts', start);
  vm.runInContext(source.slice(start, end), backgroundContext);
  const sender = {tab: {id: 7}, frameId: 3, url: 'https://example.com/'};
  await backgroundContext.cosmetic(sender, {complex: true});
  assert.equal(insertions.length, 1);
  assert.equal(insertions[0].css, '.box{display:block}');
  assert.equal(insertions[0].origin, 'USER');
  assert.equal(insertions[0].target.frameIds[0], 3);
  paused = true;
  await backgroundContext.cosmetic(sender, {complex: true});
  assert.equal(insertions.length, 1);
  assert.equal(nativeCalls, 1);
});
