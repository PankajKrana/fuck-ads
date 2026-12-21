'use strict';

/** Render only inert cosmetic data, never a stylesheet supplied by a list. */
function fuckAdsCosmeticCss(selectors, styles) {
  function validSelector(s) {
    if (typeof s !== 'string' || !s || s.length > 4096 || /[\\{};@\x00-\x1f\x7f]/.test(s) || s.includes('/*') || s.includes('*/')) return false;
    if (/:(?:style|has-text|contains|xpath|upward|remove|matches-[a-z-]+|watch-attr|if|if-not|others|min-text-length|nth-ancestor|shadow-dom|spath)\b|:-abp-/i.test(s)) return false;
    let quote = '', parens = 0, brackets = 0;
    for (const c of s) {
      if (quote) { if (c === quote) quote = ''; continue; }
      if (c === '"' || c === "'") quote = c;
      else if (c === '(') parens++;
      else if (c === ')') parens--;
      else if (c === '[') brackets++;
      else if (c === ']') brackets--;
      if (parens < 0 || brackets < 0) return false;
    }
    return !quote && parens === 0 && brackets === 0;
  }
  function declarations(s) {
    if (typeof s !== 'string' || s.length > 8192 || /[\\{}@\x00-\x1f\x7f]/.test(s) || s.includes('/*') || s.includes('*/')) return null;
    const result = [];
    for (const part of s.split(';')) {
      if (!part.trim()) continue;
      const match = /^\s*([a-z-]+)\s*:\s*([a-z-]+)\s*(!important)?\s*$/i.exec(part);
      if (!match) return null;
      const [, rawProperty, rawValue, important] = match;
      const property = rawProperty.toLowerCase(), value = rawValue.toLowerCase();
      const values = property === 'display' ? ['none', 'block', 'inline', 'inline-block', 'contents', 'flex', 'grid']
        : property === 'visibility' ? ['hidden', 'collapse', 'visible']
        : ['overflow', 'overflow-x', 'overflow-y'].includes(property) ? ['hidden', 'clip', 'visible', 'auto', 'scroll'] : [];
      if (!values.includes(value)) return null;
      result.push(`${property}:${value}${important ? '!important' : ''}`);
    }
    return result.length ? result.join(';') : null;
  }
  const rules = [];
  for (const s of (Array.isArray(selectors) ? selectors : []).slice(0, 4000)) {
    if (validSelector(s)) rules.push(`${s}{display:none!important}`);
  }
  for (const style of (Array.isArray(styles) ? styles : []).slice(0, 4000)) {
    if (!style || !validSelector(style.selector)) continue;
    const body = declarations(style.declarations);
    if (body) rules.push(`${style.selector}{${body}}`);
  }
  return rules.join('\n');
}
