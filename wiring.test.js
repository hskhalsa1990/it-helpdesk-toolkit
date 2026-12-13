// Static wiring checks: catch mismatches between main.js, preload.js, renderer.js and index.html
// that the pure-function tests cannot see (missing handlers, misspelled ids, unimported Electron APIs).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const read = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const main = read('main.js');
const preload = read('preload.js');
const renderer = read('renderer.js');
const html = read('index.html');

const uniq = a => [...new Set(a)];
const all = (re, text, i = 1) => [...text.matchAll(re)].map(m => m[i]);

test('every channel the preload invokes has a handler in main.js', () => {
  const invoked = uniq(all(/ipcRenderer\.invoke\('([^']+)'/g, preload));
  const handled = new Set(all(/ipcMain\.handle\('([^']+)'/g, main));
  assert.ok(invoked.length > 20, 'expected many preload channels');
  assert.deepEqual(invoked.filter(c => !handled.has(c)), []);
});

test('every main.js handler is reachable from the preload', () => {
  const invoked = new Set(all(/ipcRenderer\.invoke\('([^']+)'/g, preload));
  const handled = uniq(all(/ipcMain\.handle\('([^']+)'/g, main));
  assert.deepEqual(handled.filter(c => !invoked.has(c)), []);
});

test('every window.helpdesk method the renderer calls is exposed by the preload', () => {
  const exposed = new Set(all(/^\s{2}(\w+):/gm, preload.slice(preload.indexOf('exposeInMainWorld'))));
  const used = uniq(all(/window\.helpdesk\.(\w+)/g, renderer));
  assert.ok(used.length > 20, 'expected many renderer calls');
  assert.deepEqual(used.filter(n => !exposed.has(n)), []);
});

test('every element id the renderer looks up exists in index.html, once', () => {
  const ids = uniq(all(/getElementById\('([^']+)'\)/g, renderer));
  const inHtml = all(/\bid="([^"]+)"/g, html);
  assert.deepEqual(ids.filter(id => !inHtml.includes(id)), []);
  const dupes = uniq(inHtml.filter((id, i) => inHtml.indexOf(id) !== i));
  assert.deepEqual(dupes, []);
});

test('Electron APIs used in main.js are imported', () => {
  const imported = new Set(all(/const \{([^}]+)\} = require\('electron'\)/g, main).flatMap(s => s.split(',').map(x => x.trim())));
  for (const api of ['app', 'BrowserWindow', 'ipcMain', 'dialog', 'Notification', 'session', 'shell', 'clipboard', 'Menu', 'Tray', 'nativeTheme', 'screen']) {
    const used = new RegExp(`(^|[^\\w.'"])${api}\\.`, 'm').test(main) || new RegExp(`new ${api}\\(`).test(main);
    if (used) assert.ok(imported.has(api), `${api} is used in main.js but not imported`);
  }
});

test('Node modules used in main.js are required', () => {
  for (const mod of ['fs', 'path', 'os', 'net', 'dns', 'https', 'http', 'crypto', 'dgram']) {
    if (new RegExp(`(^|[^\\w.'"])${mod}\\.\\w+`, 'm').test(main.replace(/\/\/.*$/gm, ''))) {
      assert.match(main, new RegExp(`const ${mod}\\b|const \\{[^}]*\\} = require\\('${mod}'\\)|const ${mod} = require`), `${mod} is used in main.js but not required`);
    }
  }
});
