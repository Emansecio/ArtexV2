#!/usr/bin/env node
/*
 * runtime_harvest.js <config.json>
 *
 * Reference template — not a turnkey product. Adjust config.json and the in-script logic for the target site before running:
 *   cookies/localStorage, neutralize fields, stubs structure, loginUrlPattern, apiPattern
 *
 * Drives a headless browser through an authorized SPA to capture the live API
 * surface (method + url + body) by defeating three client-side gates:
 *   1. render gate    -> inject fake auth state (cookies / localStorage)
 *   2. interceptor gate-> rewrite the "unauthorized" code field to success
 *   3. content gate   -> stub the menu/permission endpoint with a full-feature payload
 *
 * Requires patchright + a Chromium/Chrome binary (cd scripts && npm install,
 * or falls back to tools/patchright-mcp/node_modules/patchright).
 *
 * config.json schema (all fields optional except baseUrl):
 * {
 *   "baseUrl": "https://target/",
 *   "chromium": "/usr/bin/chromium",            // optional; auto-detected across macOS/Linux/Windows, or env CHROMIUM / CHROME_PATH / PATCHRIGHT_EXECUTABLE_PATH
 *   "cookies":   [{"name":"auth","value":"b64json:{\"id\":1,\"username\":\"admin\"}"}],
 *   "localStorage": {"token":"x","isLogin":"1"},
 *   "neutralize": { "fields":["response_code","code","errno","ret"], "success":0,
 *                   "flags":{"success":true,"message":"ok"} },
 *   "forward": true,                            // forward real req then rewrite code; false = offline stub
 *   "loginUrlPattern": "/login",               // navigations matching this are suppressed as a fallback
 *   "stubs": [ {"match":"permission|menu|role", "body": { ...full-feature menu... }} ],
 *   "routes": ["/dashboard","/device", ...],   // from routes.txt or the forged menu
 *   "apiPattern": "/api/|/rest/|/graphql",      // what counts as an API call to record
 *   "proxy": "http://127.0.0.1:8080",           // optional; also HTTP_PROXY / HTTPS_PROXY (supports user:pass and socks5://)
 *   "waitUntil": "domcontentloaded",            // prefer over networkidle for large SPAs
 *   "routeTimeout": 12000,
 *   "waitMs": 1200, "perRouteMs": 900, "headless": true
 * }
 */
const fs = require('fs');
const path = require('path');

let chromium;
try {
  ({ chromium } = require('patchright'));
} catch (err) {
  const fallbackPath = path.resolve(__dirname, '../../../tools/patchright-mcp/node_modules/patchright');
  try {
    ({ chromium } = require(fallbackPath));
  } catch (fallbackErr) {
    console.error(
      `[!] patchright not found: run \`cd <skill_dir>/scripts && npm install\` (or ensure tools/patchright-mcp has dependencies installed). Error: ${err.message}`,
    );
    process.exit(1);
  }
}

function detectChromium(configured) {
  if (configured) return configured;
  for (const k of ['CHROMIUM', 'CHROME_PATH', 'PATCHRIGHT_EXECUTABLE_PATH']) {
    if (process.env[k] && process.env[k].trim()) return process.env[k].trim();
  }
  const candidates = process.platform === 'darwin'
    ? [
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        '/Applications/Chromium.app/Contents/MacOS/Chromium',
        '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
        '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      ]
    : process.platform === 'win32'
      ? [
          'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
          'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
          path.join(process.env.LOCALAPPDATA || '', 'Google\\Chrome\\Application\\chrome.exe'),
          'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
          'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
        ]
      : [
          '/usr/bin/chromium',
          '/usr/bin/chromium-browser',
          '/usr/bin/google-chrome',
          '/usr/bin/google-chrome-stable',
          '/snap/bin/chromium',
        ];
  for (const p of candidates) {
    if (p && fs.existsSync(p)) return p;
  }
  return undefined;
}

function buildProxyConfig(rawProxy) {
  const raw = String(rawProxy || '').trim();
  if (!raw) return null;
  try {
    const pu = new URL(raw);
    const cfg = { server: `${pu.protocol}//${pu.host}` };
    if (pu.username) cfg.username = decodeURIComponent(pu.username);
    if (pu.password) cfg.password = decodeURIComponent(pu.password);
    return cfg;
  } catch {
    return { server: raw };
  }
}

function loadCfg(p) {
  const c = JSON.parse(fs.readFileSync(p, 'utf8'));
  c.baseUrl || (() => { throw new Error('config.baseUrl required'); })();
  c.chromium = detectChromium(c.chromium);
  c.neutralize = c.neutralize || { fields: ['response_code', 'code', 'errno', 'ret', 'status'], success: 0, flags: { success: true } };
  c.forward = c.forward !== false;
  c.apiPattern = new RegExp(c.apiPattern || '/api/|/rest/|/service/|/graphql|/gateway/');
  c.loginUrlPattern = c.loginUrlPattern || '/login';
  c.routes = c.routes || ['/'];
  c.waitMs = c.waitMs || 1200;
  c.perRouteMs = c.perRouteMs || 900;
  c.headless = c.headless !== false;
  const rawWaitUntil = c.waitUntil || 'domcontentloaded';
  c.waitUntil = (rawWaitUntil === 'networkidle2' || rawWaitUntil === 'networkidle0') ? 'networkidle' : rawWaitUntil;
  c.routeTimeout = c.routeTimeout || 12000;
  c.captureResponses = c.captureResponses !== false; // record response body samples (forward mode)
  c.recordWs = c.recordWs !== false;                 // record WebSocket frames + SSE endpoints
  c.respMax = c.respMax || 600;                       // truncation length for captured bodies
  c.proxy = c.proxy || process.env.HTTP_PROXY || process.env.HTTPS_PROXY || '';
  (c.stubs || []).forEach(s => { s._re = new RegExp(s.match); });
  return c;
}

function cookieValue(v) {
  if (typeof v === 'string' && v.startsWith('b64json:'))
    return Buffer.from(v.slice(8)).toString('base64');
  if (typeof v === 'string' && v.startsWith('json:'))
    return v.slice(5);
  return v;
}

function neutralize(txt, n) {
  try {
    const j = JSON.parse(txt);
    if (j && typeof j === 'object') {
      for (const f of n.fields) if (f in j) j[f] = n.success;
      Object.assign(j, n.flags || {});
      return JSON.stringify(j);
    }
  } catch (e) {}
  return txt;
}

(async () => {
  const cfgPath = process.argv[2] || 'config.json';
  const cfg = loadCfg(cfgPath);
  const origin = new URL(cfg.baseUrl).origin;
  const host = new URL(cfg.baseUrl).hostname;
  const rec = [];           // {m,u,b,resp,ct}
  const chunks = new Set();
  const ws = [];            // {url,dir,data}  WebSocket frames
  const sse = new Set();    // SSE (text/event-stream) endpoints

  const browser = await chromium.launch({
    executablePath: cfg.chromium,
    headless: cfg.headless,
    proxy: buildProxyConfig(cfg.proxy) || undefined,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });

  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();

    // ---- WebSocket frame capture via CDP (fetch/XHR interception can't see WS) ----
    if (cfg.recordWs) {
      try {
        const cdp = await context.newCDPSession(page);
        await cdp.send('Network.enable');
        const wsUrl = {}; // requestId -> url
        cdp.on('Network.webSocketCreated', e => { wsUrl[e.requestId] = e.url; });
        const onFrame = dir => e => {
          const p = e.response && e.response.payloadData;
          if (p != null) ws.push({ url: (wsUrl[e.requestId] || '').replace(origin, ''), dir, data: String(p).slice(0, cfg.respMax) });
        };
        cdp.on('Network.webSocketFrameSent', onFrame('send'));
        cdp.on('Network.webSocketFrameReceived', onFrame('recv'));
      } catch (e) { console.log('[ws] CDP capture unavailable:', e.message); }
    }

    // inject localStorage on every document
    if (cfg.localStorage) {
      await context.addInitScript((kv) => {
        try { for (const k in kv) localStorage.setItem(k, kv[k]); } catch (e) {}
      }, cfg.localStorage);
    }
    // fallback: block full-page navigations to the login url
    await context.addInitScript((pat) => {
      const bad = u => { try { return String(u).indexOf(pat) >= 0; } catch (e) { return false; } };
      try {
        const d = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
        Object.defineProperty(Location.prototype, 'href', {
          configurable: true,
          get() { return d.get.call(this); },
          set(v) { if (bad(v)) return; return d.set.call(this, v); },
        });
        const a = Location.prototype.assign, r = Location.prototype.replace;
        Location.prototype.assign = function (v) { if (bad(v)) return; return a.call(this, v); };
        Location.prototype.replace = function (v) { if (bad(v)) return; return r.call(this, v); };
      } catch (e) {}
    }, cfg.loginUrlPattern);

    await context.route('**/*', async (route) => {
      const request = route.request();
      const u = request.url();
      const m = request.method();
      if (/\.js(\?|$)/.test(u) && /\/assets\/|\/static\/|\/js\//.test(u)) chunks.add(u.split('/').pop());

      // suppress fallback login navigations (after the app has bootstrapped)
      if (request.isNavigationRequest() && request.frame() === page.mainFrame()
          && u.includes(cfg.loginUrlPattern) && rec.length > 3) {
        return route.fulfill({ status: 204, body: '' });
      }
      if (!cfg.apiPattern.test(u)) return route.continue();

      const postData = request.postData();
      const entry = { m, u: u.replace(origin, '').split('?')[0], full: u, b: postData ? postData.slice(0, 400) : null };
      rec.push(entry);

      // explicit stubs (menu / permission forgery) win
      const stub = (cfg.stubs || []).find(s => s._re.test(u));
      if (stub) return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(stub.body) });

      // SSE: forwarding a text/event-stream would hang the handler — record + short-circuit
      const headers = request.headers();
      const accept = headers.accept || '';
      if (/text\/event-stream/.test(accept)) {
        sse.add(entry.u);
        return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
      }

      if (!cfg.forward) {
        const offlineStub = { data: {}, list: [], total: 0 };
        for (const f of cfg.neutralize.fields || []) offlineStub[f] = cfg.neutralize.success;
        Object.assign(offlineStub, cfg.neutralize.flags || {});
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(offlineStub),
        });
      }
      // forward real request, then rewrite the unauthorized code field
      try {
        const resp = await route.fetch();
        const text = await resp.text();
        if (cfg.captureResponses) {
          entry.resp = text.slice(0, cfg.respMax);
          const respHeaders = resp.headers();
          entry.ct = respHeaders['content-type'] || '';
        }
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: neutralize(text, cfg.neutralize),
        });
      } catch (e) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: '{"response_code":0,"code":0,"data":{}}',
        });
      }
    });

    // set auth cookies
    if (Array.isArray(cfg.cookies) && cfg.cookies.length > 0) {
      await context.addCookies(cfg.cookies.map((c) => {
        const cookie = { name: c.name, value: cookieValue(c.value) };
        if (c.url) {
          cookie.url = c.url;
        } else {
          cookie.domain = c.domain || host;
          cookie.path = c.path || '/';
        }
        return cookie;
      }));
    }

    // boot
    await page.goto(cfg.baseUrl, { waitUntil: cfg.waitUntil, timeout: 45000 }).catch(e => console.log('[goto]', e.message));
    await new Promise(r => setTimeout(r, cfg.waitMs));
    const shell = await page.evaluate(() => ({
      url: location.href,
      loginForm: !!document.querySelector('input[type=password]'),
      links: [...document.querySelectorAll('a[href^="/"]')].map(a => a.getAttribute('href')),
    }));
    console.log(`[*] after boot: url=${shell.url}  loginForm=${shell.loginForm}`);
    if (shell.loginForm) console.log('[!] still on login — recheck render-gate facts (cookies/localStorage) in config');

    // discovered menu links extend the route list
    const routes = [...new Set([...cfg.routes, ...shell.links.filter(h => h && h.length > 1)])];
    const perRoute = {};
    for (const rt of routes) {
      const before = rec.length;
      try { await page.goto(origin + rt, { waitUntil: cfg.waitUntil, timeout: cfg.routeTimeout }); } catch (e) {}
      await new Promise(r => setTimeout(r, cfg.perRouteMs));
      const fresh = [...new Set(rec.slice(before).map(r => r.m + ' ' + r.u))];
      perRoute[rt] = fresh;
    }

    const uniq = [...new Set(rec.map(r => r.m + ' ' + r.u))].sort();
    const wsUniq = [...new Set(ws.map(f => f.url))].filter(Boolean).sort();
    const outdir = path.dirname(cfgPath);
    fs.writeFileSync(path.join(outdir, 'runtime_api.json'),
      JSON.stringify({ shell, uniq, perRoute, rec, ws, wsEndpoints: wsUniq, sse: [...sse] }, null, 2));

    // merge with static
    const merged = new Set(uniq.map(x => x.split(' ')[1]));
    const staticFile = path.join(outdir, 'api_static.txt');
    if (fs.existsSync(staticFile)) fs.readFileSync(staticFile, 'utf8').split('\n').filter(Boolean).forEach(p => merged.add(p));
    fs.writeFileSync(path.join(outdir, 'api_merged.txt'), [...merged].sort().join('\n'));

    console.log(`[+] runtime endpoints (with method): ${uniq.length}`);
    console.log(`[+] chunks seen at runtime: ${chunks.size}`);
    if (cfg.recordWs) console.log(`[+] websocket endpoints: ${wsUniq.length} (${ws.length} frames) | SSE endpoints: ${sse.size}`);
    if (cfg.captureResponses) console.log(`[+] response bodies captured for ${rec.filter(r => r.resp != null).length}/${rec.length} calls`);
    console.log(`[+] merged unique paths: ${merged.size}  -> api_merged.txt`);
    console.log(`[+] full detail -> runtime_api.json (per-route + bodies + ws frames + sse)`);
  } finally {
    await browser.close().catch(() => {});
  }
})();
