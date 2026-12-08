#!/usr/bin/env node
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { chromium } = require(path.join(__dirname, 'node_modules', 'patchright'));

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function isPrivateIPv4(a, b, c, d) {
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 255 && b === 255 && c === 255 && d === 255) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateHost(hostname) {
  const h = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')) return true;
  if (h === '::1' || h === '::' || /^0+:0+:0+:0+:0+:0+:0+:[01]$/.test(h)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(h) || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('ff')) return true;
  // IPv4-mapped IPv6 in both hex (::ffff:7f00:1) and dotted-quad (::ffff:127.0.0.1) forms.
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    return isPrivateIPv4((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff);
  }
  const mappedV4 = /^::ffff:(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
  if (mappedV4) {
    return isPrivateIPv4(Number(mappedV4[1]), Number(mappedV4[2]), Number(mappedV4[3]), Number(mappedV4[4]));
  }
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
  if (!m) return false;
  return isPrivateIPv4(Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]));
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

async function main() {
  const raw = await readStdin();
  const input = JSON.parse(raw || '{}');
  const targetUrl = String(input.url || '').trim();
  if (!targetUrl) {
    process.stdout.write(JSON.stringify({ executed: false, error: 'missing url' }) + '\n');
    process.exit(0);
  }
  const parsed = new URL(targetUrl);
  const allowLoopback = Boolean(input.allow_loopback);
  if (!allowLoopback && isPrivateHost(parsed.hostname)) {
    process.stdout.write(JSON.stringify({ executed: false, error: 'blocked non-public host' }) + '\n');
    process.exit(0);
  }

  const timeoutMs = Math.max(3000, Math.min(20000, Number(input.timeout_ms) || 10000));
  const launchOpts = {
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  };
  const proxyCfg = buildProxyConfig(input.proxy);
  if (proxyCfg) {
    launchOpts.proxy = proxyCfg;
  }

  let browser;
  try {
    browser = await chromium.launch(launchOpts);
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const extraHeaders = {};
    if (Array.isArray(input.headers)) {
      for (const h of input.headers) {
        const name = String(h?.name || '').trim();
        if (!name || /^(host|content-length|connection)$/i.test(name)) continue;
        extraHeaders[name] = String(h?.value || '');
      }
    }
    if (Object.keys(extraHeaders).length > 0) {
      await context.setExtraHTTPHeaders(extraHeaders);
    }

    const targetHost = parsed.hostname.toLowerCase();
    await context.route('**/*', (route) => {
      try {
        const reqUrl = new URL(route.request().url());
        if (reqUrl.protocol !== 'http:' && reqUrl.protocol !== 'https:') {
          return route.continue();
        }
        const h = reqUrl.hostname.toLowerCase();
        if (!allowLoopback && isPrivateHost(h)) {
          return route.abort('blockedbyclient');
        }
        if (h !== targetHost) {
          return route.abort('blockedbyclient');
        }
        return route.continue();
      } catch {
        return route.abort('blockedbyclient');
      }
    });

    const page = await context.newPage();
    let dialogHit = null;
    page.on('dialog', async (dialog) => {
      if (!dialogHit) {
        dialogHit = { trigger: 'dialog:' + dialog.type(), message: dialog.message() };
      }
      await dialog.dismiss().catch(() => {});
    });

    await page.addInitScript(() => {
      window.__artexXssTriggered = null;
      const mark = (trigger, msg) => {
        if (!window.__artexXssTriggered) {
          window.__artexXssTriggered = { trigger, message: msg === undefined ? '' : String(msg) };
        }
      };
      window.alert = (m) => mark('window.alert', m);
      window.confirm = (m) => {
        mark('window.confirm', m);
        return false;
      };
      window.prompt = (m) => {
        mark('window.prompt', m);
        return null;
      };
      window.__artexXssHit = (tag) => mark('callback', tag || 'marker');
    });

    const resp = await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
    await page.waitForTimeout(450);

    const status = resp ? resp.status() : 0;
    const headers = resp ? resp.headers() : {};
    const contentType = String(headers['content-type'] || '');
    let pageMark = null;
    try {
      const cdp = await context.newCDPSession(page);
      const evalRes = await cdp.send('Runtime.evaluate', {
        expression: 'JSON.stringify(window.__artexXssTriggered || null)',
        returnByValue: true,
      });
      if (evalRes?.result?.value) {
        pageMark = JSON.parse(evalRes.result.value);
      }
    } catch {}
    const hit = dialogHit || pageMark;

    process.stdout.write(
      JSON.stringify({
        executed: Boolean(hit),
        trigger: hit ? hit.trigger : '',
        message: hit ? hit.message : '',
        status,
        content_type: contentType,
        final_url: page.url(),
        headers,
      }) + '\n',
    );
  } catch (err) {
    process.stdout.write(JSON.stringify({ executed: false, error: String(err?.message || err) }) + '\n');
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
}

main();
