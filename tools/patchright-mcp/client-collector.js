// Read-only client-side intelligence collector injected via Patchright MCP --init-script.
// Captures SPA routes (History API), postMessage listeners (and whether they inspect .origin),
// CSP meta tags, and storage key names (NEVER values) with strict memory caps.
(() => {
  "use strict";
  if (typeof window === "undefined" || window.__ARTEX_CLIENT_INTEL__) return;

  const MAX_ROUTES = 100;
  const MAX_LISTENERS = 30;
  const MAX_KEYS = 60;

  const routes = new Set();
  const postMessageListeners = [];

  const recordRoute = (url) => {
    if (!url || routes.size >= MAX_ROUTES) return;
    try {
      const u = new URL(String(url), window.location.href);
      routes.add(u.pathname + (u.search || ""));
    } catch {
      const s = String(url).slice(0, 256);
      if (s) routes.add(s);
    }
  };

  try {
    recordRoute(window.location.href);
    const origPush = window.history.pushState;
    if (typeof origPush === "function") {
      window.history.pushState = function (...args) {
        if (args.length >= 3 && args[2]) recordRoute(args[2]);
        return origPush.apply(this, args);
      };
    }
    const origReplace = window.history.replaceState;
    if (typeof origReplace === "function") {
      window.history.replaceState = function (...args) {
        if (args.length >= 3 && args[2]) recordRoute(args[2]);
        return origReplace.apply(this, args);
      };
    }
  } catch {
    // Ignore restricted history APIs.
  }

  try {
    const origAdd = window.addEventListener;
    if (typeof origAdd === "function") {
      window.addEventListener = function (type, listener, options) {
        if (String(type).toLowerCase() === "message" && postMessageListeners.length < MAX_LISTENERS) {
          let checksOrigin = false;
          let preview = "";
          try {
            const src = typeof listener === "function" ? Function.prototype.toString.call(listener) : "";
            checksOrigin = /\.origin\b/.test(src);
            preview = src.replace(/\s+/g, " ").slice(0, 120);
          } catch {
            // Native or bound listener.
          }
          postMessageListeners.push({ checksOrigin, preview });
        }
        return origAdd.call(this, type, listener, options);
      };
    }
  } catch {
    // Ignore restricted addEventListener.
  }

  const collectStorageKeys = (store) => {
    const out = [];
    try {
      const len = Math.min(store.length, MAX_KEYS);
      for (let i = 0; i < len; i++) {
        const k = store.key(i);
        if (k) out.push(k);
      }
    } catch {
      // Blocked by sandbox/origin policy.
    }
    return out;
  };

  const collectCSP = () => {
    const out = [];
    try {
      const metas = document.querySelectorAll('meta[http-equiv="Content-Security-Policy" i]');
      for (const m of metas) {
        const content = m.getAttribute("content");
        if (content && out.length < 10) out.push(content.slice(0, 512));
      }
    } catch {
      // DOM not ready.
    }
    return out;
  };

  Object.defineProperty(window, "__ARTEX_CLIENT_INTEL__", {
    configurable: false,
    writable: false,
    enumerable: false,
    value: Object.freeze({
      summary() {
        return {
          origin: window.location ? window.location.origin : "",
          routes: Array.from(routes),
          postMessageListeners: postMessageListeners.slice(),
          cspMeta: collectCSP(),
          localStorageKeys: collectStorageKeys(window.localStorage),
          sessionStorageKeys: collectStorageKeys(window.sessionStorage),
        };
      },
    }),
  });
})();
