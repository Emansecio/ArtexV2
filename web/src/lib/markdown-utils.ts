const SAFE_DATA_IMAGE_RE = /^data:image\/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/]+=*$/i;

function hasControlChar(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Returns a sanitized image URL when safe to render in Markdown, or undefined
 * when the URL must be blocked (external http(s), protocol-relative //, svg,
 * javascript:, file:, etc.).
 *
 * Allowed sources:
 * - Same-origin absolute paths starting with a single "/" (not "//" or "/\")
 * - "blob:" URLs
 * - Raster base64 data URLs: data:image/(png|jpeg|jpg|gif|webp);base64,...
 */
export function safeMarkdownImageSrc(raw: string | undefined | null): string | undefined {
  const s = (raw ?? "").trim();
  if (!s || hasControlChar(s)) {
    return undefined;
  }
  if (s.startsWith("/")) {
    if (s.startsWith("//") || s.startsWith("/\\")) {
      return undefined;
    }
    return s;
  }
  if (/^blob:/i.test(s)) {
    try {
      const u = new URL(s);
      return u.protocol === "blob:" ? s : undefined;
    } catch {
      return undefined;
    }
  }
  if (SAFE_DATA_IMAGE_RE.test(s)) {
    return s;
  }
  return undefined;
}

export function isSafeMarkdownImageSrc(raw: string | undefined | null): boolean {
  return safeMarkdownImageSrc(raw) !== undefined;
}
