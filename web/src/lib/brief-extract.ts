export type BriefTargetKind = "url" | "domain" | "ip" | "path";

export interface BriefTarget {
  kind: BriefTargetKind;
  value: string;
  label: string;
}

export interface UploadAttachmentLike {
  name: string;
  path: string;
  size: number;
  abs?: string;
}

const UPLOAD_MARKER = "[Uploaded Files (Absolute Paths)]";
const MAX_EXTRACTED_TARGETS = 24;

const FILE_EXTENSION_TLDS = new Set([
  "json", "yaml", "yml", "ts", "tsx", "js", "jsx", "mjs", "cjs", "go", "py", "rs", "rb", "java",
  "kt", "swift", "c", "cpp", "h", "hpp", "cs", "php", "sh", "bash", "zsh", "sql", "md", "txt",
  "log", "csv", "xml", "html", "htm", "css", "scss", "svg", "png", "jpg", "jpeg", "gif", "webp",
  "pdf", "zip", "tar", "gz", "tgz", "rar", "7z", "env", "lock", "toml", "ini", "conf", "cfg",
  "pem", "key", "crt", "cer", "p12", "pfx", "bak", "tmp", "swp", "out", "bin", "exe", "dll", "so",
  "dylib", "wasm", "map",
]);

const KNOWN_LOCAL_PATH_ROOTS = new Set([
  "Users", "home", "opt", "var", "tmp", "srv", "etc", "mnt", "Volumes", "root", "workspace",
  "workspaces", "projects", "repos", "app", "data", "private",
]);

function trimTrailingPunctuation(raw: string): string {
  return raw.replace(/[.,;:!?)'"`\]}>]+$/, "");
}

function maskRange(chars: string[], start: number, length: number): void {
  const end = Math.min(chars.length, start + length);
  for (let i = start; i < end; i++) chars[i] = " ";
}

function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx++;
  }
  return `${value >= 10 || Number.isInteger(value) ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

/** Extracts deduplicated URLs, IPs, domains, and filesystem paths from a free-text task brief. */
export function extractBriefTargets(text: string): BriefTarget[] {
  if (!text?.trim()) return [];

  const results: BriefTarget[] = [];
  const seen = new Set<string>();
  const chars = [...text];

  const pushTarget = (kind: BriefTargetKind, value: string, label = value) => {
    if (results.length >= MAX_EXTRACTED_TARGETS) return;
    const key = `${kind}:${kind === "path" ? value : value.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    results.push({ kind, value, label });
  };

  // Mask out @[...] mention tokens so record labels inside mentions are not duplicated as targets.
  for (const m of text.matchAll(/@\[[^\]]*\]/g)) {
    if (m.index !== undefined) maskRange(chars, m.index, m[0].length);
  }

  // 1. URLs (http/https)
  const afterMentions = chars.join("");
  for (const m of afterMentions.matchAll(/https?:\/\/[^\s<>"'`()[\]{}]+/gi)) {
    const raw = trimTrailingPunctuation(m[0]);
    if (!raw || raw.length <= 8) continue;
    try {
      const parsed = new URL(raw);
      if (!parsed.hostname) continue;
      const normalized = raw.replace(/\/+$/, "") === `${parsed.protocol}//${parsed.host}` ? `${parsed.protocol}//${parsed.host}` : raw;
      const label = parsed.pathname && parsed.pathname !== "/" ? `${parsed.host}${parsed.pathname}` : parsed.host;
      pushTarget("url", normalized, label.length > 48 ? `${label.slice(0, 45)}…` : label);
    } catch {
      continue;
    }
    if (m.index !== undefined) maskRange(chars, m.index, m[0].length);
  }

  // 2. Filesystem paths (~/... or absolute host paths like /Users/... or multi-segment /a/b/c)
  const afterUrls = chars.join("");
  for (const m of afterUrls.matchAll(/(^|[\s("'`[{])((?:~\/|\/)[A-Za-z0-9._~/@+-]+(?:\/[A-Za-z0-9._~/@+-]+)*)/g)) {
    const prefix = m[1];
    const rawPath = trimTrailingPunctuation(m[2]);
    if (!rawPath || rawPath === "/") continue;
    const clean = normalizeDirPath(rawPath);
    const firstSeg = clean.startsWith("~/") ? "~" : clean.slice(1).split("/")[0];
    const segCount = clean.split("/").filter(Boolean).length;
    const looksLikeFsPath = clean.startsWith("~/") || KNOWN_LOCAL_PATH_ROOTS.has(firstSeg) || segCount >= 3;
    if (!looksLikeFsPath) continue;
    pushTarget("path", clean, clean);
    if (m.index !== undefined) maskRange(chars, m.index + prefix.length, rawPath.length);
  }

  // 3. IPv4 addresses (with optional :port or /cidr)
  const afterPaths = chars.join("");
  const ipv4Re = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d{1,5}|\/\d{1,2})?\b/g;
  for (const m of afterPaths.matchAll(ipv4Re)) {
    const idx = m.index ?? 0;
    const prev = idx > 0 ? afterPaths[idx - 1] : "";
    if (prev === "." || prev === "@") continue;
    pushTarget("ip", m[0], m[0]);
    maskRange(chars, idx, m[0].length);
  }

  // 4. Domains & localhost[:port]
  const afterIps = chars.join("");
  const domainRe = /\b(?:localhost(?::\d{1,5})?|(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?::\d{1,5})?)\b/g;
  for (const m of afterIps.matchAll(domainRe)) {
    const idx = m.index ?? 0;
    const prev = idx > 0 ? afterIps[idx - 1] : "";
    if (prev === "@" || prev === "/" || prev === ".") continue;
    const candidate = m[0];
    const hostOnly = candidate.split(":")[0];
    const tld = hostOnly.includes(".") ? hostOnly.slice(hostOnly.lastIndexOf(".") + 1).toLowerCase() : "";
    if (tld && FILE_EXTENSION_TLDS.has(tld)) continue;
    pushTarget("domain", candidate.toLowerCase(), candidate.toLowerCase());
  }

  return results;
}

/** Normalizes a directory path by trimming whitespace and stripping redundant trailing slashes. */
export function normalizeDirPath(dirPath: string): string {
  const trimmed = dirPath.trim();
  if (!trimmed || trimmed === "/") return trimmed;
  return trimmed.replace(/\/+$/, "");
}

/** Derives a short display alias from a directory path. */
export function folderAliasFromPath(dirPath: string): string {
  const clean = normalizeDirPath(dirPath);
  if (!clean) return "";
  if (clean === "/") return "/";
  const parts = clean.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? clean;
}

/** Merges new directory paths into an existing list without duplicates, preserving order. */
export function mergeReferenceDirs(existing: string[], incoming: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of [...existing, ...incoming]) {
    const clean = normalizeDirPath(raw);
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
  }
  return out;
}

/** Appends staged upload paths to a task brief for agent inspection. */
export function appendUploadsToBrief(brief: string, attachments: UploadAttachmentLike[]): string {
  if (attachments.length === 0) return brief;
  const bullets = attachments.map((a) => `- ${a.abs ?? a.path} (${formatByteSize(a.size)})`).join("\n");
  if (brief.includes(UPLOAD_MARKER)) return `${brief.replace(/\s*$/, "")}\n${bullets}\n`;
  const head = brief.trim() ? `${brief.replace(/\s*$/, "")}\n\n` : "";
  return `${head}${UPLOAD_MARKER} worker can open them by path with Read/Bash:\n${bullets}\n`;
}
