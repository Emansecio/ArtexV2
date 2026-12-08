import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// Enforce frontend architectural invariants mechanically:
// 1. Static export config: output: "export" and trailingSlash: true in next.config.mjs.
// 2. Zero Next.js server-only APIs or app/api route handlers.
// 3. No new module-top-level t() calls (ratcheted against top-level-t-baseline.json).

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const errors = [];

// 1. Check next.config.mjs static export settings.
const nextCfg = readFileSync(join(root, "next.config.mjs"), "utf8");
if (!/output\s*:\s*["']export["']/.test(nextCfg)) {
  errors.push('next.config.mjs must configure output: "export"');
}
if (!/trailingSlash\s*:\s*true/.test(nextCfg)) {
  errors.push("next.config.mjs must configure trailingSlash: true");
}

// 2. Forbid Next.js API route handlers under src/app/api.
if (existsSync(join(root, "src/app/api"))) {
  errors.push("src/app/api is forbidden under static export");
}

// 2b. Detect stale .next/**/types/validator.ts references to deleted pages
// (a recurring failure mode where deleting a preview route leaves `tsc` broken).
for (const relValidator of [".next/dev/types/validator.ts", ".next/types/validator.ts"]) {
  const vp = join(root, relValidator);
  if (!existsSync(vp)) continue;
  const vsrc = readFileSync(vp, "utf8");
  for (const m of vsrc.matchAll(/import\(["'](\.\.\/[^"']+)["']\)/g)) {
    const rawTarget = m[1].replace(/\.js$/, "");
    const base = join(dirname(vp), rawTarget);
    const exists =
      existsSync(base) ||
      existsSync(`${base}.ts`) ||
      existsSync(`${base}.tsx`) ||
      existsSync(`${base}.js`) ||
      existsSync(`${base}.jsx`);
    if (!exists) {
      errors.push(
        `${relValidator} references missing module ${JSON.stringify(m[1])} (stale Next.js generated types; remove .next/dev/types or .next/types)`,
      );
    }
  }
}

// 3. Walk src/ TS/TSX files and inspect AST.
const files = [];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p);
    else if (/\.(ts|tsx)$/.test(name)) files.push(p);
  }
}
walk(join(root, "src"));
files.sort();

const forbiddenImports = new Set(["next/headers", "next/cookies", "server-only"]);
const baselinePath = join(root, "scripts/top-level-t-baseline.json");
const baseline = existsSync(baselinePath) ? JSON.parse(readFileSync(baselinePath, "utf8")) : {};

let totalTopLevelT = 0;
for (const file of files) {
  const rel = file.slice(root.length + 1);
  const src = readFileSync(file, "utf8");
  const sf = ts.createSourceFile(
    file,
    src,
    ts.ScriptTarget.Latest,
    true,
    file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );

  let topLevelTCount = 0;
  function visit(node, inFn) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const mod = node.moduleSpecifier.text;
      if (forbiddenImports.has(mod)) {
        const lc = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        errors.push(`${rel}:${lc.line + 1}: forbidden server-only import "${mod}" under static export`);
      }
    }
    if (
      ts.isVariableStatement(node) &&
      node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
    ) {
      for (const decl of node.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          decl.name.text === "dynamic" &&
          decl.initializer &&
          ts.isStringLiteral(decl.initializer) &&
          decl.initializer.text === "force-dynamic"
        ) {
          const lc = sf.getLineAndCharacterOfPosition(decl.getStart(sf));
          errors.push(`${rel}:${lc.line + 1}: export const dynamic = "force-dynamic" is forbidden under static export`);
        }
      }
    }

    const isFn =
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isMethodDeclaration(node) ||
      ts.isGetAccessorDeclaration(node) ||
      ts.isSetAccessorDeclaration(node) ||
      ts.isConstructorDeclaration(node);

    if (
      !inFn &&
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "t"
    ) {
      topLevelTCount++;
    }
    ts.forEachChild(node, (child) => visit(child, inFn || isFn));
  }
  visit(sf, false);

  totalTopLevelT += topLevelTCount;
  const maxAllowed = baseline[rel] ?? 0;
  if (topLevelTCount > maxAllowed) {
    errors.push(
      `${rel}: ${topLevelTCount} module-top-level t() call(s) exceeds ratchet limit ${maxAllowed} (evaluate t() inside components or render-time factories)`,
    );
  }
}

if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
console.log(
  `arch: ${files.length} TS/TSX files checked (static export ok, 0 server-only imports, top-level t() ratchet ok: ${totalTopLevelT})`,
);
