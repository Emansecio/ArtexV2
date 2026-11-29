import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function readWebFile(relPath) {
  return fs.readFileSync(path.join(webRoot, relPath), "utf8");
}

test("R5-WEB-01: Markdown hoists remarkPlugins and Transcript + ExecView + row blocks are memoized", () => {
  const mdSrc = readWebFile("src/components/markdown.tsx");
  assert.match(mdSrc, /const REMARK_PLUGINS = \[remarkGfm\];/);
  assert.match(mdSrc, /export const Markdown = React\.memo\(function Markdown\(/);
  assert.match(mdSrc, /remarkPlugins=\{REMARK_PLUGINS\}/);
  assert.equal(mdSrc.includes("remarkPlugins={[remarkGfm]}"), false);

  const trSrc = readWebFile("src/components/transcript.tsx");
  assert.match(trSrc, /const InterceptCard = React\.memo\(function InterceptCard\(/);
  assert.match(trSrc, /const ToolBlock = React\.memo\(\s*function ToolBlock\(/);
  assert.match(trSrc, /const MessageBlock = React\.memo\(\s*function MessageBlock\(/);
  assert.match(trSrc, /const UserRow = React\.memo\(function UserRow\(/);
  assert.match(trSrc, /const AnswerBlock = React\.memo\(function AnswerBlock\(/);
  assert.match(trSrc, /const ExecView = React\.memo\(function ExecView\(/);
  assert.match(trSrc, /export const Transcript = React\.memo\(function Transcript\(/);
});

test("R5-WEB-02: SessionsTab memoizes TodoPopover fetchDetail and TodoPopover guards responses with monotonic reqSeqRef", () => {
  const sessionsSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx");
  assert.match(
    sessionsSrc,
    /const fetchTodoDetail = React\.useCallback\(\s*\(seq: number\) => api\.activityDetail\(seq, taskId\)\.then\(\(r\) => r\.detail \?\? ""\),\s*\[taskId\],\s*\);/,
  );
  assert.match(sessionsSrc, /<TodoPopover seq=\{latestTodoSeq\} fetchDetail=\{fetchTodoDetail\} \/>/);
  assert.equal(
    sessionsSrc.includes('fetchDetail={(seq) => api.activityDetail(seq, taskId).then((r) => r.detail ?? "")}'),
    false,
  );

  const popoverSrc = readWebFile("src/components/todo-popover.tsx");
  assert.match(popoverSrc, /const reqSeqRef = React\.useRef\(0\);/);
  assert.match(popoverSrc, /const reqSeq = \+\+reqSeqRef\.current;/);
  const seqGuards = popoverSrc.match(/if \(reqSeq !== reqSeqRef\.current\) return;/g) ?? [];
  assert.equal(seqGuards.length, 2, "both try and catch paths in TodoPopover.load must guard reqSeqRef");
  assert.match(popoverSrc, /if \(reqSeq === reqSeqRef\.current\) setLoading\(false\);/);
  assert.match(popoverSrc, /if \(!open\)\s*\{\s*reqSeqRef\.current \+= 1;/);
  assert.match(popoverSrc, /return \(\) => \{\s*reqSeqRef\.current \+= 1;\s*\};/);
});

test("R5-WEB-03: AssetsTab uses createLatestRequestGate, returns Promise to setVisibleInterval, and quiets background polls", () => {
  const src = readWebFile("src/app/(main)/function/tasks/detail/_tabs/assets-tab.tsx");
  assert.match(src, /import \{ createLatestRequestGate, setVisibleInterval \} from "@\/lib\/polling";/);
  assert.match(src, /const \[loadGate\] = React\.useState\(createLatestRequestGate\);/);
  assert.equal(src.includes("assetsRequestRef"), false);
  assert.match(src, /const load = async \(opts\?: \{ background\?: boolean \}\) => \{/);
  assert.match(src, /const seq = loadGate\.begin\(opts\);/);
  assert.match(src, /if \(!opts\?\.background\) setLoading\(true\);/);
  assert.match(src, /if \(!loadGate\.isCurrent\(seq\)\) return;/);
  assert.match(src, /if \(!opts\?\.background\)\s*\{\s*const message =/);
  assert.match(src, /if \(loadGate\.finish\(seq\)\)/);
  assert.match(src, /setVisibleInterval\(\(\) => load\(\{ background: true \}\),\s*10_000\)/);
  assert.equal(src.includes("setVisibleInterval(() => void load(), 10_000)"), false);
  assert.match(src, /loadGate\.reset\(\);/);
});

test("R5-WEB-04: TasksPage guards load with createLatestRequestGate and setVisibleInterval callbacks return Promises", () => {
  const tasksSrc = readWebFile("src/app/(main)/function/tasks/page.tsx");
  const tasksStart = tasksSrc.indexOf("const lastRef = React.useRef<string>(\"\");");
  const tasksEnd = tasksSrc.indexOf("const refreshCategoriesAndTasks =", tasksStart);
  assert.ok(tasksStart > 0 && tasksEnd > tasksStart, "expected TasksPage load block");
  const tasksBody = tasksSrc.slice(tasksStart, tasksEnd);

  assert.match(tasksBody, /const \[loadGate\] = React\.useState\(createLatestRequestGate\);/);
  assert.match(tasksBody, /async \(opts\?: \{ background\?: boolean \}\) => \{/);
  assert.match(tasksBody, /const seq = loadGate\.begin\(opts\);/);
  assert.match(tasksBody, /if \(!loadGate\.isCurrent\(seq\)\) return;/);
  assert.match(tasksBody, /loadGate\.finish\(seq\);/);
  assert.match(tasksBody, /setVisibleInterval\(\(\) => load\(\{ background: true \}\),\s*POLL_MS\)/);
  assert.match(tasksBody, /loadGate\.reset\(\);/);

  const findingsSrc = readWebFile("src/app/(main)/function/findings/page.tsx");
  const refreshStart = findingsSrc.indexOf("const refresh = (opts?: { background?: boolean }) => {");
  const refreshEnd = findingsSrc.indexOf(
    "const stopPolling = setVisibleInterval(() => refresh({ background: true }), 5000);",
    refreshStart,
  );
  assert.ok(refreshStart > 0 && refreshEnd > refreshStart, "expected findings refresh block");
  const refreshBody = findingsSrc.slice(refreshStart, refreshEnd);
  assert.match(refreshBody, /return loadFlat\(opts\);/);
  assert.match(refreshBody, /return Promise\.allSettled\(pending\);/);

  assert.match(findingsSrc, /const load = \(\) =>\s*api\s*\.findingStats\(\)/);

  const findingsTabSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/findings-tab.tsx");
  assert.match(findingsTabSrc, /const load = \(\) =>\s*api\s*\.findings\(taskId\)/);

  const graphTabSrc = readWebFile("src/app/(main)/function/tasks/detail/_tabs/graph-tab.tsx");
  assert.match(graphTabSrc, /const load = \(\) =>\s*api\s*\.explorationGraph\(taskId\)/);

  const approvalSrc = readWebFile("src/components/approval-records.tsx");
  assert.match(approvalSrc, /setVisibleInterval\(\(\) => load\(\),\s*5000\)/);
  assert.equal(approvalSrc.includes("setVisibleInterval(() => void load(), 5000)"), false);

  const fallbackSrc = readWebFile("src/app/(main)/models/_components/fallback-studio.tsx");
  assert.match(fallbackSrc, /return setVisibleInterval\(\(\) => onReload\(\),\s*10_000\)/);
  assert.equal(fallbackSrc.includes("setVisibleInterval(() => void onReload(), 10_000)"), false);
});

test("R5-WEB-05: LLMRecordsPage memoizes formatted JSON, debounces model filter, and separates api.llmTasks effect", () => {
  const src = readWebFile("src/app/(main)/function/llm-records/page.tsx");
  assert.match(src, /const \[modelQ,\s*setModelQ\] = React\.useState\(""\);/);
  assert.match(src, /const reqText = React\.useMemo\([\s\S]*?\[showRaw,\s*detail\],\s*\);/);
  assert.match(src, /const respText = React\.useMemo\([\s\S]*?\[showRaw,\s*detail\],\s*\);/);
  assert.match(src, /setTimeout\(\(\) => setModelQ\(model\.trim\(\)\),\s*300\)/);
  assert.match(src, /api\s*\.llmRecords\(\{\s*model:\s*modelQ \|\| undefined,/);

  const listStart = src.indexOf("// Load list.");
  const tasksStart = src.indexOf("// Load task options", listStart);
  const deleteStart = src.indexOf("// Delete every LLM record", tasksStart);
  assert.ok(listStart > 0 && tasksStart > listStart && deleteStart > tasksStart);

  const listEffect = src.slice(listStart, tasksStart);
  assert.equal(listEffect.includes("llmTasks"), false, "list effect must not refetch llmTasks on filter/page changes");
  assert.match(listEffect, /\[page,\s*size,\s*sessionQ,\s*modelQ,\s*pickedTask,\s*reloadTick\]/);

  const tasksEffect = src.slice(tasksStart, deleteStart);
  assert.match(tasksEffect, /api\s*\.llmTasks\(\)/);
  assert.match(tasksEffect, /\}, \[reloadTick\]\);/);
});

test("R5-WEB-06: HttpCodeBlock is memoized, caches parsed/highlighted lines on [value], uses index keys, and caps highlighting size", () => {
  const src = readWebFile("src/components/http-code-block.tsx");
  assert.match(src, /const MAX_HIGHLIGHT_CHARS = 64 \* 1024;/);
  assert.match(src, /if \(body\.length > MAX_HIGHLIGHT_CHARS\) return "plain";/);
  assert.match(src, /if \(format === "plain" \|\| body\.length > MAX_HIGHLIGHT_CHARS\) return body;/);
  assert.match(src, /export const HttpCodeBlock = React\.memo\(function HttpCodeBlock\(/);
  assert.match(src, /const renderedLines = React\.useMemo\(\(\) => \{[\s\S]*?\}, \[value\]\);/);
  assert.match(src, /key=\{index\}/);
  assert.equal(src.includes("key={`${index}-${line}`}"), false);
});
