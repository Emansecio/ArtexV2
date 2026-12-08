// Traffic tools are host tools gated by the global traffic capture switch: bindable,
// but only usable when capture is on. Keep in sync with traffic.SeedToolMetas and
// server/assembly.go traffic tools.
export const TRAFFIC_TOOL_KEYS: ReadonlySet<string> = new Set([
  "traffic_search",
  "traffic_get",
  "traffic_sitemap",
  "traffic_replay",
  "traffic_blob",
  "traffic_messages",
  "traffic_race",
  "traffic_ws_send",
  "traffic_token_entropy",
  "traffic_fuzz",
  "traffic_session",
  "traffic_auth_matrix",
  "traffic_oob",
  "traffic_rewrite_rule",
]);
