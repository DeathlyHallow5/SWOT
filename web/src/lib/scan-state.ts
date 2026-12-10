// Builds the view of one scan from its event stream (live) or its snapshot (finished).

import { type Asset, type Edge, type Finding, type RouteCoverage, type RuleCheck, type Snapshot, type Stamped, assetId, sevRank } from "./api";

export interface ModuleRun {
  name: string;
  state: "running" | "ok" | "failed";
  error?: string;
}

export interface ScanState {
  assets: Map<string, Asset>;
  edges: Map<string, Edge>;
  findings: Finding[];
  modules: Map<string, ModuleRun>;
  log: { at: string; level: string; message: string }[];
  progress: { done: number; total: number };
  lastSeq: number;
}

export const emptyState = (): ScanState => ({
  assets: new Map(),
  edges: new Map(),
  findings: [],
  modules: new Map(),
  log: [],
  progress: { done: 0, total: 0 },
  lastSeq: 0,
});

const edgeKey = (e: Edge) => `${e.from}|${e.rel}|${e.to}`;

export function fromSnapshot(s: Snapshot): ScanState {
  const st = emptyState();
  for (const a of s.assets) st.assets.set(assetId(a), a);
  for (const e of s.edges) st.edges.set(edgeKey(e), e);
  st.findings = [...s.findings];
  return st;
}

/** Apply a batch of events; returns a new state object so React re-renders. */
export function apply(prev: ScanState, events: Stamped[]): ScanState {
  const st: ScanState = {
    ...prev,
    assets: new Map(prev.assets),
    edges: new Map(prev.edges),
    findings: [...prev.findings],
    modules: new Map(prev.modules),
    log: [...prev.log],
  };
  for (const ev of events) {
    if (ev.seq <= st.lastSeq) continue;
    st.lastSeq = ev.seq;
    switch (ev.kind) {
      case "asset":
        st.assets.set(assetId(ev.data), ev.data);
        break;
      case "edge":
        st.edges.set(edgeKey(ev.data), ev.data);
        break;
      case "finding":
        st.findings.push(ev.data);
        break;
      case "module_started":
        st.modules.set(ev.data.module, { name: ev.data.module, state: "running" });
        break;
      case "module_finished":
        st.modules.set(ev.data.module, { name: ev.data.module, state: ev.data.ok ? "ok" : "failed", error: ev.data.error });
        break;
      case "progress":
        st.progress = ev.data;
        break;
      case "log":
        st.log.push({ at: ev.at, ...ev.data });
        if (st.log.length > 500) st.log.shift();
        break;
    }
  }
  return st;
}

export const sortFindings = (f: Finding[]) => [...f].sort((a, b) => sevRank[b.severity] - sevRank[a.severity] || a.title.localeCompare(b.title));

export function findingDetail(finding: Finding): string | undefined {
  // Older snapshots stored entire cookie header lines as finding details.
  if (!finding.observation && finding.module === "headers" && finding.title.startsWith("Cookie ")) return undefined;
  return finding.detail;
}


export function scannedRoutes(snapshot: Snapshot): RouteCoverage[] {
  return snapshot.assets.flatMap(({ kind, source, attrs }) => {
    if (kind !== "url" || source !== "http" || typeof attrs?.route !== "string") return [];
    const state = attrs.coverage;
    if (state !== "checked" && state !== "observed" && state !== "unavailable" && state !== "skipped") return [];
    return [{
      method: "GET",
      route: attrs.route,
      declared: false,
      state,
      status: typeof attrs.status === "number" ? attrs.status : undefined,
      source: typeof attrs.route_source === "string" ? attrs.route_source : undefined,
      authenticated: attrs.authenticated === true || undefined,
      checks: Array.isArray(attrs.rule_checks) ? attrs.rule_checks as RuleCheck[] : undefined,
      reason: typeof attrs.coverage_reason === "string" ? attrs.coverage_reason : undefined,
    }];
  });
}
