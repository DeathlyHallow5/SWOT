// Types mirror crates/adrenaline-core (model.rs, diff.rs) and the server's JSON.

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const sevRank: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export type AssetKind = "domain" | "subdomain" | "ip" | "port" | "web_app" | "technology" | "certificate" | "url" | "record";
export const KINDS: AssetKind[] = ["domain", "subdomain", "ip", "port", "web_app", "technology", "certificate", "url", "record"];

export interface Asset {
  kind: AssetKind;
  key: string;
  label: string;
  attrs?: Record<string, unknown>;
  source: string;
}
export const assetId = (a: Pick<Asset, "kind" | "key">) => `${a.kind}:${a.key}`;

export interface Edge {
  from: string;
  to: string;
  rel: string;
}

export type Confidence = "tentative" | "likely" | "confirmed";

export interface Classification {
  cve?: string;
  cwe?: string;
  cvss?: string;
  source: string;
  reference?: string;
  url?: string;
}

export interface Finding {
  module: string;
  severity: Severity;
  title: string;
  detail?: string;
  asset?: string;
  evidence?: string;
  remediation?: string;
  observation?: { rule: string; method: string; route: string; status: number };
  classification?: Classification;
  confidence?: Confidence;
  rule?: string;
}

export interface RuleCheck {
  rule: string;
  result: "passed" | "finding" | "not_applicable" | "unknown";
}

export type TriageStatus = "open" | "reviewed" | "accepted_risk" | "false_positive";

export const TRIAGE_STATUSES: TriageStatus[] = ["open", "reviewed", "accepted_risk", "false_positive"];

export interface Triage {
  status: TriageStatus;
  note: string;
  revision: number;
  updated: string | null;
}

export interface FindingHistory {
  id: string;
  first_seen: string | null;
  last_seen: string | null;
  truncated: boolean;
  points: {
    scan: number;
    at: string;
    state: "found" | "still_present" | "not_rechecked" | "resolved" | "reappeared";
    finding?: number;
  }[];
}

export interface RouteCoverage {
  method: string;
  route: string;
  declared: boolean;
  state: "checked" | "unavailable" | "unobserved" | "observed" | "skipped";
  status?: number;
  reason?: string;
  source?: string;
  /** The response was obtained with the scan's credentials. */
  authenticated?: boolean;
  checks?: RuleCheck[];
}

export interface Assessment {
  routes: RouteCoverage[];
  findings: Finding[];
}

export interface DependencyAudit {
  components: number;
  skipped_components: number;
  advisories: number;
  skipped_ranges: number;
  matches: {
    ecosystem: "crates.io" | "npm";
    package: string;
    version: string;
    advisory: string;
    aliases: string[];
    basis: "explicit_version" | "semver_range";
  }[];
}

export interface AssessmentResponse {
  assessment: Assessment;
  ai_enabled: boolean;
  notes: { reference: string; text: string }[];
}

export type Event =
  | { kind: "module_started"; data: { module: string } }
  | { kind: "module_finished"; data: { module: string; ok: boolean; error?: string } }
  | { kind: "asset"; data: Asset }
  | { kind: "edge"; data: Edge }
  | { kind: "finding"; data: Finding }
  | { kind: "log"; data: { level: string; message: string } }
  | { kind: "progress"; data: { done: number; total: number } };
export type Stamped = Event & { seq: number; at: string };

export interface Counts {
  assets: number;
  findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface ScanOptions {
  target: string;
  allow_private?: boolean;
  allow_intrusive?: boolean;
  rate?: number;
  only?: string[];
  skip?: string[];
  /** `Name: value` request headers for the target URL's origin. Sent on start, never returned. */
  headers?: string[];
  /** Names of the headers a stored scan authenticated with; the server fills it in. */
  auth_headers?: string[];
}

/** How a snapshot authenticated: the origin and header names, never values. */
export interface Authentication {
  origin: string;
  headers: string[];
}

export interface ScanRow {
  id: number;
  target: string;
  status: "running" | "done" | "cancelled" | "interrupted" | string;
  options: ScanOptions;
  started: string;
  finished: string | null;
  counts: Counts | null;
}

export interface Snapshot {
  version: number;
  target: { kind: "domain" | "ip"; host: string; port?: number };
  started: string;
  finished: string;
  completed?: boolean;
  modules?: ModuleRecord[];
  authentication?: Authentication;
  assets: Asset[];
  edges: Edge[];
  findings: Finding[];
}

export interface Change {
  asset: string;
  field: string;
  before: unknown;
  after: unknown;
}
export interface Diff {
  incomplete?: boolean;
  new_assets: Asset[];
  gone_assets: Asset[];
  changed: Change[];
  new_findings: Finding[];
  resolved_findings: Finding[];
  unverified_findings?: Finding[];
  persistent_findings?: Finding[];
}

export type Impact = "passive" | "safe" | "intrusive";

export interface ModuleRecord {
  name: string;
  phase: ModuleInfo["phase"];
  impact: Impact;
  ok: boolean;
}

export interface ModuleInfo {
  name: string;
  phase: "discover" | "resolve" | "ports" | "probe" | "analyze" | "correlate";
  description: string;
  active: boolean;
  impact: Impact;
  needs_key: string | null;
  ready: boolean;
  /** Advisory records loaded on the server; only on the advisories module. */
  records?: number;
}

export interface TargetRow {
  target: string;
  scans: number;
  last: ScanRow;
}

export interface KeyState {
  set: boolean;
  source?: "settings" | "environment";
  hint?: string;
}
export interface Settings {
  keys: Record<string, KeyState>;
  allow_private: boolean;
  allow_intrusive?: boolean;
  max_rate: number;
  /** A webhook for new findings is configured on the server. */
  webhook?: boolean;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

const TOKEN_KEY = "adrenaline.token";

export function getToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(t: string | null) {
  try {
    if (t) localStorage.setItem(TOKEN_KEY, t);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable */
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const r = await fetch(`/api${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.status === 204 || r.status === 202) return undefined as T;
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(r.status, (data as { error?: string }).error ?? r.statusText);
  return data as T;
}

export const api = {
  health: () => call<{ ok: boolean; version: string }>("GET", "/health"),
  modules: () => call<ModuleInfo[]>("GET", "/modules"),
  targets: () => call<TargetRow[]>("GET", "/targets"),
  scans: (target?: string) => call<ScanRow[]>("GET", `/scans${target ? `?target=${encodeURIComponent(target)}` : ""}`),
  scan: (id: number) => call<{ scan: ScanRow; snapshot: Snapshot | null; triage?: Record<number, TriageStatus> }>("GET", `/scans/${id}`),
  start: (o: ScanOptions) => call<ScanRow>("POST", "/scans", o),
  cancel: (id: number) => call<void>("POST", `/scans/${id}/cancel`),
  remove: (id: number) => call<void>("DELETE", `/scans/${id}`),
  diff: (id: number, against?: number) => call<{ against: number; diff: Diff }>("GET", `/scans/${id}/diff${against ? `?against=${against}` : ""}`),
  findingHistory: (id: number, index: number) => call<FindingHistory>("GET", `/scans/${id}/findings/${index}/history`),
  findingTriage: (scan: number, index: number) => call<Triage>("GET", `/scans/${scan}/findings/${index}/triage`),
  updateFindingTriage: (scan: number, index: number, value: Pick<Triage, "status" | "note" | "revision">) =>
    call<Triage>("PUT", `/scans/${scan}/findings/${index}/triage`, value),
  auditDependencies: (inventory: string, advisories: string) =>
    call<DependencyAudit>("POST", "/dependencies/audit", { inventory, advisories }),
  assessment: (id: number, input: { openapi?: unknown; observations?: unknown; ai?: boolean; language: string }) =>
    call<AssessmentResponse>("POST", `/scans/${id}/assessment`, input),
  settings: () => call<Settings>("GET", "/settings"),
  saveKeys: (keys: Record<string, string | null>) => call<Settings>("PUT", "/settings", { keys }),
};

/** Download link for a saved scan as SARIF or CycloneDX; `against` adds SARIF baseline states. */
export function exportUrl(id: number, format: "sarif" | "cyclonedx", against?: number): string {
  const p = new URLSearchParams();
  if (format === "sarif" && against) p.set("against", String(against));
  const t = getToken();
  if (t) p.set("token", t);
  const q = p.toString();
  return `/api/scans/${id}/export/${format}${q ? `?${q}` : ""}`;
}

export function eventsUrl(id: number, after = 0): string {
  const p = new URLSearchParams();
  if (after) p.set("after", String(after));
  const t = getToken();
  if (t) p.set("token", t);
  const q = p.toString();
  return `/api/scans/${id}/events${q ? `?${q}` : ""}`;
}
