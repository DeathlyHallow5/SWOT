"use client";

import { Download, FileCode, RotateCw, Square, Trash2 } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useRef, useState } from "react";
import { api, eventsUrl, exportUrl, type ScanRow, type Severity, type Snapshot, type Stamped, type TriageStatus, sevRank } from "@/lib/api";
import { downloadReport } from "@/lib/report";
import { type Key, useFormat, useI18n } from "@/lib/i18n";
import { apply, emptyState, fromSnapshot, type ScanState } from "@/lib/scan-state";
import { useData } from "@/lib/use-data";
import { Assets } from "@/components/Assets";
import { AuthHeaders, authHeaders } from "@/components/NewScan";
import { ScanAssessment } from "@/components/Assessment";
import { Changes } from "@/components/Changes";
import { ErrorNote } from "@/components/ErrorNote";
import { Findings } from "@/components/Findings";
import { Graph } from "@/components/Graph";
import { sevBg, StatusPill } from "@/components/Severity";

type Tab = "findings" | "graph" | "assets" | "changes" | "log" | "assessment";
const TABS: Tab[] = ["findings", "graph", "assets", "changes", "log"];

function ScanView() {
  const params = useSearchParams();
  const id = Number(params.get("id"));
  const comparison = Number(params.get("against"));
  const findingParam = params.get("finding");
  const linkedFinding = findingParam !== null && /^\d+$/.test(findingParam) ? Number(findingParam) : undefined;
  const { lang, t } = useI18n();
  const f = useFormat();
  const router = useRouter();
  const [row, setRow] = useState<ScanRow | null>(null);
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [triage, setTriage] = useState<{ scan: number; statuses: Record<number, TriageStatus> }>();
  const [state, setState] = useState<ScanState>(emptyState);
  const [error, setError] = useState<Error | null>(null);
  const [tab, setTab] = useState<Tab>(comparison > 0 ? "changes" : "findings");
  const [selectedFinding, setSelectedFinding] = useState<number>();
  const [assessmentOpened, setAssessmentOpened] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  const [rescanAuth, setRescanAuth] = useState<string>();
  const buffer = useRef<Stamped[]>([]);

  // Finished scans load their snapshot; running ones follow the event stream.
  useEffect(() => {
    if (!id) return;
    let es: EventSource | null = null;
    let flush: ReturnType<typeof setInterval> | null = null;
    let closed = false;
    api
      .scan(id)
      .then(({ scan, snapshot, triage }) => {
        if (closed) return;
        setRow(scan);
        setSnapshot(snapshot);
        setTriage({ scan: id, statuses: triage ?? {} });
        if (snapshot) {
          setState(fromSnapshot(snapshot));
          return;
        }
        setState(emptyState());
        es = new EventSource(eventsUrl(id));
        es.onmessage = (m) => buffer.current.push(JSON.parse(m.data) as Stamped);
        es.addEventListener("end", () => {
          es?.close();
          setTimeout(() => setReloadKey((k) => k + 1), 300);
        });
        flush = setInterval(() => {
          if (!buffer.current.length) return;
          const batch = buffer.current;
          buffer.current = [];
          setState((s) => apply(s, batch));
        }, 250);
      })
      .catch(setError);
    return () => {
      closed = true;
      es?.close();
      if (flush) clearInterval(flush);
    };
  }, [id, reloadKey]);

  const history = useData(() => (row ? api.scans(row.target) : Promise.resolve([])), [row?.target], row?.status === "running" ? 5000 : undefined);

  const findings = state.findings;
  const strip = useMemo(() => {
    const worst = new Map<string, Severity>();
    for (const x of findings) if (x.asset && (!worst.has(x.asset) || sevRank[x.severity] > sevRank[worst.get(x.asset)!])) worst.set(x.asset, x.severity);
    return [...state.assets.keys()].filter((k) => !k.startsWith("record:") && !k.startsWith("url:")).map((k) => worst.get(k));
  }, [state.assets, findings]);

  if (!id) return <div className="mx-auto max-w-7xl px-4 py-10">?id=</div>;
  const running = row?.status === "running";
  const doneMods = [...state.modules.values()].filter((m) => m.state !== "running").length;
  const total = state.progress.total || state.modules.size;

  const wasAuthenticated = (row?.options.auth_headers?.length ?? 0) > 0;
  async function rescan() {
    if (!row) return;
    // Header values are never stored, so an authenticated scan asks for them again first.
    if (wasAuthenticated && rescanAuth === undefined) {
      setRescanAuth("");
      return;
    }
    const headers = authHeaders(rescanAuth ?? "");
    const { auth_headers: _previous, ...options } = row.options;
    const r = await api.start({ ...options, ...(headers.length ? { headers } : {}) }).catch((e: Error) => (setError(e), null));
    if (r) {
      setRescanAuth(undefined);
      setTab("changes");
      router.push(`/scan/?id=${r.id}&against=${row.id}`);
    }
  }
  async function remove() {
    if (!row) return;
    await api.remove(row.id).then(() => router.push("/")).catch(setError);
  }

  return (
    <>
      <section className="chrome dots border-b border-line">
        <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
          <div className="flex flex-wrap items-center gap-3 text-sm text-ink-3">
            <Link href="/" className="hover:text-ink">
              {t("nav.overview")}
            </Link>
            <span>/</span>
            <span className="num">#{id}</span>
            {row && <StatusPill status={row.status} label={t(`status.${row.status}` as Key) ?? row.status} />}
          </div>
          <div className="mt-3 flex flex-wrap items-end justify-between gap-4">
            <div>
              <h1 className="num text-3xl font-extrabold tracking-tight sm:text-5xl">{row?.target ?? "…"}</h1>
              {row && (
                <p className="num mt-2 text-sm text-ink-2">
                  {f.date(row.started)} · {f.duration(row.started, row.finished)} · {row.options.rate ?? 20} req/s
                  {wasAuthenticated && <span className="ml-2 rounded border border-line px-1.5 py-0.5 text-xs text-ink-3">{t("scan.authenticated")} · {row.options.auth_headers!.join(", ")}</span>}
                </p>
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              {running ? (
                <button onClick={() => api.cancel(id).catch(setError)} className="inline-flex h-9 items-center gap-2 rounded-lg border border-line-strong px-3 text-sm font-semibold hover:border-high hover:text-high">
                  <Square size={14} /> {t("scan.cancel")}
                </button>
              ) : (
                row && (
                  <>
                    {row.id === id && snapshot && (
                      <>
                        <button onClick={() => downloadReport(row, snapshot, lang, t)} className="inline-flex h-9 items-center gap-2 rounded-lg border border-line-strong px-3 text-sm font-semibold hover:border-signal">
                          <Download size={14} /> {t("report.download")}
                        </button>
                        <a href={exportUrl(id, "sarif", comparison > 0 ? comparison : undefined)} download className="inline-flex h-9 items-center gap-2 rounded-lg border border-line-strong px-3 text-sm font-semibold hover:border-signal" title={t("export.sarifHint")}>
                          <FileCode size={14} /> SARIF
                        </a>
                        <a href={exportUrl(id, "cyclonedx")} download className="inline-flex h-9 items-center gap-2 rounded-lg border border-line-strong px-3 text-sm font-semibold hover:border-signal" title={t("export.cyclonedxHint")}>
                          <FileCode size={14} /> CycloneDX
                        </a>
                      </>
                    )}
                    <button onClick={rescan} className="inline-flex h-9 items-center gap-2 rounded-lg bg-signal px-3 text-sm font-bold text-signal-ink">
                      <RotateCw size={14} /> {t("scan.rescan")}
                    </button>
                    <button onClick={remove} className="inline-flex h-9 items-center gap-2 rounded-lg border border-line-strong px-3 text-sm font-semibold text-ink-2 hover:text-critical">
                      <Trash2 size={14} /> {t("scan.delete")}
                    </button>
                  </>
                )
              )}
            </div>
          </div>

          {rescanAuth !== undefined && row && (
            <form
              className="mt-5 max-w-2xl rounded-xl border border-line bg-surface p-4"
              onSubmit={(e) => {
                e.preventDefault();
                void rescan();
              }}
            >
              <p className="text-sm text-ink-2">{t("scan.rescanAuth")}</p>
              <AuthHeaders id="rescan-auth" value={rescanAuth} onChange={setRescanAuth} />
              <div className="mt-3 flex gap-2">
                <button type="submit" className="inline-flex h-9 items-center gap-2 rounded-lg bg-signal px-3 text-sm font-bold text-signal-ink">
                  <RotateCw size={14} /> {t("scan.rescan")}
                </button>
                <button type="button" onClick={() => setRescanAuth(undefined)} className="inline-flex h-9 items-center rounded-lg border border-line-strong px-3 text-sm font-semibold text-ink-2">
                  {t("scan.cancel")}
                </button>
              </div>
            </form>
          )}

          {running && total > 0 && (
            <div className="mt-5">
              <div className="h-1.5 overflow-hidden rounded-full bg-surface-3">
                <div className="h-full bg-signal transition-all" style={{ width: `${(doneMods / total) * 100}%` }} />
              </div>
              <p className="num mt-1.5 text-xs text-ink-3">
                {doneMods}/{total} {t("scan.progress")} · {[...state.modules.values()].filter((m) => m.state === "running").map((m) => m.name).join(", ")}
              </p>
            </div>
          )}

          {strip.length > 0 && (
            <div className="mt-5 flex flex-wrap gap-[3px]" aria-hidden>
              {strip.map((s, i) => (
                <span key={i} className={`h-2.5 w-2.5 rounded-[2px] ${s ? sevBg(s) : "bg-surface-3"}`} />
              ))}
            </div>
          )}

          {(history.data?.length ?? 0) > 1 && (
            <div className="mt-5 flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-ink-3">{t("scan.history")}:</span>
              {history.data!.slice(0, 12).map((h) => (
                <Link key={h.id} href={`/scan/?id=${h.id}`} className={`num rounded border px-1.5 py-0.5 ${h.id === id ? "border-signal text-signal" : "border-line text-ink-2 hover:text-ink"}`}>
                  #{h.id}
                </Link>
              ))}
            </div>
          )}
        </div>
      </section>

      <div className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        <ErrorNote error={error} />
        <div role="tablist" className="mb-5 flex gap-1 overflow-x-auto border-b border-line">
          {[...TABS, ...(snapshot && row?.id === id ? ["assessment" as const] : [])].map((x) => {
            const n = x === "findings" ? findings.length : x === "assets" ? state.assets.size : null;
            return (
              <button
                key={x}
                role="tab"
                aria-selected={tab === x}
                onClick={() => {
                  setTab(x);
                  setSelectedFinding(undefined);
                  if (x === "assessment") setAssessmentOpened(true);
                }}
                className={`-mb-px whitespace-nowrap border-b-2 px-3 py-2.5 text-sm font-semibold ${tab === x ? "border-signal text-ink" : "border-transparent text-ink-3 hover:text-ink-2"}`}
              >
                {t(`tab.${x}` as Key)} {n !== null && <span className="num text-ink-3">{n}</span>}
              </button>
            );
          })}
        </div>
        {tab === "findings" && <Findings key={`${id}-${snapshot ? "saved" : "live"}-${linkedFinding ?? ""}`} findings={findings} assets={state.assets} referencePrefix="F" initialFinding={selectedFinding ?? linkedFinding} scanId={snapshot && row?.id === id ? id : undefined} triage={triage?.scan === id ? triage.statuses : undefined} onTriage={(index, status) => setTriage((current) => current?.scan === id ? { scan: id, statuses: { ...current.statuses, [index]: status } } : current)} />}
        {assessmentOpened && snapshot && row?.id === id && (
          <div hidden={tab !== "assessment"}>
            <ScanAssessment key={id} scan={row} snapshot={snapshot} showFinding={(index) => {
              setSelectedFinding(index);
              setTab("findings");
            }} showChanges={() => setTab("changes")} />
          </div>
        )}
        {tab === "graph" && <Graph assets={state.assets} edges={state.edges} findings={findings} />}
        {tab === "assets" && <Assets assets={state.assets} />}
        {tab === "changes" && (running || row?.id !== id ? <p className="text-ink-3">…</p> : <Changes id={id} against={comparison > 0 && Number.isSafeInteger(comparison) ? comparison : undefined} />)}
        {tab === "log" && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-1.5">
              {[...state.modules.values()].map((m) => (
                <span
                  key={m.name}
                  title={m.error}
                  className={`num rounded border px-2 py-0.5 text-xs ${m.state === "running" ? "border-signal/50 text-signal" : m.state === "ok" ? "border-line text-ink-2" : "border-critical/50 text-critical"}`}
                >
                  {m.state === "ok" ? "✓" : m.state === "failed" ? "✗" : "…"} {m.name}
                </span>
              ))}
            </div>
            {state.log.length === 0 ? (
              <p className="text-sm text-ink-3">{t("log.empty")}</p>
            ) : (
              <pre className="num max-h-[60vh] overflow-auto rounded-xl border border-line bg-[var(--chrome)] p-4 text-xs leading-relaxed text-ink-2">
                {state.log.map((l) => `${l.at.slice(11, 19)}  ${l.level.padEnd(5)} ${l.message}`).join("\n")}
              </pre>
            )}
          </div>
        )}
      </div>
    </>
  );
}

export default function ScanPage() {
  return (
    <Suspense>
      <ScanView />
    </Suspense>
  );
}
