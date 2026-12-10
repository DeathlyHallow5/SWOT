"use client";

import { useState } from "react";
import { api, type AssessmentResponse, type ScanRow, type Snapshot } from "@/lib/api";
import { type Key, useI18n } from "@/lib/i18n";
import { scannedRoutes } from "@/lib/scan-state";
import { downloadReport } from "@/lib/report";
import { ErrorNote } from "./ErrorNote";
import { Findings } from "./Findings";

export function ScanAssessment({ scan, snapshot, showFinding, showChanges }: {
  scan: ScanRow;
  snapshot: Snapshot;
  showFinding: (index: number) => void;
  showChanges: () => void;
}) {
  const { lang, t } = useI18n();
  const [openapi, setOpenapi] = useState<File>();
  const [observations, setObservations] = useState<File>();
  const [result, setResult] = useState<AssessmentResponse>();
  const [busy, setBusy] = useState(false);
  const [askedAi, setAskedAi] = useState(false);
  const [error, setError] = useState<Error>();
  const routes = result?.assessment.routes ?? scannedRoutes(snapshot);
  const declared = routes.filter((route) => route.declared);
  const counted = declared.length ? declared : routes;

  async function run(ai: boolean) {
    setBusy(true);
    setError(undefined);
    try {
      const read = async (file?: File) => {
        if (!file) return undefined;
        if (file.size > 750_000) throw new Error(t("assessment.badFiles"));
        return JSON.parse(await file.text()) as unknown;
      };
      const spec = await read(openapi);
      const responses = await read(observations);
      if (responses !== undefined && !Array.isArray(responses)) throw new Error(t("assessment.badFiles"));
      setResult(await api.assessment(scan.id, { openapi: spec, observations: responses, ai, language: lang }));
      setAskedAi(ai);
    } catch (error) {
      setError(error instanceof SyntaxError ? new Error(t("assessment.badFiles")) : error as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end gap-3">
        <label className="grid gap-1 text-sm">
          {t("assessment.openapi")}
          <input type="file" accept=".json,application/json" disabled={busy} onChange={(event) => {
            setOpenapi(event.target.files?.[0]);
            setResult(undefined);
          }} className="max-w-full" />
        </label>
        <label className="grid gap-1 text-sm">
          {t("assessment.observations")}
          <input type="file" accept=".json,application/json" disabled={busy} onChange={(event) => {
            setObservations(event.target.files?.[0]);
            setResult(undefined);
          }} className="max-w-full" />
        </label>
        <button type="button" disabled={busy} onClick={() => run(false)} className="rounded-lg bg-signal px-3 py-2 text-sm font-bold text-signal-ink disabled:opacity-50">
          {busy ? t("assessment.running") : t("assessment.run")}
        </button>
        {result?.ai_enabled && (
          <button type="button" disabled={busy} onClick={() => run(true)} className="rounded-lg border border-line-strong px-3 py-2 text-sm disabled:opacity-50">
            {t("assessment.ai")}
          </button>
        )}
        {result && (
          <button type="button" onClick={() => downloadReport(scan, snapshot, lang, t, result)} className="rounded-lg border border-line-strong px-3 py-2 text-sm">
            {t("report.download")}
          </button>
        )}
      </div>
      <ErrorNote error={error ?? null} />
      {snapshot.authentication && (
        <p className="text-sm text-ink-2">
          {t("scan.authenticated")}: <span className="num">{snapshot.authentication.origin}</span> · {snapshot.authentication.headers.join(", ")}
        </p>
      )}
      {routes.length > 0 && (
        <>
          <h2 id="assessment-coverage" className="font-semibold">
            {t(declared.length ? "assessment.coverage" : "assessment.known")} · {counted.filter((route) => route.state === "checked").length}/{counted.length}
          </h2>
          <ul className="divide-y divide-line rounded-xl border border-line text-sm">
            {routes.map(({ method, route, declared: listed, state, status, reason, source, authenticated, checks }) => (
              <li key={JSON.stringify([method, route])} className="flex flex-wrap justify-between gap-2 px-4 py-2">
                <span className="num break-all">
                  {method} {route}
                  {source && <span className="ml-2 text-xs text-ink-3">{t(`assessment.source.${source}` as Key) ?? source}</span>}
                  {authenticated && <span className="ml-2 rounded border border-line px-1 text-xs text-ink-3">{t("assessment.authenticated")}</span>}
                </span>
                <span className="text-ink-2">
                  {t(`assessment.${state}`)}{status && ` · HTTP ${status}`}
                  {reason && !["headers_evaluated", "response_received", "http_status"].includes(reason) && ` · ${t(`assessment.reason.${reason}` as Key) ?? reason}`}
                  {declared.length > 0 && !listed && ` · ${t("assessment.undeclared")}`}
                </span>
                {checks && checks.length > 0 && (
                  <details className="w-full text-xs text-ink-2">
                    <summary className="cursor-pointer">{t("assessment.rules")}</summary>
                    <ul className="mt-1 grid gap-1">
                      {checks.map((check) => (
                        <li key={check.rule} className="break-all"><span className="num">{check.rule}</span> · {t(`assessment.rules.${check.result}`)}</li>
                      ))}
                    </ul>
                  </details>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      {result && (
        <>
          <Findings findings={result.assessment.findings} assets={new Map()} referencePrefix="H" />
          {!result.ai_enabled && <p className="text-sm text-ink-3">{t("assessment.aiDisabled")}</p>}
          {askedAi && (
            <section className="space-y-2" aria-label={t("assessment.aiNotes")}>
              <h2 className="font-semibold">{t("assessment.aiNotes")}</h2>
              {result.notes.length === 0 && <p className="text-sm text-ink-3">{t("assessment.noNotes")}</p>}
              {result.notes.map((note, i) => {
                const index = Number(note.reference.slice(1)) - 1;
                const f = note.reference.startsWith("F") ? snapshot.findings[index] : undefined;
                const routeFinding = note.reference.startsWith("H");
                return (
                  <p key={i} className="text-sm">
                    {routeFinding && <a className="underline" href={`#finding-${note.reference}`}>{note.reference}</a>}
                    {f && <button type="button" className="underline" onClick={() => showFinding(index)}>{f.title}</button>}
                    {note.reference === "coverage" && <a className="underline" href="#assessment-coverage">{t("assessment.coverage")}</a>}
                    {note.reference === "changes" && <button type="button" className="underline" onClick={showChanges}>{t("tab.changes")}</button>}
                    {" · "}{note.text}
                  </p>
                );
              })}
            </section>
          )}
        </>
      )}
    </div>
  );
}
