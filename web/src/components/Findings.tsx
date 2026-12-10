"use client";

import { ChevronRight } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { type Asset, type Finding, SEVERITIES, type Severity, TRIAGE_STATUSES, type TriageStatus } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { findingDetail, sortFindings } from "@/lib/scan-state";
import { FindingTriage } from "./FindingTriage";
import { FindingTimeline } from "./FindingTimeline";
import { SevBadge, sevBg } from "./Severity";

export function Findings({ findings, assets, referencePrefix, initialFinding, scanId, triage, onTriage }: { findings: Finding[]; assets: Map<string, Asset>; referencePrefix?: string; initialFinding?: number; scanId?: number; triage?: Record<number, TriageStatus>; onTriage?: (index: number, status: TriageStatus) => void }) {
  const { t } = useI18n();
  const [sev, setSev] = useState<Severity | null>(null);
  const [mod, setMod] = useState("");
  const [review, setReview] = useState<TriageStatus | "">("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<number | null>(initialFinding ?? null);
  useEffect(() => {
    if (initialFinding !== undefined && referencePrefix) {
      document.getElementById(`finding-${referencePrefix}${initialFinding + 1}`)?.scrollIntoView({ block: "nearest" });
    }
  }, [initialFinding, referencePrefix]);
  const modules = useMemo(() => [...new Set(findings.map((f) => f.module))].sort(), [findings]);
  const counts = useMemo(() => Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length])) as Record<Severity, number>, [findings]);
  const indexes = useMemo(() => new Map(findings.map((finding, index) => [finding, index])), [findings]);
  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return sortFindings(findings).filter(
      (f) =>
        (!sev || f.severity === sev) &&
        (!mod || f.module === mod) &&
        (!review || (triage?.[indexes.get(f) ?? -1] ?? "open") === review) &&
        (!needle || [f.title, f.asset ?? "", f.module, findingDetail(f) ?? ""].some((s) => s.toLowerCase().includes(needle))),
    );
  }, [findings, sev, mod, q, review, triage, indexes]);
  const label = (id?: string) => (id ? (assets.get(id)?.label ?? id.slice(id.indexOf(":") + 1)) : "—");

  return (
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <button onClick={() => setSev(null)} aria-pressed={!sev} className={`rounded-md border px-2.5 py-1 text-xs font-semibold ${!sev ? "border-line-strong bg-surface-3" : "border-line text-ink-2"}`}>
          {t("findings.all")} <span className="num text-ink-3">{findings.length}</span>
        </button>
        {SEVERITIES.map((s) => (
          <button
            key={s}
            onClick={() => setSev(sev === s ? null : s)}
            aria-pressed={sev === s}
            disabled={!counts[s]}
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold uppercase disabled:opacity-40 ${sev === s ? "border-line-strong bg-surface-3" : "border-line text-ink-2"}`}
          >
            <span className={`h-2 w-2 rounded-sm ${sevBg(s)}`} />
            {s} <span className="num text-ink-3">{counts[s]}</span>
          </button>
        ))}
        <select value={mod} onChange={(e) => setMod(e.target.value)} className="num h-8 rounded-md border border-line bg-surface-2 px-2 text-xs">
          <option value="">{t("findings.module")}: {t("findings.all")}</option>
          {modules.map((m) => (
            <option key={m}>{m}</option>
          ))}
        </select>
        {scanId !== undefined && (
          <select aria-label={t("triage.status")} value={review} onChange={(event) => setReview(event.target.value as TriageStatus | "")} className="h-8 rounded-md border border-line bg-surface-2 px-2 text-xs">
            <option value="">{t("triage.status")} · {t("findings.all")}</option>
            {TRIAGE_STATUSES.map((value) => <option key={value} value={value}>{t(`triage.${value}`)}</option>)}
          </select>
        )}
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("findings.search")} className="h-8 min-w-56 flex-1 rounded-md border border-line bg-surface-2 px-3 text-sm" />
      </div>

      <ul className="mt-4 divide-y divide-line overflow-hidden rounded-xl border border-line bg-surface">
        {list.length === 0 && <li className="p-8 text-center text-sm text-ink-3">{t("findings.none")}</li>}
        {list.map((f) => {
          const i = indexes.get(f)!;
          const detail = findingDetail(f);
          const reviewStatus = triage?.[i];
          return (
          <li key={i} id={referencePrefix ? `finding-${referencePrefix}${i + 1}` : undefined}>
            <button onClick={() => setOpen(open === i ? null : i)} aria-expanded={open === i} className="grid w-full grid-cols-[96px_1fr_auto] items-center gap-3 px-4 py-3 text-left hover:bg-surface-2">
              <SevBadge s={f.severity} />
              <span className="min-w-0">
                <span className="block truncate font-semibold">{f.title}</span>
                <span className="num block truncate text-xs text-ink-3">{f.observation ? `${f.observation.method} ${f.observation.route}` : label(f.asset)}{scanId !== undefined && reviewStatus && reviewStatus !== "open" && ` · ${t(`triage.${reviewStatus}`)}`}</span>
              </span>
              <span className="flex items-center gap-3">
                <span className="num hidden rounded border border-line px-1.5 py-0.5 text-[11px] text-ink-3 sm:inline">{f.module}</span>
                <ChevronRight size={16} className={`text-ink-3 transition-transform ${open === i ? "rotate-90" : ""}`} />
              </span>
            </button>
            {open === i && (
              <div className="space-y-3 border-t border-line bg-surface-2 px-4 py-4 text-sm sm:pl-[124px]">
                {(f.observation || f.confidence || f.rule) && (
                  <dl className="grid gap-2 sm:grid-cols-2">
                    {f.observation && <div><dt className="text-xs text-ink-3">{t("finding.observation")}</dt><dd className="num break-all">{f.observation.method} {f.observation.route} · HTTP {f.observation.status}</dd></div>}
                    <div><dt className="text-xs text-ink-3">{t("finding.confidence")}</dt><dd>{f.confidence ? t(`finding.confidence.${f.confidence}`) : t("finding.observed")}</dd></div>
                    {(f.observation || f.rule) && <div><dt className="text-xs text-ink-3">{t("findings.module")}</dt><dd className="num">{f.module} · {f.observation?.rule ?? f.rule}</dd></div>}
                  </dl>
                )}
                {f.classification && (
                  <div>
                    <div className="text-xs text-ink-3">{t("finding.classification")}</div>
                    <div className="num break-all">
                      {[f.classification.reference, f.classification.cve, f.classification.cwe, f.classification.cvss, f.classification.source].filter(Boolean).join(" · ")}
                      {f.classification.url && (
                        <>
                          {" · "}
                          <a href={f.classification.url} target="_blank" rel="noopener noreferrer" className="underline">{t("finding.source")}</a>
                        </>
                      )}
                    </div>
                  </div>
                )}
                {detail && <p className="text-ink-2">{detail}</p>}
                {f.evidence && (
                  <div>
                    <div className="text-xs font-semibold uppercase tracking-wide text-ink-3">{t("findings.evidence")}</div>
                    <pre className="num mt-1 overflow-x-auto whitespace-pre-wrap rounded-lg border border-line bg-bg p-3 text-xs">{f.evidence}</pre>
                  </div>
                )}
                {f.remediation && (
                  <div>
                    <div className="text-xs font-semibold uppercase tracking-wide text-ink-3">{t("findings.fix")}</div>
                    <p className="mt-1">{f.remediation}</p>
                  </div>
                )}
                {scanId !== undefined && (
                  <div key={`${scanId}-${i}`} className="space-y-3">
                    <FindingTriage scanId={scanId} index={i} onSaved={(status) => onTriage?.(i, status)} />
                    <FindingTimeline scanId={scanId} index={i} />
                  </div>
                )}
              </div>
            )}
          </li>
          );
        })}
      </ul>
    </div>
  );
}
