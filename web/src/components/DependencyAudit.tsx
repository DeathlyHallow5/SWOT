"use client";

import { useState } from "react";
import { api, type DependencyAudit } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { downloadFile } from "@/lib/report";
import { ErrorNote } from "./ErrorNote";

const MAX_INPUT = 8 * 1024 * 1024;

export function DependencyAuditPanel() {
  const { t } = useI18n();
  const [inventory, setInventory] = useState<File>();
  const [advisories, setAdvisories] = useState<File>();
  const [result, setResult] = useState<DependencyAudit>();
  const [error, setError] = useState<Error>();
  const [busy, setBusy] = useState(false);

  async function audit() {
    if (!inventory || !advisories || inventory.size > MAX_INPUT || advisories.size > MAX_INPUT) {
      setError(new Error(t("dependencies.badFiles")));
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const [input, osv] = await Promise.all([inventory.text(), advisories.text()]);
      setResult(await api.auditDependencies(input, osv));
    } catch (error) {
      setError(error as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="space-y-4 rounded-xl border border-line bg-surface p-4" aria-labelledby="dependency-audit">
      <h1 id="dependency-audit" className="text-xl font-semibold">{t("dependencies.title")}</h1>
      <div className="flex flex-wrap items-end gap-3">
        <label className="grid w-full min-w-0 grid-cols-[minmax(0,1fr)] gap-1 text-sm sm:w-auto">
          {t("dependencies.inventory")}
          <input type="file" accept=".lock,.json" disabled={busy} onChange={(event) => {
            setInventory(event.target.files?.[0]);
            setResult(undefined);
          }} className="w-full min-w-0" />
        </label>
        <label className="grid w-full min-w-0 grid-cols-[minmax(0,1fr)] gap-1 text-sm sm:w-auto">
          {t("dependencies.advisories")}
          <input type="file" accept=".json,application/json" disabled={busy} onChange={(event) => {
            setAdvisories(event.target.files?.[0]);
            setResult(undefined);
          }} className="w-full min-w-0" />
        </label>
        <button type="button" disabled={busy || !inventory || !advisories} onClick={audit} className="rounded-lg bg-signal px-3 py-2 text-sm font-bold text-signal-ink disabled:opacity-50">
          {busy ? t("assessment.running") : t("dependencies.run")}
        </button>
      </div>
      <ErrorNote error={error ?? null} />
      {result && (
        <>
          <dl className="grid grid-cols-2 gap-3 text-sm lg:grid-cols-4">
            <div><dt className="text-ink-3">{t("dependencies.components")}</dt><dd className="num">{result.components}</dd></div>
            <div><dt className="text-ink-3">{t("dependencies.excluded")}</dt><dd className="num">{result.skipped_components}</dd></div>
            <div><dt className="text-ink-3">{t("dependencies.records")}</dt><dd className="num">{result.advisories}</dd></div>
            <div><dt className="text-ink-3">{t("dependencies.skippedRanges")}</dt><dd className="num">{result.skipped_ranges}</dd></div>
          </dl>
          {result.matches.length ? (
            <ul className="divide-y divide-line border-y border-line">
              {result.matches.map((item) => (
                <li key={JSON.stringify([item.ecosystem, item.package, item.version, item.advisory])} className="space-y-1 py-2 text-sm">
                  <p className="num break-all font-semibold">{item.ecosystem} · {item.package}@{item.version} · {item.advisory}</p>
                  <p className="break-words text-ink-2">{t(`dependencies.${item.basis}`)}{item.aliases.length > 0 && ` · ${item.aliases.join(", ")}`}</p>
                </li>
              ))}
            </ul>
          ) : <p className="text-sm text-ink-3">{t("dependencies.noMatches")}</p>}
          <button type="button" onClick={() => downloadFile("adrenaline-dependencies.json", "application/json", JSON.stringify(result, null, 2))} className="rounded-lg border border-line-strong px-3 py-2 text-sm">
            {t("dependencies.download")}
          </button>
        </>
      )}
    </section>
  );
}
