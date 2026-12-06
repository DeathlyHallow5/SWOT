"use client";

import Link from "next/link";
import { api } from "@/lib/api";
import { type Key, useFormat, useI18n } from "@/lib/i18n";
import { useData } from "@/lib/use-data";
import { NewScan } from "@/components/NewScan";
import { SevBar, SevCounts, StatusPill } from "@/components/Severity";
import { ErrorNote } from "@/components/ErrorNote";

export default function Overview() {
  const { t } = useI18n();
  const f = useFormat();
  const targets = useData(api.targets, [], 4000);
  const rows = targets.data ?? [];
  const scans = rows.reduce((n, r) => n + r.scans, 0);
  const open = rows.reduce((n, r) => n + (r.last.counts?.findings ?? 0), 0);
  const severe = rows.reduce((n, r) => n + (r.last.counts ? r.last.counts.critical + r.last.counts.high : 0), 0);

  return (
    <>
      <section className="chrome dots border-b border-line">
        <div className="mx-auto grid max-w-7xl gap-8 px-4 py-10 sm:px-6 lg:grid-cols-[1fr_auto] lg:items-end">
          <div>
            <h1 className="text-4xl font-extrabold tracking-tight sm:text-6xl">{t("hero.title")}</h1>
            <p className="mt-4 max-w-2xl text-ink-2">{t("hero.sub")}</p>
          </div>
          <dl className="grid grid-cols-3 gap-3">
            {[
              { k: "hero.targets" as Key, v: rows.length },
              { k: "hero.scans" as Key, v: scans },
              { k: "hero.open" as Key, v: open, sub: `${severe} ${t("hero.critical")}` },
            ].map((s) => (
              <div key={s.k} className="min-w-28 rounded-xl border border-line bg-surface px-4 py-3">
                <dt className="text-xs font-semibold text-ink-3">{t(s.k)}</dt>
                <dd className="num mt-1 text-3xl font-bold">{f.num(s.v)}</dd>
                {s.sub && <dd className="mt-0.5 text-[11px] text-ink-3">{s.sub}</dd>}
              </div>
            ))}
          </dl>
        </div>
      </section>

      <div className="mx-auto max-w-7xl space-y-8 px-4 py-8 sm:px-6">
        <NewScan />

        <section>
          <h2 className="mb-3 text-lg font-bold">{t("targets.title")}</h2>
          <ErrorNote error={targets.error} />
          {targets.data && rows.length === 0 && <p className="rounded-xl border border-dashed border-line p-8 text-center text-ink-3">{t("targets.empty")}</p>}
          {rows.length > 0 && (
            <div className="overflow-x-auto rounded-xl border border-line bg-surface">
              <table className="w-full min-w-[720px] text-sm">
                <thead className="border-b border-line text-left text-xs text-ink-3">
                  <tr>
                    <th className="px-4 py-3 font-semibold">{t("targets.target")}</th>
                    <th className="px-4 py-3 font-semibold">{t("targets.last")}</th>
                    <th className="w-56 px-4 py-3 font-semibold">{t("targets.findings")}</th>
                    <th className="px-4 py-3 text-right font-semibold">{t("targets.assets")}</th>
                    <th className="px-4 py-3 text-right font-semibold">{t("targets.scans")}</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.target} className="border-b border-line last:border-0 hover:bg-surface-2">
                      <td className="px-4 py-3">
                        <Link href={`/scan/?id=${r.last.id}`} className="num font-semibold hover:text-signal">
                          {r.target}
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <StatusPill status={r.last.status} label={t(`status.${r.last.status}` as Key) ?? r.last.status} />
                          <span className="text-xs text-ink-3">{f.date(r.last.started)}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <SevBar counts={r.last.counts} />
                        <div className="mt-1.5">
                          <SevCounts counts={r.last.counts} />
                        </div>
                      </td>
                      <td className="num px-4 py-3 text-right">{r.last.counts ? f.num(r.last.counts.assets) : "—"}</td>
                      <td className="num px-4 py-3 text-right text-ink-2">{r.scans}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </>
  );
}
