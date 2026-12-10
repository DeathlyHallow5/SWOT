"use client";

import Link from "next/link";
import { api } from "@/lib/api";
import { useFormat, useI18n } from "@/lib/i18n";
import { useData } from "@/lib/use-data";
import { ErrorNote } from "./ErrorNote";

export function FindingTimeline({ scanId, index }: { scanId: number; index: number }) {
  const { t } = useI18n();
  const format = useFormat();
  const { data: history, error } = useData(() => api.findingHistory(scanId, index), [scanId, index]);

  return (
    <section className="space-y-2 border-t border-line pt-3">
      <h3 className="font-semibold">{t("finding.timeline")}</h3>
      <ErrorNote error={error} />
      {history && (
        <>
          <p className="num text-xs text-ink-3 break-all" title={history.id}>{history.id}</p>
          <dl className="grid gap-2 sm:grid-cols-2 text-xs">
            <div><dt className="text-ink-3">{t("finding.firstSeen")}</dt><dd className="num">{format.date(history.first_seen)}</dd></div>
            <div><dt className="text-ink-3">{t("finding.lastSeen")}</dt><dd className="num">{format.date(history.last_seen)}</dd></div>
          </dl>
          {history.truncated && <p className="text-xs text-ink-3">{t("finding.historyTruncated")}</p>}
          <ol className="max-h-48 divide-y divide-line overflow-y-auto text-xs">
            {history.points.map((point) => (
              <li key={point.scan} className="flex flex-wrap items-baseline gap-2 py-1.5">
                <Link className="num text-signal" href={`/scan/?id=${point.scan}${point.finding !== undefined ? `&finding=${point.finding}` : ""}`}>#{point.scan}</Link>
                <span className="num text-ink-3">{format.date(point.at)}</span>
                <span>{t(`finding.state.${point.state}`)}</span>
              </li>
            ))}
          </ol>
        </>
      )}
    </section>
  );
}
