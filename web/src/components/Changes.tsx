"use client";

import Link from "next/link";
import { ApiError, api, type Asset, type Finding } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useData } from "@/lib/use-data";
import { ErrorNote } from "./ErrorNote";
import { SevBadge } from "./Severity";

function AssetList({ items, sign, cls }: { items: Asset[]; sign: string; cls: string }) {
  return (
    <ul className="num space-y-1 text-sm">
      {items.map((a) => (
        <li key={`${a.kind}:${a.key}`} className="flex gap-2">
          <span className={cls}>{sign}</span>
          <span className="w-24 shrink-0 text-ink-3">{a.kind}</span>
          <span className="truncate">{a.label}</span>
        </li>
      ))}
    </ul>
  );
}

function FindingList({ items }: { items: Finding[] }) {
  return (
    <ul className="space-y-1.5 text-sm">
      {items.map((f) => (
        <li key={`${f.module}|${f.title}|${f.asset}`} className="grid grid-cols-[96px_1fr] gap-3">
          <SevBadge s={f.severity} />
          <span className="truncate">
            {f.title} <span className="num text-xs text-ink-3">{f.asset?.slice(f.asset.indexOf(":") + 1)}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

export function Changes({ id, against }: { id: number; against?: number }) {
  const { t } = useI18n();
  const d = useData(() => api.diff(id, against), [id, against]);
  if (d.error instanceof ApiError && d.error.status === 404) return <p className="rounded-xl border border-dashed border-line p-8 text-center text-ink-3">{t("changes.none")}</p>;
  if (d.error) return <ErrorNote error={d.error} />;
  if (!d.data) return null;
  const x = d.data.diff;
  const persistent = x.persistent_findings ?? [];
  const unverified = x.unverified_findings ?? [];
  const empty = !x.incomplete && !x.new_assets.length && !x.gone_assets.length && !x.changed.length && !x.new_findings.length && !x.resolved_findings.length && !unverified.length && !persistent.length;
  const box = "rounded-xl border border-line bg-surface p-4";
  const h = "mb-3 flex items-baseline justify-between text-sm font-bold";
  return (
    <div className="space-y-4">
      <p className="text-sm text-ink-2">
        {t("changes.against")}{" "}
        <Link className="num font-semibold text-signal" href={`/scan/?id=${d.data.against}`}>
          #{d.data.against}
        </Link>
      </p>
      {x.incomplete && <p className="rounded-lg border border-line p-3 text-sm text-ink-2">{t("changes.incomplete")}</p>}
      {empty && <p className="rounded-xl border border-dashed border-line p-8 text-center text-ink-3">{t("changes.same")}</p>}
      <div className="grid gap-4 lg:grid-cols-2">
        {x.new_findings.length > 0 && (
          <section className={box}>
            <h3 className={h}>
              {t("changes.newFindings")} <span className="num text-ink-3">{x.new_findings.length}</span>
            </h3>
            <FindingList items={x.new_findings} />
          </section>
        )}
        {x.resolved_findings.length > 0 && (
          <section className={box}>
            <h3 className={h}>
              {t("changes.resolved")} <span className="num text-ink-3">{x.resolved_findings.length}</span>
            </h3>
            <FindingList items={x.resolved_findings} />
          </section>
        )}
        {persistent.length > 0 && (
          <section className={box}>
            <h3 className={h}>
              {t("changes.persistent")} <span className="num text-ink-3">{persistent.length}</span>
            </h3>
            <FindingList items={persistent} />
          </section>
        )}
        {unverified.length > 0 && (
          <section className={box}>
            <h3 className={h}>
              {t("changes.unverified")} <span className="num text-ink-3">{unverified.length}</span>
            </h3>
            <FindingList items={unverified} />
          </section>
        )}
        {x.new_assets.length > 0 && (
          <section className={box}>
            <h3 className={h}>
              {t("changes.new")} <span className="num text-ink-3">{x.new_assets.length}</span>
            </h3>
            <AssetList items={x.new_assets} sign="+" cls="text-signal" />
          </section>
        )}
        {x.gone_assets.length > 0 && (
          <section className={box}>
            <h3 className={h}>
              {t("changes.gone")} <span className="num text-ink-3">{x.gone_assets.length}</span>
            </h3>
            <AssetList items={x.gone_assets} sign="−" cls="text-critical" />
          </section>
        )}
        {x.changed.length > 0 && (
          <section className={`${box} lg:col-span-2`}>
            <h3 className={h}>
              {t("changes.changed")} <span className="num text-ink-3">{x.changed.length}</span>
            </h3>
            <ul className="num space-y-1 text-sm">
              {x.changed.map((c) => (
                <li key={`${c.asset}|${c.field}`} className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_90px_minmax(0,1fr)_minmax(0,1fr)]">
                  <span className="truncate">{c.asset.slice(c.asset.indexOf(":") + 1)}</span>
                  <span className="text-ink-3">{c.field}</span>
                  <span className="truncate text-critical line-through">{JSON.stringify(c.before)}</span>
                  <span className="truncate text-signal">{JSON.stringify(c.after)}</span>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </div>
  );
}
