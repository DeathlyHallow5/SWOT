"use client";

import { useMemo, useState } from "react";
import { type Asset, type AssetKind, KINDS } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

const SUMMARY = ["status", "title", "service", "banner", "category", "issuer", "not_after", "location"];

function summary(a: Asset): string {
  const at = a.attrs ?? {};
  return SUMMARY.filter((k) => at[k] !== undefined && at[k] !== null && at[k] !== "")
    .map((k) => `${k}: ${typeof at[k] === "string" ? at[k] : JSON.stringify(at[k])}`)
    .join(" · ");
}

export function Assets({ assets }: { assets: Map<string, Asset> }) {
  const { t } = useI18n();
  const byKind = useMemo(() => {
    const m = new Map<AssetKind, Asset[]>();
    for (const a of assets.values()) m.set(a.kind, [...(m.get(a.kind) ?? []), a]);
    for (const v of m.values()) v.sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true }));
    return m;
  }, [assets]);
  const first = KINDS.find((k) => byKind.get(k)?.length) ?? "domain";
  const [kind, setKind] = useState<AssetKind | null>(null);
  const k = kind ?? first;
  const [open, setOpen] = useState<string | null>(null);
  const list = byKind.get(k) ?? [];

  return (
    <div>
      <div className="flex flex-wrap gap-1.5">
        {KINDS.map((x) => (
          <button
            key={x}
            onClick={() => setKind(x)}
            disabled={!byKind.get(x)?.length}
            aria-pressed={k === x}
            className={`num rounded-md border px-2.5 py-1 text-xs disabled:opacity-40 ${k === x ? "border-signal/50 bg-signal-soft" : "border-line text-ink-2"}`}
          >
            {x} <span className="text-ink-3">{byKind.get(x)?.length ?? 0}</span>
          </button>
        ))}
      </div>
      <div className="mt-4 overflow-hidden rounded-xl border border-line bg-surface">
        {list.length === 0 && <p className="p-8 text-center text-sm text-ink-3">{t("assets.none")}</p>}
        <ul className="divide-y divide-line">
          {list.map((a) => {
            const id = `${a.kind}:${a.key}`;
            return (
              <li key={id}>
                <button onClick={() => setOpen(open === id ? null : id)} aria-expanded={open === id} className="grid w-full gap-1 px-4 py-2.5 text-left hover:bg-surface-2 sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)_auto] sm:gap-4">
                  <span className="num truncate text-sm font-semibold">{a.label}</span>
                  <span className="truncate text-xs text-ink-2">{summary(a)}</span>
                  <span className="num text-[11px] text-ink-3">{a.source}</span>
                </button>
                {open === id && (
                  <pre className="num max-h-80 overflow-auto border-t border-line bg-bg px-4 py-3 text-xs text-ink-2">{JSON.stringify({ key: a.key, ...a.attrs }, null, 2)}</pre>
                )}
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}
