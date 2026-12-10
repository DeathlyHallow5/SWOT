"use client";

import { Play } from "lucide-react";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { api, type ModuleInfo } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useData } from "@/lib/use-data";
import { ErrorNote } from "./ErrorNote";

const PHASES: ModuleInfo["phase"][] = ["discover", "resolve", "ports", "probe", "analyze", "correlate"];

/** Non-empty, non-comment `Name: value` lines of the authentication field. */
export const authHeaders = (text: string) => text.split("\n").map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));

/** Textarea for request headers that are sent to the scan's origin and never stored. */
export function AuthHeaders({ value, onChange, id = "auth-headers" }: { value: string; onChange: (value: string) => void; id?: string }) {
  const { t } = useI18n();
  return (
    <div className="mt-2">
      <textarea
        id={id}
        aria-label={t("new.auth")}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        rows={3}
        placeholder={"Authorization: Bearer …\nCookie: sid=…"}
        autoComplete="off"
        spellCheck={false}
        className="num block w-full rounded-lg border border-line-strong bg-surface-2 px-3 py-2 text-sm text-ink placeholder:text-ink-3"
      />
      <p className="mt-1.5 text-xs text-ink-3">{t("new.authHint")}</p>
    </div>
  );
}

export function NewScan({ initialTarget = "" }: { initialTarget?: string }) {
  const { t } = useI18n();
  const router = useRouter();
  const modules = useData(api.modules, []);
  const settings = useData(api.settings, []);
  const [target, setTarget] = useState(initialTarget);
  const [rate, setRate] = useState(20);
  const [priv, setPriv] = useState(false);
  const [intrusive, setIntrusive] = useState(false);
  const [auth, setAuth] = useState("");
  const [off, setOff] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const max = settings.data?.max_rate ?? 100;

  const grouped = useMemo(() => {
    const m = modules.data?.filter((x) => x.name !== "seed") ?? [];
    return PHASES.map((p) => ({ phase: p, items: m.filter((x) => x.phase === p) })).filter((g) => g.items.length);
  }, [modules.data]);

  const toggle = (name: string) =>
    setOff((s) => {
      const n = new Set(s);
      if (n.has(name)) n.delete(name);
      else n.add(name);
      return n;
    });

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!target.trim()) return;
    const headers = authHeaders(auth);
    if (headers.length && !target.includes("://")) {
      setError(new Error(t("new.authNeedsUrl")));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const skip = [...off, ...(modules.data?.filter((m) => !m.ready || (m.impact === "intrusive" && !intrusive)).map((m) => m.name) ?? [])];
      const row = await api.start({ target: target.trim(), rate, allow_private: priv, allow_intrusive: intrusive, skip: [...new Set(skip)], ...(headers.length ? { headers } : {}) });
      setAuth("");
      router.push(`/scan/?id=${row.id}`);
    } catch (err) {
      setError(err as Error);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="rounded-xl border border-line bg-surface p-5">
      <h2 className="text-base font-bold">{t("new.title")}</h2>
      <label className="mt-4 block text-xs font-semibold uppercase tracking-wide text-ink-3" htmlFor="target">
        {t("new.target")}
      </label>
      <div className="mt-1.5 flex flex-col gap-2 sm:flex-row">
        <input
          id="target"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder={t("new.placeholder")}
          autoComplete="off"
          spellCheck={false}
          className="num h-11 flex-1 rounded-lg border border-line-strong bg-surface-2 px-3 text-sm text-ink placeholder:text-ink-3"
        />
        <button
          disabled={busy || !target.trim()}
          className="inline-flex h-11 items-center justify-center gap-2 rounded-lg bg-signal px-5 text-sm font-bold text-signal-ink disabled:opacity-50"
        >
          <Play size={16} aria-hidden />
          {t("new.start")}
        </button>
      </div>
      <p className="mt-2 text-xs text-ink-3">{t("new.consent")}</p>
      <details className="mt-4" open={auth.length > 0}>
        <summary className="cursor-pointer text-xs font-semibold uppercase tracking-wide text-ink-3">{t("new.auth")}</summary>
        <AuthHeaders value={auth} onChange={setAuth} />
      </details>

      <div className="mt-5 grid gap-5 lg:grid-cols-[220px_1fr]">
        <div>
          <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
            <label className="text-xs font-semibold uppercase tracking-wide text-ink-3" htmlFor="rate">
              {t("new.rate")}
            </label>
            <span className="num whitespace-nowrap text-sm">
              {rate} <span className="text-ink-3">{t("new.rateUnit")}</span>
            </span>
          </div>
          <input
            id="rate"
            type="range"
            min={1}
            max={max}
            value={rate}
            aria-valuetext={`${rate} ${t("new.rateUnit")}`}
            onChange={(e) => setRate(Number(e.target.value))}
            className="mt-2 block w-full accent-[var(--signal)]"
          />
          {settings.data?.allow_private && (
            <label className="mt-4 flex items-center gap-2 text-sm text-ink-2">
              <input type="checkbox" checked={priv} onChange={(e) => setPriv(e.target.checked)} className="accent-[var(--signal)]" />
              {t("new.private")}
            </label>
          )}
          {settings.data?.allow_intrusive && modules.data?.some((m) => m.impact === "intrusive") && (
            <label className="mt-3 flex items-center gap-2 text-sm text-ink-2">
              <input type="checkbox" checked={intrusive} onChange={(e) => setIntrusive(e.target.checked)} className="accent-[var(--signal)]" />
              {t("new.allowIntrusive")}
            </label>
          )}
        </div>
        <div>
          <span className="text-xs font-semibold uppercase tracking-wide text-ink-3">{t("new.modules")}</span>
          <div className="mt-2 space-y-2">
            {grouped.map((g) => (
              <div key={g.phase} className="flex flex-wrap items-center gap-1.5">
                <span className="num w-16 text-[11px] uppercase text-ink-3">{g.phase}</span>
                {g.items.map((m) => {
                  const locked = m.impact === "intrusive" && !intrusive;
                  const usable = m.ready && !locked;
                  const on = usable && !off.has(m.name);
                  return (
                    <button
                      type="button"
                      key={m.name}
                      disabled={!usable}
                      onClick={() => toggle(m.name)}
                      aria-pressed={on}
                      title={`${m.description}${m.ready ? "" : ` — ${t("new.needsKey")}`}${locked ? ` — ${t("new.intrusiveLocked")}` : ""}${m.records === 0 ? ` — ${t("new.noAdvisories")}` : ""}`}
                      className={`num rounded-md border px-2 py-1 text-xs transition-colors ${
                        on ? "border-signal/50 bg-signal-soft text-ink" : "border-line text-ink-3"
                      } ${usable ? "" : "cursor-not-allowed line-through opacity-60"}`}
                    >
                      {m.name}
                      <span className="ml-1 text-[10px] text-ink-3">{m.impact === "intrusive" ? "◆" : m.impact === "safe" ? "●" : "○"}</span>
                    </button>
                  );
                })}
              </div>
            ))}
          </div>
          <p className="mt-2 text-[11px] text-ink-3">
            ○ {t("new.passive")} · ● {t("new.safe")} · ◆ {t("new.intrusive")}
          </p>
        </div>
      </div>
      <div className="mt-4 space-y-2">
        <ErrorNote error={error ?? modules.error} />
      </div>
    </form>
  );
}
