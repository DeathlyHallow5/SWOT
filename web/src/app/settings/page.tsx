"use client";

import { Check } from "lucide-react";
import { useState } from "react";
import { api, getToken, setToken } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { useData } from "@/lib/use-data";
import { ErrorNote } from "@/components/ErrorNote";

const KEY_HELP: Record<string, string> = {
  shodan: "Shodan",
  securitytrails: "SecurityTrails",
  virustotal: "VirusTotal",
  censys: "Censys (API_ID:SECRET)",
};

export default function SettingsPage() {
  const { t } = useI18n();
  const s = useData(api.settings, []);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [token, setTokenDraft] = useState(() => (typeof window === "undefined" ? "" : (getToken() ?? "")));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const keys = Object.fromEntries(Object.entries(draft).filter(([, v]) => v.trim()));
    try {
      await api.saveKeys(keys);
      setDraft({});
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
      s.reload();
    } catch (err) {
      setError(err as Error);
    }
  }
  async function clear(name: string) {
    await api.saveKeys({ [name]: null }).then(s.reload).catch(setError);
  }

  return (
    <div className="mx-auto max-w-3xl space-y-8 px-4 py-10 sm:px-6">
      <h1 className="text-3xl font-extrabold tracking-tight">{t("settings.title")}</h1>

      <section className="rounded-xl border border-line bg-surface p-5">
        <h2 className="font-bold">{t("settings.token")}</h2>
        <p className="mt-1 text-sm text-ink-3">{t("settings.tokenSub")}</p>
        <div className="mt-3 flex gap-2">
          <input type="password" value={token} onChange={(e) => setTokenDraft(e.target.value)} className="num h-10 flex-1 rounded-lg border border-line-strong bg-surface-2 px-3 text-sm" autoComplete="off" />
          <button
            onClick={() => {
              setToken(token.trim() || null);
              s.reload();
            }}
            className="h-10 rounded-lg bg-signal px-4 text-sm font-bold text-signal-ink"
          >
            {t("settings.save")}
          </button>
        </div>
      </section>

      <ErrorNote error={error ?? s.error} />

      {s.data && (
        <>
          <form onSubmit={save} className="rounded-xl border border-line bg-surface p-5">
            <h2 className="font-bold">{t("settings.keys")}</h2>
            <p className="mt-1 text-sm text-ink-3">{t("settings.keysSub")}</p>
            <div className="mt-4 space-y-3">
              {Object.entries(s.data.keys).map(([name, st]) => (
                <div key={name} className="grid items-center gap-2 sm:grid-cols-[160px_1fr_auto]">
                  <label htmlFor={`k-${name}`} className="text-sm font-semibold">
                    {KEY_HELP[name] ?? name}
                  </label>
                  <input
                    id={`k-${name}`}
                    type="password"
                    autoComplete="off"
                    value={draft[name] ?? ""}
                    onChange={(e) => setDraft((d) => ({ ...d, [name]: e.target.value }))}
                    placeholder={st.set ? `${st.hint}${st.source === "environment" ? ` (${t("settings.fromEnv")})` : ""}` : t("settings.notSet")}
                    className="num h-10 rounded-lg border border-line-strong bg-surface-2 px-3 text-sm placeholder:text-ink-3"
                  />
                  {st.set && st.source === "settings" ? (
                    <button type="button" onClick={() => clear(name)} className="h-10 rounded-lg border border-line px-3 text-xs font-semibold text-ink-2 hover:text-critical">
                      {t("settings.clear")}
                    </button>
                  ) : (
                    <span />
                  )}
                </div>
              ))}
            </div>
            <button className="mt-5 inline-flex h-10 items-center gap-2 rounded-lg bg-signal px-4 text-sm font-bold text-signal-ink">
              {saved && <Check size={16} />}
              {saved ? t("settings.saved") : t("settings.save")}
            </button>
          </form>

          <section className="rounded-xl border border-line bg-surface p-5 text-sm">
            <h2 className="font-bold">{t("settings.server")}</h2>
            <ul className="mt-3 space-y-1.5 text-ink-2">
              <li>{s.data.allow_private ? t("settings.privateOn") : t("settings.privateOff")}</li>
              <li>{s.data.allow_intrusive ? t("settings.intrusiveOn") : t("settings.intrusiveOff")}</li>
              <li>{s.data.webhook ? t("settings.webhookOn") : t("settings.webhookOff")}</li>
              <li>
                {t("settings.maxRate")}: <span className="num">{s.data.max_rate} req/s</span>
              </li>
            </ul>
          </section>
        </>
      )}
    </div>
  );
}
