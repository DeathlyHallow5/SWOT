"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { LANGS, useI18n } from "@/lib/i18n";

export function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden>
      <path fill="var(--signal)" d="M13 5h6v8h8v6h-8v8h-6v-8H5v-6h8z" />
    </svg>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const { t, lang, setLang } = useI18n();
  const path = usePathname();
  const nav = [
    { href: "/", label: t("nav.overview"), active: path === "/" || path.startsWith("/scan") },
    { href: "/dependencies/", label: t("nav.dependencies"), active: path.startsWith("/dependencies") },
    { href: "/settings/", label: t("nav.settings"), active: path.startsWith("/settings") },
  ];
  return (
    <div className="flex min-h-screen flex-col">
      <header className="chrome border-b border-line">
        <div className="mx-auto flex min-h-14 max-w-7xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2 sm:gap-x-6 sm:px-6">
          <Link href="/" className="flex items-center gap-2 font-extrabold tracking-tight">
            <Logo />
            <span className="text-lg">Adrenaline</span>
            <span className="num hidden rounded border border-line px-1.5 text-[11px] font-medium text-ink-3 sm:inline">3.0 α</span>
          </Link>
          <nav className="order-last flex w-full flex-wrap items-center gap-1 text-sm font-semibold sm:order-none sm:w-auto">
            {nav.map((n) => (
              <Link
                key={n.href}
                href={n.href}
                className={`rounded-md px-3 py-1.5 transition-colors ${n.active ? "bg-surface-2 text-ink" : "text-ink-2 hover:text-ink"}`}
              >
                {n.label}
              </Link>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-1 rounded-md border border-line p-0.5 text-xs font-bold">
            {LANGS.map((l) => (
              <button
                key={l}
                onClick={() => setLang(l)}
                aria-pressed={lang === l}
                className={`rounded px-2 py-1 uppercase ${lang === l ? "bg-signal text-signal-ink" : "text-ink-2 hover:text-ink"}`}
              >
                {l}
              </button>
            ))}
          </div>
        </div>
      </header>
      <main className="flex-1">{children}</main>
      <footer className="border-t border-line">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 py-4 text-xs text-ink-3 sm:px-6">
          <span>Adrenaline · GPL-3.0 · {t("footer.origin")}</span>
          <a className="hover:text-ink-2" href="https://github.com/Vardagenkali/hacknation" target="_blank" rel="noreferrer">
            {t("footer.credit")}
          </a>
        </div>
      </footer>
    </div>
  );
}
