"use client";

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

export type Lang = "en" | "ru" | "pl";
export const LANGS: Lang[] = ["en", "ru", "pl"];

const en = {
  "nav.overview": "Overview",
  "nav.settings": "Settings",
  "nav.newScan": "New scan",
  "hero.title": "Attack surface, mapped.",
  "hero.sub": "Point SWOT at a domain, IP or URL you are allowed to test. It finds what is exposed, shows how it connects and tells you what changed since last time.",
  "hero.targets": "Targets",
  "hero.scans": "Scans",
  "hero.open": "Open findings",
  "hero.critical": "critical / high",
  "new.title": "Start a scan",
  "new.target": "Target",
  "new.placeholder": "example.com, 203.0.113.10 or https://app.example.com",
  "new.rate": "Rate",
  "new.rateUnit": "req/s",
  "new.private": "Allow private addresses (own lab)",
  "new.modules": "Modules",
  "new.passive": "passive",
  "new.active": "active",
  "new.needsKey": "needs API key",
  "new.start": "Start scan",
  "new.consent": "Only scan systems you own or have written permission to test.",
  "targets.title": "Targets",
  "targets.empty": "No scans yet. Start one above.",
  "targets.target": "Target",
  "targets.last": "Last scan",
  "targets.findings": "Findings",
  "targets.assets": "Assets",
  "targets.scans": "Scans",
  "status.running": "Running",
  "status.done": "Done",
  "status.cancelled": "Cancelled",
  "status.interrupted": "Interrupted",
  "scan.cancel": "Stop",
  "scan.rescan": "Scan again",
  "scan.delete": "Delete",
  "report.download": "Download HTML report",
  "report.title": "SWOT scan report",
  "report.period": "Scan period",
  "report.empty": "No findings in this scan.",
  "scan.history": "History",
  "scan.progress": "modules finished",
  "tab.findings": "Findings",
  "tab.graph": "Graph",
  "tab.assets": "Assets",
  "tab.changes": "Changes",
  "tab.log": "Log",
  "findings.search": "Search title, asset, module…",
  "findings.all": "All",
  "findings.none": "No findings match.",
  "findings.evidence": "Evidence",
  "findings.fix": "Fix",
  "findings.module": "Module",
  "findings.asset": "Asset",
  "graph.hint": "Drag to move, scroll to zoom, click a node for details.",
  "graph.empty": "The graph fills in as the scan finds assets.",
  "assets.none": "Nothing of this kind.",
  "assets.attrs": "Attributes",
  "changes.against": "Compared with scan",
  "changes.none": "No earlier finished scan of this target to compare with.",
  "changes.same": "Nothing changed.",
  "changes.new": "New",
  "changes.gone": "Gone",
  "changes.changed": "Changed",
  "changes.newFindings": "New findings",
  "changes.resolved": "Resolved findings",
  "log.empty": "No log lines.",
  "settings.title": "Settings",
  "settings.keys": "API keys",
  "settings.keysSub": "Optional passive sources. Keys stay on this machine and never appear in results.",
  "settings.notSet": "not set",
  "settings.fromEnv": "from environment",
  "settings.save": "Save",
  "settings.saved": "Saved",
  "settings.clear": "Remove",
  "settings.server": "Server",
  "settings.privateOn": "Private targets allowed",
  "settings.privateOff": "Private targets blocked",
  "settings.maxRate": "Max rate",
  "settings.token": "Access token",
  "settings.tokenSub": "Needed when the server runs with --token.",
  "error.unauthorized": "This server needs an access token. Add it in Settings.",
  "error.offline": "Cannot reach the SWOT server.",
  "common.close": "Close",
  "footer.credit": "Interface inspired by Attack Surface Intelligence by Vardagenkali.",
};
export type Key = keyof typeof en;

const ru: Record<Key, string> = {
  "nav.overview": "Обзор",
  "nav.settings": "Настройки",
  "nav.newScan": "Новый скан",
  "hero.title": "Поверхность атаки на карте.",
  "hero.sub": "Укажите домен, IP или URL, который вам разрешено тестировать. SWOT найдёт, что торчит наружу, покажет связи и что изменилось с прошлого раза.",
  "hero.targets": "Цели",
  "hero.scans": "Сканы",
  "hero.open": "Находки",
  "hero.critical": "критичных / высоких",
  "new.title": "Запустить скан",
  "new.target": "Цель",
  "new.placeholder": "example.com, 203.0.113.10 или https://app.example.com",
  "new.rate": "Скорость",
  "new.rateUnit": "запр/с",
  "new.private": "Разрешить частные адреса (своя лаба)",
  "new.modules": "Модули",
  "new.passive": "пассивный",
  "new.active": "активный",
  "new.needsKey": "нужен API-ключ",
  "new.start": "Запустить",
  "new.consent": "Сканируйте только свои системы или те, на которые есть письменное разрешение.",
  "targets.title": "Цели",
  "targets.empty": "Сканов пока нет. Запустите первый выше.",
  "targets.target": "Цель",
  "targets.last": "Последний скан",
  "targets.findings": "Находки",
  "targets.assets": "Активы",
  "targets.scans": "Сканы",
  "status.running": "Идёт",
  "status.done": "Готово",
  "status.cancelled": "Остановлен",
  "status.interrupted": "Прерван",
  "scan.cancel": "Остановить",
  "scan.rescan": "Повторить",
  "scan.delete": "Удалить",
  "report.download": "Скачать HTML-отчёт",
  "report.title": "Отчёт SWOT",
  "report.period": "Время сканирования",
  "report.empty": "В этом скане нет находок.",
  "scan.history": "История",
  "scan.progress": "модулей завершено",
  "tab.findings": "Находки",
  "tab.graph": "Граф",
  "tab.assets": "Активы",
  "tab.changes": "Изменения",
  "tab.log": "Журнал",
  "findings.search": "Поиск по названию, активу, модулю…",
  "findings.all": "Все",
  "findings.none": "Ничего не найдено.",
  "findings.evidence": "Доказательство",
  "findings.fix": "Как исправить",
  "findings.module": "Модуль",
  "findings.asset": "Актив",
  "graph.hint": "Перетаскивайте, крутите колесо для масштаба, нажмите на узел для деталей.",
  "graph.empty": "Граф заполняется по мере того, как скан находит активы.",
  "assets.none": "Ничего такого нет.",
  "assets.attrs": "Атрибуты",
  "changes.against": "Сравнение со сканом",
  "changes.none": "Нет более раннего завершённого скана этой цели.",
  "changes.same": "Ничего не изменилось.",
  "changes.new": "Новые",
  "changes.gone": "Пропали",
  "changes.changed": "Изменились",
  "changes.newFindings": "Новые находки",
  "changes.resolved": "Закрытые находки",
  "log.empty": "Журнал пуст.",
  "settings.title": "Настройки",
  "settings.keys": "API-ключи",
  "settings.keysSub": "Необязательные пассивные источники. Ключи остаются на этой машине и не попадают в результаты.",
  "settings.notSet": "не задан",
  "settings.fromEnv": "из окружения",
  "settings.save": "Сохранить",
  "settings.saved": "Сохранено",
  "settings.clear": "Удалить",
  "settings.server": "Сервер",
  "settings.privateOn": "Частные адреса разрешены",
  "settings.privateOff": "Частные адреса запрещены",
  "settings.maxRate": "Макс. скорость",
  "settings.token": "Токен доступа",
  "settings.tokenSub": "Нужен, если сервер запущен с --token.",
  "error.unauthorized": "Серверу нужен токен доступа. Укажите его в настройках.",
  "error.offline": "Сервер SWOT недоступен.",
  "common.close": "Закрыть",
  "footer.credit": "Интерфейс вдохновлён Attack Surface Intelligence от Vardagenkali.",
};

const pl: Record<Key, string> = {
  "nav.overview": "Przegląd",
  "nav.settings": "Ustawienia",
  "nav.newScan": "Nowy skan",
  "hero.title": "Powierzchnia ataku na mapie.",
  "hero.sub": "Wskaż domenę, IP lub URL, który masz prawo testować. SWOT znajdzie to, co wystaje na zewnątrz, pokaże powiązania i to, co zmieniło się od ostatniego razu.",
  "hero.targets": "Cele",
  "hero.scans": "Skany",
  "hero.open": "Ustalenia",
  "hero.critical": "krytycznych / wysokich",
  "new.title": "Uruchom skan",
  "new.target": "Cel",
  "new.placeholder": "example.com, 203.0.113.10 lub https://app.example.com",
  "new.rate": "Tempo",
  "new.rateUnit": "zap/s",
  "new.private": "Zezwól na adresy prywatne (własne laboratorium)",
  "new.modules": "Moduły",
  "new.passive": "pasywny",
  "new.active": "aktywny",
  "new.needsKey": "wymaga klucza API",
  "new.start": "Uruchom",
  "new.consent": "Skanuj tylko własne systemy lub te, na które masz pisemną zgodę.",
  "targets.title": "Cele",
  "targets.empty": "Brak skanów. Uruchom pierwszy powyżej.",
  "targets.target": "Cel",
  "targets.last": "Ostatni skan",
  "targets.findings": "Ustalenia",
  "targets.assets": "Zasoby",
  "targets.scans": "Skany",
  "status.running": "W toku",
  "status.done": "Gotowe",
  "status.cancelled": "Zatrzymany",
  "status.interrupted": "Przerwany",
  "scan.cancel": "Zatrzymaj",
  "scan.rescan": "Skanuj ponownie",
  "scan.delete": "Usuń",
  "report.download": "Pobierz raport HTML",
  "report.title": "Raport skanowania SWOT",
  "report.period": "Czas skanowania",
  "report.empty": "Skan nie zawiera ustaleń.",
  "scan.history": "Historia",
  "scan.progress": "modułów zakończonych",
  "tab.findings": "Ustalenia",
  "tab.graph": "Graf",
  "tab.assets": "Zasoby",
  "tab.changes": "Zmiany",
  "tab.log": "Dziennik",
  "findings.search": "Szukaj w tytule, zasobie, module…",
  "findings.all": "Wszystkie",
  "findings.none": "Brak pasujących ustaleń.",
  "findings.evidence": "Dowód",
  "findings.fix": "Naprawa",
  "findings.module": "Moduł",
  "findings.asset": "Zasób",
  "graph.hint": "Przeciągaj, przewijaj, aby powiększyć, kliknij węzeł, aby zobaczyć szczegóły.",
  "graph.empty": "Graf wypełnia się, gdy skan znajduje zasoby.",
  "assets.none": "Brak zasobów tego typu.",
  "assets.attrs": "Atrybuty",
  "changes.against": "Porównanie ze skanem",
  "changes.none": "Brak wcześniejszego zakończonego skanu tego celu.",
  "changes.same": "Nic się nie zmieniło.",
  "changes.new": "Nowe",
  "changes.gone": "Zniknęły",
  "changes.changed": "Zmienione",
  "changes.newFindings": "Nowe ustalenia",
  "changes.resolved": "Rozwiązane ustalenia",
  "log.empty": "Dziennik jest pusty.",
  "settings.title": "Ustawienia",
  "settings.keys": "Klucze API",
  "settings.keysSub": "Opcjonalne źródła pasywne. Klucze zostają na tej maszynie i nie trafiają do wyników.",
  "settings.notSet": "nie ustawiono",
  "settings.fromEnv": "ze zmiennych środowiska",
  "settings.save": "Zapisz",
  "settings.saved": "Zapisano",
  "settings.clear": "Usuń",
  "settings.server": "Serwer",
  "settings.privateOn": "Adresy prywatne dozwolone",
  "settings.privateOff": "Adresy prywatne zablokowane",
  "settings.maxRate": "Maks. tempo",
  "settings.token": "Token dostępu",
  "settings.tokenSub": "Potrzebny, gdy serwer działa z --token.",
  "error.unauthorized": "Ten serwer wymaga tokenu dostępu. Dodaj go w ustawieniach.",
  "error.offline": "Brak połączenia z serwerem SWOT.",
  "common.close": "Zamknij",
  "footer.credit": "Interfejs inspirowany Attack Surface Intelligence autorstwa Vardagenkali.",
};

const DICT: Record<Lang, Record<Key, string>> = { en, ru, pl };

interface Ctx {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: (k: Key) => string;
}

const I18n = createContext<Ctx>({ lang: "en", setLang: () => {}, t: (k) => en[k] });

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>("en");
  useEffect(() => {
    let saved: string | null = null;
    try {
      saved = localStorage.getItem("swot.lang");
    } catch {
      /* ignore */
    }
    const guess = (saved ?? navigator.language.slice(0, 2)) as Lang;
    if (LANGS.includes(guess)) setLangState(guess);
  }, []);
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  const setLang = useCallback((l: Lang) => {
    setLangState(l);
    try {
      localStorage.setItem("swot.lang", l);
    } catch {
      /* ignore */
    }
  }, []);
  const t = useCallback((k: Key) => DICT[lang][k] ?? en[k], [lang]);
  return <I18n.Provider value={{ lang, setLang, t }}>{children}</I18n.Provider>;
}

export const useI18n = () => useContext(I18n);

const LOCALE: Record<Lang, string> = { en: "en-GB", ru: "ru-RU", pl: "pl-PL" };

export function useFormat() {
  const { lang } = useI18n();
  return {
    date: (iso: string | null | undefined) =>
      iso ? new Date(iso).toLocaleString(LOCALE[lang], { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "—",
    num: (n: number) => n.toLocaleString(LOCALE[lang]),
    duration: (a: string, b: string | null) => {
      const s = Math.max(0, Math.round(((b ? new Date(b) : new Date()).getTime() - new Date(a).getTime()) / 1000));
      return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
    },
  };
}
