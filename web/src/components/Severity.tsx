import { type Counts, SEVERITIES, type Severity } from "@/lib/api";

const BG: Record<Severity, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
  info: "bg-info",
};
const TEXT: Record<Severity, string> = {
  critical: "text-critical",
  high: "text-high",
  medium: "text-medium",
  low: "text-low",
  info: "text-info",
};

export const sevBg = (s: Severity) => BG[s];
export const sevText = (s: Severity) => TEXT[s];

export function SevBadge({ s }: { s: Severity }) {
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wide ${TEXT[s]}`}>
      <span className={`h-2 w-2 rounded-sm ${BG[s]}`} aria-hidden />
      {s}
    </span>
  );
}

/** Stacked bar of findings per severity. */
export function SevBar({ counts, className = "" }: { counts: Counts | null; className?: string }) {
  const total = counts ? SEVERITIES.reduce((n, s) => n + counts[s], 0) : 0;
  if (!counts || total === 0) return <div className={`h-1.5 rounded-full bg-surface-3 ${className}`} />;
  return (
    <div className={`flex h-1.5 overflow-hidden rounded-full bg-surface-3 ${className}`} role="img" aria-label={SEVERITIES.map((s) => `${counts[s]} ${s}`).join(", ")}>
      {SEVERITIES.map((s) => (counts[s] ? <div key={s} className={BG[s]} style={{ width: `${(counts[s] / total) * 100}%` }} /> : null))}
    </div>
  );
}

export function SevCounts({ counts }: { counts: Counts | null }) {
  if (!counts) return <span className="text-ink-3">—</span>;
  return (
    <span className="num flex gap-2 text-xs">
      {SEVERITIES.filter((s) => s !== "info").map((s) => (
        <span key={s} className={counts[s] ? TEXT[s] : "text-ink-3"} title={s}>
          {counts[s]}
          {s[0].toUpperCase()}
        </span>
      ))}
    </span>
  );
}

export function StatusPill({ status, label }: { status: string; label: string }) {
  const cls =
    status === "running"
      ? "border-signal/40 bg-signal-soft text-signal"
      : status === "done"
        ? "border-line text-ink-2"
        : "border-high/40 text-high";
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-semibold ${cls}`}>
      {status === "running" && <span className="live-dot h-1.5 w-1.5 rounded-full bg-signal" />}
      {label}
    </span>
  );
}
