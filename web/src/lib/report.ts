import { assetId, SEVERITIES, type ScanRow, type Snapshot } from "./api";
import type { Key, Lang } from "./i18n";
import { sortFindings } from "./scan-state";

const entities: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escapeHtml = (value: string) => value.replace(/[&<>"']/g, (char) => entities[char]);

export function renderReport(scan: ScanRow, snapshot: Snapshot, lang: Lang, t: (key: Key) => string) {
  const title = escapeHtml(`${t("report.title")} #${scan.id}`);
  const date = new Intl.DateTimeFormat(lang, { dateStyle: "long", timeStyle: "long" });
  const number = new Intl.NumberFormat(lang);
  const assets = new Map(snapshot.assets.map((asset) => [assetId(asset), asset.label]));
  const counts = new Map(SEVERITIES.map((severity) => [severity, 0]));
  const findings = sortFindings(snapshot.findings).map((finding) => {
    counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
    const asset = finding.asset && (assets.get(finding.asset) || finding.asset);
    return `<article>
  <h3>${escapeHtml(finding.title)}</h3>
  <p class="meta">${escapeHtml(finding.severity.toUpperCase())} · ${escapeHtml(t("findings.module"))}: ${escapeHtml(finding.module)}
  ${asset ? ` · ${escapeHtml(t("findings.asset"))}: ${escapeHtml(asset)}` : ""}</p>
  ${finding.detail ? `<p>${escapeHtml(finding.detail)}</p>` : ""}
  ${finding.evidence ? `<h4>${escapeHtml(t("findings.evidence"))}</h4><pre>${escapeHtml(finding.evidence)}</pre>` : ""}
  ${finding.remediation ? `<h4>${escapeHtml(t("findings.fix"))}</h4><p>${escapeHtml(finding.remediation)}</p>` : ""}
</article>`;
  });

  return `<!doctype html>
<html lang="${lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>${title}</title>
  <style>
    :root { color-scheme: light; font-family: system-ui, sans-serif; color: #17241d; }
    body { max-width: 56rem; margin: 3rem auto; padding: 0 1.25rem; overflow-wrap: anywhere; }
    header { border-bottom: 2px solid #227553; padding-bottom: 1rem; }
    h1, h3, h4 { margin: 0; }
    h2, h3, h4 { break-after: avoid; }
    p { margin: .4rem 0 1rem; white-space: pre-wrap; }
    .meta { color: #45554b; font-size: .9rem; }
    .summary { display: flex; flex-wrap: wrap; gap: .75rem; list-style: none; padding: 0; }
    .summary li { border: 1px solid #bac9c0; padding: .3rem .6rem; border-radius: .35rem; }
    article { border-top: 1px solid #bac9c0; padding: 1rem 0; }
    pre { border-left: 3px solid #bac9c0; padding-left: .75rem; white-space: pre-wrap; }
    @page { margin: 16mm; }
    @media print { body { max-width: none; margin: 0; padding: 0; } }
  </style>
</head>
<body>
  <header>
    <h1>${title}</h1>
    <p>${escapeHtml(scan.target)} · ${escapeHtml(t(`status.${scan.status}` as Key) ?? scan.status)}</p>
    <p class="meta">${escapeHtml(t("report.period"))}: <time>${escapeHtml(date.format(new Date(snapshot.started)))}</time> – <time>${escapeHtml(date.format(new Date(snapshot.finished)))}</time></p>
  </header>
  <main>
    <h2>${escapeHtml(t("tab.findings"))} (${number.format(snapshot.findings.length)})</h2>
    <p>${escapeHtml(t("tab.assets"))}: ${number.format(snapshot.assets.length)}</p>
    <ul class="summary">${SEVERITIES.map((s) => `<li>${s.toUpperCase()} ${number.format(counts.get(s) ?? 0)}</li>`).join("")}</ul>
    ${findings.length ? findings.join("\n") : `<p>${escapeHtml(t("report.empty"))}</p>`}
  </main>
</body>
</html>`;
}

export function downloadReport(scan: ScanRow, snapshot: Snapshot, lang: Lang, t: (key: Key) => string) {
  const blob = new Blob([renderReport(scan, snapshot, lang, t)], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `swot-report-${scan.id}.html`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
