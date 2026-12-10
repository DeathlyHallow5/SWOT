import { assetId, SEVERITIES, type AssessmentResponse, type ScanRow, type Snapshot } from "./api";
import type { Key, Lang } from "./i18n";
import { findingDetail, scannedRoutes, sortFindings } from "./scan-state";

const entities: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escapeHtml = (value: string) => value.replace(/[&<>"']/g, (char) => entities[char]);

export function renderReport(scan: ScanRow, snapshot: Snapshot, lang: Lang, t: (key: Key) => string, assessmentResult?: AssessmentResponse) {
  const assessment = assessmentResult?.assessment ?? { routes: scannedRoutes(snapshot), findings: [] };
  const title = escapeHtml(`${t("report.title")} #${scan.id}`);
  const date = new Intl.DateTimeFormat(lang, { dateStyle: "long", timeStyle: "long" });
  const number = new Intl.NumberFormat(lang);
  const assets = new Map(snapshot.assets.map((asset) => [assetId(asset), asset.label]));
  const counts = new Map(SEVERITIES.map((severity) => [severity, 0]));
  const ordered = sortFindings(snapshot.findings);
  const findings = [...ordered, ...sortFindings(assessment?.findings ?? [])].map((finding, index) => {
    if (index < ordered.length) counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
    const asset = finding.asset && (assets.get(finding.asset) || finding.asset);
    const detail = findingDetail(finding);
    const reference = index < ordered.length
      ? `F${snapshot.findings.indexOf(finding) + 1}`
      : `H${(assessment?.findings.indexOf(finding) ?? -1) + 1}`;
    return `<article id="finding-${reference}">
  <h3>${escapeHtml(finding.title)}</h3>
  <p class="meta">${escapeHtml(finding.severity.toUpperCase())} · ${escapeHtml(t("findings.module"))}: ${escapeHtml(finding.module)}
  ${asset ? ` · ${escapeHtml(t("findings.asset"))}: ${escapeHtml(asset)}` : ""}</p>
  ${finding.observation ? `<p>${escapeHtml(t("finding.observation"))}: ${escapeHtml(finding.observation.method)} ${escapeHtml(finding.observation.route)} · HTTP ${escapeHtml(String(finding.observation.status))} · ${escapeHtml(finding.observation.rule)}<br>${escapeHtml(t("finding.observed"))}</p>` : ""}
  ${finding.confidence ? `<p>${escapeHtml(t("finding.confidence"))}: ${escapeHtml(t(`finding.confidence.${finding.confidence}` as Key))}</p>` : ""}
  ${finding.rule && !finding.observation ? `<p>${escapeHtml(t("findings.module"))}: ${escapeHtml(finding.module)} · ${escapeHtml(finding.rule)}</p>` : ""}
  ${finding.classification ? `<p>${escapeHtml(t("finding.classification"))}: ${escapeHtml([finding.classification.reference, finding.classification.cve, finding.classification.cwe, finding.classification.cvss, finding.classification.source].filter(Boolean).join(" · "))}${finding.classification.url && /^https:\/\/[^\s"'<>]+$/.test(finding.classification.url) ? ` · <a href="${escapeHtml(finding.classification.url)}" rel="noopener noreferrer">${escapeHtml(t("finding.source"))}</a>` : ""}</p>` : ""}
  ${detail ? `<p>${escapeHtml(detail)}</p>` : ""}
  ${finding.evidence ? `<h4>${escapeHtml(t("findings.evidence"))}</h4><pre>${escapeHtml(finding.evidence)}</pre>` : ""}
  ${finding.remediation ? `<h4>${escapeHtml(t("findings.fix"))}</h4><p>${escapeHtml(finding.remediation)}</p>` : ""}
</article>`;
  });

  const declared = assessment?.routes.filter((route) => route.declared) ?? [];
  const counted = declared.length ? declared : assessment.routes;
  const checked = counted.filter((route) => route.state === "checked").length;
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
    ${snapshot.authentication ? `<p class="meta">${escapeHtml(t("scan.authenticated"))}: ${escapeHtml(snapshot.authentication.origin)} · ${escapeHtml(snapshot.authentication.headers.join(", "))}</p>` : ""}
  </header>
  <main>
    <h2>${escapeHtml(t("tab.findings"))} (${number.format(snapshot.findings.length)})</h2>
    <p>${escapeHtml(t("tab.assets"))}: ${number.format(snapshot.assets.length)}</p>
    <ul class="summary">${SEVERITIES.map((s) => `<li>${s.toUpperCase()} ${number.format(counts.get(s) ?? 0)}</li>`).join("")}</ul>
    ${ordered.length ? findings.slice(0, ordered.length).join("\n") : `<p>${escapeHtml(t("report.empty"))}</p>`}
    ${assessment.routes.length || assessment.findings.length ? `<h2>${escapeHtml(t("tab.assessment"))}</h2>
    <p id="coverage">${escapeHtml(t(declared.length ? "assessment.coverage" : "assessment.known"))}: ${number.format(checked)}/${number.format(counted.length)}</p>
    <ul>${assessment.routes.map((route) => `<li>${escapeHtml(route.method)} ${escapeHtml(route.route)}${route.source ? ` · ${escapeHtml(t(`assessment.source.${route.source}` as Key) ?? route.source)}` : ""}${route.authenticated ? ` · ${escapeHtml(t("assessment.authenticated"))}` : ""} · ${escapeHtml(t(`assessment.${route.state}`))}${route.status ? ` · HTTP ${escapeHtml(String(route.status))}` : ""}${route.reason && !["headers_evaluated", "response_received", "http_status"].includes(route.reason) ? ` · ${escapeHtml(t(`assessment.reason.${route.reason}` as Key) ?? route.reason)}` : ""}${declared.length && !route.declared ? ` · ${escapeHtml(t("assessment.undeclared"))}` : ""}${route.checks?.length ? `<ul>${route.checks.map((check) => `<li>${escapeHtml(check.rule)} · ${escapeHtml(t(`assessment.rules.${check.result}`))}</li>`).join("")}</ul>` : ""}</li>`).join("")}</ul>
    ${findings.slice(ordered.length).join("\n")}` : ""}
    ${assessmentResult?.notes.length ? `<h2>${escapeHtml(t("assessment.aiNotes"))}</h2>
    <ul>${assessmentResult.notes.map((note) => {
      const anchor = /^[FH][1-9]\d*$/.test(note.reference) ? `finding-${note.reference}` : note.reference === "coverage" ? "coverage" : null;
      const label = note.reference === "coverage" ? t("assessment.coverage") : note.reference === "changes" ? t("tab.changes") : note.reference;
      return `<li>${anchor ? `<a href="#${anchor}">${escapeHtml(label)}</a>` : escapeHtml(label)} · ${escapeHtml(note.text)}</li>`;
    }).join("")}</ul>` : ""}
  </main>
</body>
</html>`;
}

export function downloadReport(scan: ScanRow, snapshot: Snapshot, lang: Lang, t: (key: Key) => string, assessmentResult?: AssessmentResponse) {
  downloadFile(`adrenaline-report-${scan.id}.html`, "text/html;charset=utf-8", renderReport(scan, snapshot, lang, t, assessmentResult));
}

export function downloadFile(name: string, type: string, content: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
