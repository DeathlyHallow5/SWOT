"use client";

import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type Simulation, type SimulationLinkDatum, type SimulationNodeDatum } from "d3-force";
import { X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { type Asset, type AssetKind, type Edge, type Finding, KINDS, type Severity, sevRank } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { SevBadge } from "./Severity";

const KIND_COLOR: Record<AssetKind, string> = {
  domain: "#3ddc97",
  subdomain: "#67e8f9",
  ip: "#a78bfa",
  port: "#c4b5fd",
  web_app: "#f1f5f2",
  technology: "#94a3b8",
  certificate: "#2dd4bf",
  url: "#cbd5e1",
  record: "#64748b",
};
const KIND_R: Record<AssetKind, number> = { domain: 11, subdomain: 7, ip: 7, port: 5, web_app: 8, technology: 5, certificate: 5, url: 4, record: 4 };
const SEV_COLOR: Record<Severity, string> = { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)" };
/** Above this many nodes the least interesting kinds are left out. */
const MAX_NODES = 700;

interface N extends SimulationNodeDatum {
  id: string;
  asset: Asset;
  r: number;
  sev?: Severity;
}
type L = SimulationLinkDatum<N> & { rel: string };

export function Graph({ assets, edges, findings }: { assets: Map<string, Asset>; edges: Map<string, Edge>; findings: Finding[] }) {
  const { t } = useI18n();
  const wrap = useRef<HTMLDivElement>(null);
  const svg = useRef<SVGSVGElement>(null);
  const sim = useRef<Simulation<N, L> | null>(null);
  const nodesRef = useRef<Map<string, N>>(new Map());
  const [, setFrame] = useState(0);
  const [size, setSize] = useState({ w: 900, h: 620 });
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const [selected, setSelected] = useState<string | null>(null);
  const [hidden, setHidden] = useState<Set<AssetKind>>(new Set());
  /** Once the user pans or zooms, stop fitting the graph to the frame. */
  const touched = useRef(false);
  const sizeRef = useRef(size);
  sizeRef.current = size;

  const worst = useMemo(() => {
    const m = new Map<string, Severity>();
    for (const f of findings) {
      if (!f.asset) continue;
      const cur = m.get(f.asset);
      if (!cur || sevRank[f.severity] > sevRank[cur]) m.set(f.asset, f.severity);
    }
    return m;
  }, [findings]);

  const { nodes, links } = useMemo(() => {
    let list = [...assets.values()].filter((a) => !hidden.has(a.kind));
    for (const drop of ["url", "record", "technology", "certificate"] as AssetKind[]) {
      if (list.length <= MAX_NODES) break;
      list = list.filter((a) => a.kind !== drop);
    }
    const prev = nodesRef.current;
    const next = new Map<string, N>();
    for (const a of list) {
      const id = `${a.kind}:${a.key}`;
      const old = prev.get(id);
      next.set(id, Object.assign(old ?? { id, x: (Math.random() - 0.5) * 200, y: (Math.random() - 0.5) * 200 }, { asset: a, r: KIND_R[a.kind], sev: worst.get(id) }));
    }
    nodesRef.current = next;
    const ls: L[] = [...edges.values()].filter((e) => next.has(e.from) && next.has(e.to)).map((e) => ({ source: e.from, target: e.to, rel: e.rel }));
    return { nodes: [...next.values()], links: ls };
  }, [assets, edges, worst, hidden]);

  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setSize({ w: e.contentRect.width, h: Math.max(440, Math.min(640, e.contentRect.width * 0.5)) }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    let raf = 0;
    const s =
      sim.current ??
      forceSimulation<N, L>()
        .force("charge", forceManyBody<N>().strength((n) => -90 - n.r * 18))
        .force("x", forceX<N>(0).strength(0.04))
        .force("y", forceY<N>(0).strength(0.04))
        .force("collide", forceCollide<N>((n) => n.r + 3));
    sim.current = s;
    s.nodes(nodes);
    s.force("link", forceLink<N, L>(links).id((n) => n.id).distance((l) => (l.rel === "uses" || l.rel === "exposes" ? 40 : 70)).strength(0.7));
    const fit = () => {
      if (touched.current || !nodes.length) return;
      const xs = nodes.map((n) => n.x ?? 0);
      const ys = nodes.map((n) => n.y ?? 0);
      const [x0, x1, y0, y1] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
      const { w, h } = sizeRef.current;
      const k = Math.min(1.6, Math.max(0.2, 0.85 * Math.min(w / Math.max(80, x1 - x0 + 160), h / Math.max(80, y1 - y0 + 60))));
      setView({ k, x: (-(x0 + x1) / 2) * k, y: (-(y0 + y1) / 2) * k });
    };
    s.on("tick", () => {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(() => {
        fit();
        setFrame((f) => f + 1);
      });
    });
    s.alpha(Math.max(s.alpha(), 0.6)).restart();
    return () => {
      cancelAnimationFrame(raf);
      s.on("tick", null);
    };
  }, [nodes, links]);

  useEffect(() => () => void sim.current?.stop(), []);

  // Pan, zoom and node dragging.
  const drag = useRef<{ mode: "pan" | "node"; id?: string; sx: number; sy: number; vx: number; vy: number; moved: boolean } | null>(null);
  const toWorld = (cx: number, cy: number) => {
    const r = svg.current!.getBoundingClientRect();
    return { x: (cx - r.left - size.w / 2 - view.x) / view.k, y: (cy - r.top - size.h / 2 - view.y) / view.k };
  };
  function onWheel(e: React.WheelEvent) {
    touched.current = true;
    const r = svg.current!.getBoundingClientRect();
    const k = Math.min(4, Math.max(0.2, view.k * (e.deltaY < 0 ? 1.15 : 1 / 1.15)));
    const px = e.clientX - r.left - size.w / 2;
    const py = e.clientY - r.top - size.h / 2;
    setView({ k, x: px - ((px - view.x) * k) / view.k, y: py - ((py - view.y) * k) / view.k });
  }
  function down(e: React.PointerEvent, id?: string) {
    e.stopPropagation();
    (e.target as Element).setPointerCapture(e.pointerId);
    drag.current = { mode: id ? "node" : "pan", id, sx: e.clientX, sy: e.clientY, vx: view.x, vy: view.y, moved: false };
  }
  function move(e: React.PointerEvent) {
    const d = drag.current;
    if (!d) return;
    if (Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) > 3) d.moved = true;
    if (d.mode === "pan" && d.moved) touched.current = true;
    if (d.mode === "pan") setView((v) => ({ ...v, x: d.vx + e.clientX - d.sx, y: d.vy + e.clientY - d.sy }));
    else if (d.id) {
      const n = nodesRef.current.get(d.id);
      if (!n) return;
      const p = toWorld(e.clientX, e.clientY);
      n.fx = p.x;
      n.fy = p.y;
      sim.current?.alphaTarget(0.2).restart();
    }
  }
  function up() {
    const d = drag.current;
    drag.current = null;
    if (!d) return;
    if (d.mode === "node" && d.id) {
      const n = nodesRef.current.get(d.id);
      if (n) {
        n.fx = null;
        n.fy = null;
      }
      sim.current?.alphaTarget(0);
      if (!d.moved) setSelected(d.id);
    } else if (!d.moved) setSelected(null);
  }

  const sel = selected ? nodesRef.current.get(selected) : undefined;
  const selFindings = selected ? findings.filter((f) => f.asset === selected) : [];
  const neighbours = selected ? links.filter((l) => (l.source as N).id === selected || (l.target as N).id === selected) : [];
  const showLabels = view.k > 0.9;
  const present = new Set([...assets.values()].map((a) => a.kind));

  if (assets.size === 0) return <p className="rounded-xl border border-dashed border-line p-8 text-center text-ink-3">{t("graph.empty")}</p>;

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-1.5">
        {KINDS.filter((k) => present.has(k)).map((k) => (
          <button
            key={k}
            onClick={() =>
              setHidden((h) => {
                const n = new Set(h);
                if (n.has(k)) n.delete(k);
                else n.add(k);
                return n;
              })
            }
            aria-pressed={!hidden.has(k)}
            className={`num inline-flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-xs ${hidden.has(k) ? "opacity-40" : ""}`}
          >
            <span className="h-2.5 w-2.5 rounded-full" style={{ background: KIND_COLOR[k] }} />
            {k}
          </button>
        ))}
        <span className="ml-auto text-xs text-ink-3">{t("graph.hint")}</span>
      </div>
      <div ref={wrap} className="relative overflow-hidden rounded-xl border border-line bg-[var(--chrome)] dots">
        <svg ref={svg} width={size.w} height={size.h} className="block touch-none select-none" onWheel={onWheel} onPointerDown={(e) => down(e)} onPointerMove={move} onPointerUp={up} role="img" aria-label="Attack surface graph">
          <g transform={`translate(${size.w / 2 + view.x},${size.h / 2 + view.y}) scale(${view.k})`}>
            <g stroke="#3a433e" strokeWidth={1 / view.k}>
              {links.map((l, i) => {
                const s = l.source as N;
                const d = l.target as N;
                const hl = selected && (s.id === selected || d.id === selected);
                return <line key={i} x1={s.x} y1={s.y} x2={d.x} y2={d.y} stroke={hl ? "#3ddc97" : undefined} strokeOpacity={hl ? 0.9 : 0.6} />;
              })}
            </g>
            {nodes.map((n) => (
              <g key={n.id} transform={`translate(${n.x ?? 0},${n.y ?? 0})`} onPointerDown={(e) => down(e, n.id)} className="cursor-pointer">
                {n.sev && <circle r={n.r + 3.5} fill="none" stroke={SEV_COLOR[n.sev]} strokeWidth={2.5} />}
                <circle r={n.r} fill={KIND_COLOR[n.asset.kind]} stroke={n.id === selected ? "#fff" : "#0f1211"} strokeWidth={n.id === selected ? 2 : 1} />
                {(showLabels || n.asset.kind === "domain" || n.id === selected) && n.asset.kind !== "url" && n.asset.kind !== "record" && (
                  <text x={n.r + 4} y={3.5 / view.k} fontSize={11 / view.k} fill="#a7b1ab" className="num pointer-events-none" style={{ paintOrder: "stroke", stroke: "#0f1211", strokeWidth: 3 / view.k }}>
                    {n.asset.label.length > 42 ? `${n.asset.label.slice(0, 40)}…` : n.asset.label}
                  </text>
                )}
              </g>
            ))}
          </g>
        </svg>

        {sel && (
          <aside className="absolute inset-y-3 right-3 w-[min(340px,calc(100%-24px))] overflow-y-auto rounded-xl border border-line bg-surface p-4 text-sm shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="num text-[11px] uppercase tracking-wide" style={{ color: KIND_COLOR[sel.asset.kind] }}>
                  {sel.asset.kind}
                </div>
                <div className="num mt-0.5 break-all font-semibold">{sel.asset.label}</div>
              </div>
              <button onClick={() => setSelected(null)} aria-label={t("common.close")} className="rounded p-1 text-ink-3 hover:text-ink">
                <X size={16} />
              </button>
            </div>
            {selFindings.length > 0 && (
              <ul className="mt-3 space-y-1.5">
                {selFindings.map((f) => (
                  <li key={`${f.module}|${f.title}`} className="grid grid-cols-[80px_1fr] gap-2">
                    <SevBadge s={f.severity} />
                    <span>{f.title}</span>
                  </li>
                ))}
              </ul>
            )}
            {sel.asset.attrs && (
              <>
                <div className="mt-3 text-xs font-semibold uppercase tracking-wide text-ink-3">{t("assets.attrs")}</div>
                <dl className="num mt-1 space-y-1 text-xs">
                  {Object.entries(sel.asset.attrs)
                    .filter(([k]) => k !== "headers")
                    .map(([k, v]) => (
                      <div key={k} className="grid grid-cols-[84px_1fr] gap-2">
                        <dt className="text-ink-3">{k}</dt>
                        <dd className="break-all">{typeof v === "string" ? v : JSON.stringify(v)}</dd>
                      </div>
                    ))}
                </dl>
              </>
            )}
            {neighbours.length > 0 && (
              <ul className="num mt-3 space-y-1 border-t border-line pt-3 text-xs">
                {neighbours.map((l, i) => {
                  const other = (l.source as N).id === selected ? (l.target as N) : (l.source as N);
                  return (
                    <li key={i}>
                      <button onClick={() => setSelected(other.id)} className="text-left hover:text-signal">
                        <span className="text-ink-3">{l.rel}</span> {other.asset.label}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </aside>
        )}
      </div>
    </div>
  );
}
