"use client";

import { useState } from "react";
import { ApiError, api, type Triage, type TriageStatus, TRIAGE_STATUSES } from "@/lib/api";
import { useFormat, useI18n } from "@/lib/i18n";
import { useData } from "@/lib/use-data";
import { ErrorNote } from "./ErrorNote";

function TriageEditor({ initial, scanId, index, reload, onSaved }: {
  initial: Triage;
  scanId: number;
  index: number;
  reload: () => void;
  onSaved: (status: TriageStatus) => void;
}) {
  const { t } = useI18n();
  const format = useFormat();
  const [saved, setSaved] = useState(initial);
  const [status, setStatus] = useState(initial.status);
  const [note, setNote] = useState(initial.note);
  const [failure, setFailure] = useState<Error | null>(null);
  const [pending, setPending] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const conflict = failure instanceof ApiError && failure.status === 409;
  const changed = status !== saved.status || note.trim() !== saved.note;

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setPending(true);
    setFailure(null);
    setConfirmed(false);
    try {
      const result = await api.updateFindingTriage(scanId, index, { status, note, revision: saved.revision });
      setSaved(result);
      setStatus(result.status);
      setNote(result.note);
      setConfirmed(true);
      onSaved(result.status);
    } catch (error) {
      setFailure(error as Error);
    } finally {
      setPending(false);
    }
  }

  return (
    <form className="space-y-2" onSubmit={submit}>
      <label className="grid gap-1">
        <span className="text-xs text-ink-3">{t("triage.status")}</span>
        <select value={status} onChange={(event) => {
          setStatus(event.target.value as TriageStatus);
          setConfirmed(false);
        }} disabled={pending} className="w-full rounded-md border border-line bg-surface px-2 py-1 sm:w-fit">
          {TRIAGE_STATUSES.map((value) => <option value={value} key={value}>{t(`triage.${value}`)}</option>)}
        </select>
      </label>
      <label className="grid gap-1">
        <span className="text-xs text-ink-3">{t("triage.note")}</span>
        <textarea value={note} onChange={(event) => {
          setNote(event.target.value);
          setConfirmed(false);
        }} disabled={pending} maxLength={2000} rows={2} className="w-full rounded-md border border-line bg-surface px-2 py-1" />
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <button type="submit" disabled={!changed || pending || conflict} className="rounded-md border border-line-strong px-2.5 py-1 text-xs font-semibold disabled:opacity-50">
          {t("triage.save")}
        </button>
        {confirmed && <span role="status" className="text-xs text-signal">{t("triage.saved")}</span>}
        {saved.updated && <span className="text-xs text-ink-3">{t("triage.updated")} · {format.date(saved.updated)}</span>}
      </div>
      {conflict ? (
        <div role="alert" className="space-y-1 text-xs">
          <p>{t("triage.conflict")}</p>
          <button type="button" onClick={reload} className="underline">{t("triage.reload")}</button>
        </div>
      ) : <ErrorNote error={failure} />}
    </form>
  );
}

export function FindingTriage({ scanId, index, onSaved }: { scanId: number; index: number; onSaved: (status: TriageStatus) => void }) {
  const { t } = useI18n();
  const { data, error, reload } = useData(() => api.findingTriage(scanId, index), [scanId, index]);
  return (
    <section className="space-y-2 border-t border-line pt-3">
      <h3 className="font-semibold">{t("triage.title")}</h3>
      <ErrorNote error={error} />
      {data && <TriageEditor key={data.revision} initial={data} scanId={scanId} index={index} reload={reload} onSaved={onSaved} />}
    </section>
  );
}
