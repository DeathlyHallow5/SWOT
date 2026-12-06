"use client";

import Link from "next/link";
import { ApiError } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function ErrorNote({ error }: { error: Error | null }) {
  const { t } = useI18n();
  if (!error) return null;
  const unauthorized = error instanceof ApiError && error.status === 401;
  const offline = !(error instanceof ApiError);
  return (
    <div role="alert" className="rounded-lg border border-high/40 bg-surface px-4 py-3 text-sm text-high">
      {unauthorized ? (
        <>
          {t("error.unauthorized")}{" "}
          <Link className="underline" href="/settings/">
            {t("nav.settings")}
          </Link>
        </>
      ) : offline ? (
        t("error.offline")
      ) : (
        error.message
      )}
    </div>
  );
}
