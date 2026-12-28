// One incident as a row of a ruled list: how serious, what happened, the likely cause, where
// and how long. The severity flag sits in its own column, so a list of them reads down the
// left edge like the level column of a log.

import { ArrowRight, HelpCircle } from "lucide-react";
import { Link } from "react-router";
import type { IncidentSummary } from "../api/types";
import { formatDuration, utcTime } from "../lib/format";
import { SeverityBadge } from "../lib/severity";

const CONFIDENCE: Record<IncidentSummary["confidence"], string> = {
  high: "High confidence",
  medium: "Medium confidence",
  low: "Low confidence",
};

export function IncidentCard({ uploadId, incident }: { uploadId: string | number; incident: IncidentSummary }) {
  const root = incident.root_cause;
  // A configuration change can be pointed at, never proven.
  const causeLabel = root?.kind === "config_change" ? "Suspect" : "Likely cause";
  return (
    <Link
      to={`/uploads/${uploadId}/incidents/${encodeURIComponent(incident.id)}`}
      className="group grid grid-cols-[1fr_auto] gap-x-5 gap-y-1.5 border-t border-line py-3.5 transition-colors hover:bg-panel sm:grid-cols-[5.75rem_1fr_auto]"
    >
      <div className="col-span-2 pt-0.5 sm:col-span-1">
        <SeverityBadge level={incident.severity} />
      </div>
      <div className="min-w-0">
        <h3 className="text-base leading-snug font-medium text-ink decoration-line-strong underline-offset-4 group-hover:underline">
          {incident.headline}
        </h3>
        {root && (
          <p className="mt-1 text-sm text-muted">
            <span className="text-faint">{causeLabel}: </span>
            {root.summary}
          </p>
        )}
        <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
          <span>
            <span className="sr-only">Devices: </span>
            <span className="font-mono text-ink">{incident.devices.join(", ")}</span>
          </span>
          <span className="text-faint">
            {incident.findings} {incident.findings === 1 ? "finding" : "findings"}
          </span>
          {incident.confidence === "low" ? (
            // The cause is a weak reading: said with an icon and a word, not left as faint text.
            <span className="inline-flex items-center gap-1 font-medium text-warn">
              <HelpCircle aria-hidden="true" className="size-3.5" />
              {CONFIDENCE.low}, cause uncertain
            </span>
          ) : (
            <span className="text-faint">{CONFIDENCE[incident.confidence]}</span>
          )}
        </div>
      </div>
      <div className="flex items-start gap-4 text-right">
        <span className="font-mono text-xs leading-5">
          <span className="block text-ink tabular-nums">{utcTime(incident.start)} UTC</span>
          <span className="block text-faint">for {formatDuration(incident.duration_seconds)}</span>
        </span>
        <ArrowRight
          aria-hidden="true"
          className="mt-0.5 size-4 shrink-0 text-faint transition-transform group-hover:translate-x-0.5 group-hover:text-ink"
        />
      </div>
    </Link>
  );
}
